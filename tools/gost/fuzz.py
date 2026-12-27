#!/usr/bin/env python3
"""Детерминированный фаззер парсеров gost-gate на стандартной библиотеке.

Запуск:
    python tools/gost/fuzz.py --iterations 1000 --seed 20261226 --json

Инструмент не меняет репозиторий: мутированные входы пишутся во временный каталог.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import queue
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

TOOL_NAME = "gost-fuzz"
TOOL_VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "gost"))

from gostlib.config import load_config  # noqa: E402
from gostlib.model import Model  # noqa: E402
from gostlib.triage import Triage  # noqa: E402
from gostlib.util import GostError, load_json  # noqa: E402

MODEL_REL = "compliance/model/gost-r-56939-2024.json"
MAX_BYTES = 200_000
SPECIAL_BYTES = b'\x00\x7f\x80\xff{}[]",:\\/ \n\t\r'


def _mutate_bytes(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    ops = rng.randint(1, 4)
    for _ in range(ops):
        choice = rng.randrange(6)
        if choice == 0 and buf:
            pos = rng.randrange(len(buf))
            buf[pos] = rng.randrange(256)
        elif choice == 1 and buf:
            pos = rng.randrange(len(buf))
            del buf[pos : pos + rng.randint(1, max(1, min(64, len(buf) - pos)))]
        elif choice == 2:
            pos = rng.randrange(len(buf) + 1)
            if rng.random() < 0.5:
                chunk = bytes([rng.choice(SPECIAL_BYTES) for _ in range(rng.randint(1, 8))])
            else:
                start = rng.randrange(len(buf)) if buf else 0
                chunk = bytes(buf[start : start + rng.randint(1, 32)])
            buf[pos:pos] = chunk
        elif choice == 3 and buf:
            cut = rng.randrange(len(buf))
            del buf[cut:]
        elif choice == 4 and buf:
            start = rng.randrange(len(buf))
            chunk = bytes(buf[start : start + rng.randint(1, min(64, len(buf) - start))])
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = chunk
        else:
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = rng.choice([b"null", b"[]", b"{}", b'""', b"true", b"1e999"])
        if len(buf) > MAX_BYTES:
            del buf[MAX_BYTES:]
    return bytes(buf)


def _random_value(rng: random.Random, depth: int = 0) -> Any:
    choices = [None, 0, -1, 10**9, "", "x" * rng.randint(1, 32), True, False]
    if depth < 2:
        choices.extend(
            [
                [],
                {},
                [rng.choice(choices) for _ in range(rng.randint(1, 3))],
                {str(rng.randint(0, 9)): rng.choice(choices)},
            ]
        )
    return copy.deepcopy(rng.choice(choices))


def _mutate_obj(data: Any, rng: random.Random, depth: int = 0) -> Any:
    if isinstance(data, dict) and data:
        result = copy.deepcopy(data)
        key = rng.choice(list(result))
        action = rng.randrange(3)
        if action == 0:
            result[key] = _random_value(rng, depth)
        elif action == 1:
            del result[key]
        else:
            result[key] = _mutate_obj(result[key], rng, depth + 1)
        return result
    if isinstance(data, list) and data:
        result = copy.deepcopy(data)
        index = rng.randrange(len(result))
        if rng.random() < 0.3:
            del result[index]
        else:
            result[index] = _mutate_obj(result[index], rng, depth + 1)
        return result
    return _random_value(rng, depth)


def _mutate_structured(data: bytes, rng: random.Random) -> bytes:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _mutate_bytes(data, rng)
    mutated = _mutate_obj(parsed, rng)
    try:
        return (json.dumps(mutated, ensure_ascii=False) + "\n").encode("utf-8")
    except (TypeError, ValueError):
        return _mutate_bytes(data, rng)


def _mutate(data: bytes, rng: random.Random) -> bytes:
    if rng.random() < 0.5:
        return _mutate_structured(data, rng)
    return _mutate_bytes(data, rng)


def _git_commit() -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10,
        )
        return completed.stdout.strip() if completed.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def _make_trace(lines: set[tuple[str, int]]) -> Callable:
    def tracer(frame, event, arg):  # type: ignore[no-untyped-def]
        if event == "line":
            filename = frame.f_code.co_filename
            if "gostlib" in filename or filename.endswith("gost.py"):
                lines.add((filename, frame.f_lineno))
        return tracer

    return tracer


def _run_target(
    name: str,
    payload: bytes,
    workdir: Path,
) -> tuple[str, str]:
    config_dir = workdir / ".gost"
    config_dir.mkdir(parents=True, exist_ok=True)
    try:
        if name == "config":
            (config_dir / "config.json").write_bytes(payload)
            load_config(workdir)
            return "ok", ""
        if name == "triage":
            path = config_dir / "triage.json"
            path.write_bytes(payload)
            Triage.load(path)
            return "ok", ""
        if name == "model":
            path = workdir / MODEL_REL
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
            Model.load(workdir)
            return "ok", ""
        if name == "json":
            path = workdir / "input.json"
            path.write_bytes(payload)
            load_json(path, {})
            return "ok", ""
    except GostError as exc:
        message = str(exc)
        return "gost_error", message[:120]
    except Exception as exc:  # noqa: BLE001 - фаззер фиксирует любое неожиданное падение
        return "crash", f"{type(exc).__name__}: {exc}"[:200]
    return "unknown", ""


class _WorkerTimeout(Exception):
    """Итерация не завершилась за отведённый таймаут."""


class _WorkerDied(Exception):
    """Рабочий процесс завершился или не ответил."""


def _worker_loop(workdir: Path, trace_enabled: bool) -> int:
    """Постоянный рабочий процесс: читает JSON-запросы из stdin, отвечает в stdout.

    Протокол: ``{"target": "...", "payload": "<base64>"}`` на строку запроса;
    ответ: ``{"kind": "...", "detail": "...", "covered": [[file, line], ...]}``.
    Родитель может убить процесс по таймауту, не теряя остальной прогон.
    """
    covered: set[tuple[str, int]] = set()
    sent: set[tuple[str, int]] = set()
    if trace_enabled:
        sys.settrace(_make_trace(covered))
    try:
        while True:
            raw = sys.stdin.readline()
            if not raw:
                break
            raw = raw.strip()
            if not raw:
                continue
            try:
                request = json.loads(raw)
                name = str(request["target"])
                payload = base64.b64decode(request["payload"])
            except (KeyError, TypeError, ValueError):
                break
            kind, detail = _run_target(name, payload, workdir)
            delta: list[list[Any]] = []
            if trace_enabled:
                new_lines = covered - sent
                sent |= new_lines
                delta = [[path, line] for path, line in sorted(new_lines)]
            response = {"kind": kind, "detail": detail, "covered": delta}
            sys.stdout.write(json.dumps(response, ensure_ascii=True) + "\n")
            sys.stdout.flush()
    finally:
        if trace_enabled:
            sys.settrace(None)
    return 0


class _Worker:
    """Управление рабочим процессом с реальным таймаутом и принудительной остановкой."""

    def __init__(
        self,
        workdir: Path,
        trace_enabled: bool,
        command: list[str] | None = None,
    ) -> None:
        self.workdir = workdir
        self.trace_enabled = trace_enabled
        self.command = command or [
            sys.executable,
            str(Path(__file__).resolve()),
            "--worker",
            "--workdir",
            str(workdir),
            *(["--trace"] if trace_enabled else []),
        ]
        self.proc: subprocess.Popen[str] | None = None
        self.queue: queue.Queue[str | None] = queue.Queue()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.queue = queue.Queue()
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        stdout = self.proc.stdout
        assert stdout is not None

        def reader() -> None:
            try:
                while True:
                    line = stdout.readline()
                    if not line:
                        break
                    self.queue.put(line)
            except (OSError, ValueError):
                pass
            finally:
                self.queue.put(None)

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()

    def request(self, target: str, payload: bytes, timeout: float) -> dict[str, Any]:
        proc = self.proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            raise _WorkerDied("рабочий процесс не запущен или уже завершился")
        message = json.dumps(
            {
                "target": target,
                "payload": base64.b64encode(payload).decode("ascii"),
            },
            ensure_ascii=True,
        )
        try:
            proc.stdin.write(message + "\n")
            proc.stdin.flush()
        except (OSError, ValueError) as exc:
            self.kill()
            raise _WorkerDied(f"ошибка записи в рабочий процесс: {exc}") from exc
        try:
            line = self.queue.get(timeout=timeout)
        except queue.Empty:
            self.kill()
            raise _WorkerTimeout(f"таймаут {timeout:g} с") from None
        if line is None or not line.strip():
            self.kill()
            raise _WorkerDied("рабочий процесс завершился без ответа")
        try:
            response = json.loads(line)
        except ValueError as exc:
            self.kill()
            raise _WorkerDied(f"некорректный ответ рабочего процесса: {exc}") from exc
        if not isinstance(response, dict):
            self.kill()
            raise _WorkerDied("ответ рабочего процесса не является объектом")
        return response

    def _stop_process(self, graceful: bool) -> None:
        proc = self.proc
        if proc is None:
            return
        if graceful:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired, ValueError):
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
        if self.thread is not None:
            self.thread.join(timeout=2)
        self.proc = None

    def kill(self) -> None:
        self._stop_process(graceful=False)

    def close(self) -> None:
        self._stop_process(graceful=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Фаззер парсеров gost-gate (stdlib)")
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20261226)
    parser.add_argument("--target", choices=["all", "config", "triage", "model", "json"], default="all")
    parser.add_argument("--trace", action="store_true", help="считать покрытые строки кода gostlib")
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--iteration-timeout",
        type=float,
        default=5.0,
        help="таймаут одной итерации в секундах (зависший рабочий процесс останавливается)",
    )
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--workdir", default="", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.worker:
        if not args.workdir:
            parser.error("--worker требует --workdir")
        return _worker_loop(Path(args.workdir), args.trace)
    if args.iterations <= 0:
        parser.error("--iterations должен быть больше нуля")
    if args.iteration_timeout <= 0:
        parser.error("--iteration-timeout должен быть больше нуля")

    seeds = {
        "config": (ROOT / ".gost" / "config.json").read_bytes(),
        "triage": (ROOT / ".gost" / "triage.json").read_bytes(),
        "model": (ROOT / MODEL_REL).read_bytes(),
        "json": b'{"sast": [{"rule": "py-eval", "verdict": "false_positive"}]}\n',
    }
    targets = ["config", "triage", "model", "json"] if args.target == "all" else [args.target]
    rng = random.Random(args.seed)
    started = time.monotonic()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    per_target = {name: 0 for name in targets}
    crashes: list[dict[str, Any]] = []
    hangs = 0
    hang_samples: list[dict[str, Any]] = []
    worker_restarts = 0
    outcomes: set[tuple[str, str]] = set()
    covered: set[tuple[str, int]] = set()
    workdir = Path(tempfile.mkdtemp(prefix="gost-fuzz-"))
    worker = _Worker(workdir, args.trace)
    worker.start()
    try:
        for index in range(args.iterations):
            name = targets[index % len(targets)]
            seed_bytes = seeds[name]
            payload = _mutate(seed_bytes, rng)
            per_target[name] += 1
            try:
                response = worker.request(name, payload, args.iteration_timeout)
            except _WorkerTimeout as exc:
                # Реальное зависание: рабочий процесс убит, фиксируем и продолжаем прогон.
                hangs += 1
                hang_samples.append(
                    {
                        "iteration": index,
                        "target": name,
                        "input_sha256_16": _sha(payload),
                        "detail": str(exc),
                    }
                )
                outcomes.add((name, "hang"))
                worker_restarts += 1
                worker = _Worker(workdir, args.trace)
                worker.start()
                continue
            except _WorkerDied as exc:
                crashes.append(
                    {
                        "iteration": index,
                        "target": name,
                        "input_sha256_16": _sha(payload),
                        "detail": f"worker: {exc}",
                    }
                )
                outcomes.add((name, "crash"))
                worker_restarts += 1
                worker = _Worker(workdir, args.trace)
                worker.start()
                continue
            kind = str(response.get("kind", "unknown"))
            detail = str(response.get("detail", ""))[:200]
            for item in response.get("covered", []):
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    covered.add((str(item[0]), int(item[1])))
            outcomes.add((name, kind))
            if kind == "crash":
                crashes.append(
                    {
                        "iteration": index,
                        "target": name,
                        "input_sha256_16": _sha(payload),
                        "detail": detail,
                    }
                )
    finally:
        worker.close()
        shutil.rmtree(workdir, ignore_errors=True)
    finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    duration = round(time.monotonic() - started, 3)
    result = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "python": sys.version.split()[0],
        "commit": _git_commit(),
        "seed": args.seed,
        "iterations": args.iterations,
        "targets": per_target,
        "iteration_timeout_seconds": args.iteration_timeout,
        "isolation": "worker-subprocess",
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": duration,
        "crashes": len(crashes),
        "hangs": hangs,
        "worker_restarts": worker_restarts,
        "crash_samples": crashes[:20],
        "hang_samples": hang_samples[:20],
        "unique_outcomes": len(outcomes),
        "outcomes": sorted(f"{name}:{kind}" for name, kind in outcomes),
        "covered_lines": len(covered),
    }
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(
            f"{TOOL_NAME} {TOOL_VERSION}: {args.iterations} итераций, "
            f"seed {args.seed}, {duration} с; падений {len(crashes)}, "
            f"зависаний {hangs}, исходов {len(outcomes)}, строк {len(covered)}"
        )
        for item in crashes[:10]:
            print(
                f"  [{item['target']}] #{item['iteration']} {item['input_sha256_16']}: {item['detail']}"
            )
    return 1 if crashes or hangs else 0


if __name__ == "__main__":
    raise SystemExit(main())
