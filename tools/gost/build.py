#!/usr/bin/env python3
"""Воспроизводимая сборка архива поставки с журналом аудита (5.13.3.4, 5.13.3.6).

Запуск из чистого рабочего дерева:
    python tools/gost/build.py --log docs/security/build/2026-12-26-build.json --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

TOOL_NAME = "gost-build"
TOOL_VERSION = "1.0.0"
PREFIX = "gost-56939-secure-sdlc/"
ARCHIVE_NAME = "gost-56939-secure-sdlc.zip"


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_extract(archive: Path, destination: Path) -> int:
    root = destination.resolve()
    count = 0
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            target = (destination / info.filename).resolve()
            if target != root and root not in target.parents:
                raise ValueError(f"небезопасный путь в архиве: {info.filename}")
            zf.extract(info, destination)
            if not info.is_dir():
                count += 1
    return count


def _run_step(name: str, action) -> tuple[dict[str, Any], bool]:  # type: ignore[no-untyped-def]
    started = _utc_now()
    started_monotonic = time.monotonic()
    try:
        details, ok = action()
    except Exception as exc:  # noqa: BLE001 - журнал сборки фиксирует любую ошибку шага
        details, ok = f"{type(exc).__name__}: {exc}", False
    return {
        "name": name,
        "status": "ok" if ok else "fail",
        "started_at": started,
        "finished_at": _utc_now(),
        "duration_seconds": round(time.monotonic() - started_monotonic, 3),
        "details": details,
    }, ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Сборка архива поставки и журнал аудита")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output-dir", default="dist")
    parser.add_argument("--log", default="")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    started_at = _utc_now()
    started_monotonic = time.monotonic()
    output_dir = (root / args.output_dir).resolve()
    archive_path = output_dir / ARCHIVE_NAME
    temp_dir = Path(tempfile.mkdtemp(prefix="gost-build-"))
    steps: list[dict[str, Any]] = []
    security_events: list[str] = []
    artifacts: list[dict[str, Any]] = []
    reproducibility: dict[str, Any] = {"runs": 0, "identical": False, "hashes": []}
    commit = ""
    version = ""
    dirty = True
    clean_archive: Path | None = None

    try:
        def prepare() -> tuple[str, bool]:
            nonlocal commit, version, dirty
            git_commit = subprocess.run(
                ["git", "-C", str(root), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            commit = git_commit.stdout.strip()
            if git_commit.returncode != 0 or not commit:
                return f"git rev-parse: {git_commit.stderr.strip()}", False
            status = subprocess.run(
                ["git", "-C", str(root), "status", "--porcelain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            dirty = bool(status.stdout.strip())
            if dirty:
                return "рабочее дерево грязное: сборка запрещена", False
            security_events.append(f"рабочее дерево чистое перед сборкой (коммит {commit})")
            config_path = root / ".gost" / "config.json"
            try:
                cfg = json.loads(config_path.read_text(encoding="utf-8"))
                version = str(cfg.get("project", {}).get("version", ""))
            except (OSError, ValueError) as exc:
                return f"не удалось прочитать конфигурацию: {exc}", False
            if not version:
                return "в конфигурации не указана версия проекта", False
            return (
                f"commit={commit}; version={version}; python={sys.version.split()[0]}; "
                f"platform={platform.platform()}",
                True,
            )

        step, ok = _run_step("prepare", prepare)
        steps.append(step)
        if not ok:
            raise RuntimeError("шаг prepare не выполнен")

        def archive() -> tuple[str, bool]:
            nonlocal clean_archive
            output_dir.mkdir(parents=True, exist_ok=True)
            second = temp_dir / "second" / ARCHIVE_NAME
            second.parent.mkdir(parents=True, exist_ok=True)
            command_base = [
                "git",
                "-C",
                str(root),
                "archive",
                "--format=zip",
                f"--prefix={PREFIX}",
                "HEAD",
                "-o",
            ]
            first_run = subprocess.run(
                [*command_base, str(archive_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=args.timeout,
            )
            if first_run.returncode != 0:
                return f"git archive: {first_run.stderr.strip()}", False
            second_run = subprocess.run(
                [*command_base, str(second)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=args.timeout,
            )
            if second_run.returncode != 0:
                return f"git archive (повтор): {second_run.stderr.strip()}", False
            first_sha = _sha256(archive_path)
            second_sha = _sha256(second)
            reproducibility.update(
                runs=2,
                identical=first_sha == second_sha,
                hashes=[first_sha, second_sha],
            )
            clean_archive = second
            artifacts.append(
                {
                    "path": f"{args.output_dir}/{ARCHIVE_NAME}",
                    "sha256": first_sha,
                    "bytes": archive_path.stat().st_size,
                }
            )
            security_events.append(f"архив поставки: SHA-256 {first_sha}")
            return (
                f"archive={archive_path.relative_to(root).as_posix()}; sha256={first_sha}; "
                f"bytes={archive_path.stat().st_size}; repeat_identical={first_sha == second_sha}",
                True,
            )

        step, ok = _run_step("archive", archive)
        steps.append(step)
        if not ok:
            raise RuntimeError("шаг archive не выполнен")

        def extract_step() -> tuple[str, bool]:
            if clean_archive is None:
                return "нет архива для распаковки", False
            target = temp_dir / "extracted"
            count = _safe_extract(clean_archive, target)
            return f"распаковано файлов: {count}; каталог: {target.name}", True

        step, ok = _run_step("extract", extract_step)
        steps.append(step)
        if not ok:
            raise RuntimeError("шаг extract не выполнен")

        extracted = temp_dir / "extracted" / PREFIX.strip("/")

        def tests_step() -> tuple[str, bool]:
            completed = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "tools/gost/tests"],
                cwd=str(extracted),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=args.timeout,
            )
            tail = [line for line in completed.stderr.splitlines() if line.startswith("Ran ")]
            summary = tail[-1] if tail else (completed.stdout.strip().splitlines()[-1:] or [""])[0]
            security_events.append(
                "модульные тесты из архива: " + ("PASS" if completed.returncode == 0 else "FAIL")
            )
            return f"returncode={completed.returncode}; {summary}", completed.returncode == 0

        step, ok = _run_step("tests", tests_step)
        steps.append(step)
        if not ok:
            raise RuntimeError("шаг tests не выполнен")

        def verify_step() -> tuple[str, bool]:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(extracted / "tools" / "gost" / "gost.py"),
                    "--root",
                    str(extracted),
                    "verify",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=args.timeout,
            )
            lines = completed.stdout.strip().splitlines()
            summary = lines[-1] if lines else completed.stderr.strip()
            security_events.append(
                "verify из архива: " + ("PASS" if completed.returncode == 0 else "FAIL")
            )
            return f"returncode={completed.returncode}; {summary}", completed.returncode == 0

        step, ok = _run_step("verify", verify_step)
        steps.append(step)
        if not ok:
            raise RuntimeError("шаг verify не выполнен")
    except RuntimeError:
        pass
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    finished_at = _utc_now()
    result_ok = all(item["status"] == "ok" for item in steps) and len(steps) >= 5
    if not reproducibility.get("identical"):
        security_events.append("повторная сборка архива не совпала по SHA-256")
    if not result_ok:
        security_events.append("сборка завершилась с ошибкой")
    log: dict[str, Any] = {
        "tool": f"{TOOL_NAME} {TOOL_VERSION}",
        "version": version or None,
        "commit": commit or None,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": round(time.monotonic() - started_monotonic, 3),
        "configuration": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "archive_format": "zip",
            "prefix": PREFIX,
            "source": "git archive HEAD",
        },
        "steps": steps,
        "artifacts": artifacts,
        "reproducibility": reproducibility,
        "security_events": security_events,
        "working_tree_clean": not dirty,
        "result": "pass" if result_ok else "fail",
    }
    if args.log:
        log_path = Path(args.log)
        if not log_path.is_absolute():
            log_path = root / log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(json.dumps(log, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    if args.json:
        print(json.dumps(log, ensure_ascii=False, indent=2))
    else:
        print(
            f"{TOOL_NAME} {TOOL_VERSION}: {log['result']}; шагов {len(steps)}; "
            f"повторяемость {reproducibility.get('identical')}; "
            f"длительность {log['duration_seconds']} с"
        )
        for item in steps:
            print(f"  {item['name']}: {item['status']} — {item['details']}")
    return 0 if result_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
