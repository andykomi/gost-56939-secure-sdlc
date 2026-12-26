#!/usr/bin/env python3
"""Динамическая проверка CLI и парсеров gost-gate на заведомо некорректных входах.

Запуск:
    python tools/gost/dynamic_check.py --json

Каждый случай выполняется в отдельном процессе с `python -X dev` и таймаутом,
чтобы зафиксировать аварийные завершения и зависания.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import shutil
import time
from pathlib import Path
from typing import Any

TOOL_NAME = "gost-dynamic-check"
TOOL_VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parents[2]
GOST = ROOT / "tools" / "gost" / "gost.py"
TIMEOUT_SECONDS = 15


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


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


def _cases() -> list[dict[str, Any]]:
    minimal_config = json.dumps(
        {
            "schemaVersion": 2,
            "project": {"name": "Dynamic Test", "version": "0.1.0", "owner": "Tester", "profile": "P0"},
        },
        ensure_ascii=False,
    )
    return [
        {
            "name": "baseline_version",
            "files": {},
            "args": ["--version"],
            "expected": "ok",
        },
        {
            "name": "config_truncated",
            "files": {".gost/config.json": '{"schemaVersion": 2, "project": {'},
            "args": ["session", "new", "--title", "t"],
            "expected": "error",
        },
        {
            "name": "config_wrong_project_type",
            "files": {".gost/config.json": '{"project": 1}'},
            "args": ["session", "new", "--title", "t"],
            "expected": "error",
        },
        {
            "name": "config_scope_exclude_not_list",
            "files": {".gost/config.json": '{"scope": {"exclude": 1}}'},
            "args": ["session", "new", "--title", "t"],
            "expected": "error",
        },
        {
            "name": "config_antivirus_bad_type",
            "files": {".gost/config.json": '{"antivirus": "yes"}'},
            "args": ["session", "new", "--title", "t"],
            "expected": "error",
        },
        {
            "name": "config_large_unknown_field",
            "files": {".gost/config.json": minimal_config.replace("}", ', "x": "' + "a" * 100_000 + '"}', 1)},
            "args": ["session", "new", "--title", "t"],
            "expected": "ok",
        },
        {
            "name": "model_truncated",
            "files": {
                ".gost/config.json": minimal_config,
                "compliance/model/gost-r-56939-2024.json": '{"processes": [',
            },
            "args": ["model"],
            "expected": "error",
        },
        {
            "name": "model_processes_not_list",
            "files": {
                ".gost/config.json": minimal_config,
                "compliance/model/gost-r-56939-2024.json": '{"processes": 1}',
            },
            "args": ["model"],
            "expected": "error",
        },
        {
            "name": "model_process_without_id",
            "files": {
                ".gost/config.json": minimal_config,
                "compliance/model/gost-r-56939-2024.json": '{"processes": [{}]}',
            },
            "args": ["model"],
            "expected": "error",
        },
        {
            "name": "triage_wrong_type",
            "files": {
                ".gost/config.json": minimal_config,
                ".gost/triage.json": '{"sast": 1}',
            },
            "args": ["triage", "check"],
            "expected": "error",
        },
        {
            "name": "session_path_traversal_title",
            "files": {".gost/config.json": minimal_config},
            "args": ["session", "new", "--title", "../../outside"],
            "expected": "ok",
        },
    ]


def _sanitize(text: str, workdir: Path) -> str:
    """Убирает локальные пути и имя профиля из диагностики."""
    result = text
    for value in (str(workdir), str(workdir.resolve())):
        result = result.replace(value, "<tmp>")
    result = result.replace("\\", "/")
    result = re.sub(r"[A-Za-z]:/Users/[^/\s:]+", "<home>", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Динамические проверки gost-gate (stdlib)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    started = time.monotonic()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    results: list[dict[str, Any]] = []
    crashes = 0
    hangs = 0
    for case in _cases():
        workdir = Path(tempfile.mkdtemp(prefix="gost-dynamic-"))
        try:
            for relative, text in case["files"].items():
                _write(workdir, relative, text)
            command = [
                sys.executable,
                "-X",
                "dev",
                str(GOST),
                "--root",
                str(workdir),
                *case["args"],
            ]
            case_started = time.monotonic()
            try:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=TIMEOUT_SECONDS,
                )
                timed_out = False
                returncode = completed.returncode
                stderr = completed.stderr.strip()
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                returncode = -1
                stderr = f"timeout {TIMEOUT_SECONDS}s: {exc}"
            stderr = _sanitize(stderr, workdir)
            elapsed = round(time.monotonic() - case_started, 3)
            if timed_out:
                status = "hang"
                hangs += 1
            elif case["expected"] == "ok" and returncode == 0:
                status = "ok"
            elif (
                case["expected"] == "error"
                and returncode != 0
                and "Traceback" not in stderr
                and ("Ошибка:" in stderr or stderr)
            ):
                status = "expected_error"
            else:
                status = "crash"
                crashes += 1
            results.append(
                {
                    "name": case["name"],
                    "expected": case["expected"],
                    "status": status,
                    "returncode": returncode,
                    "duration_seconds": elapsed,
                    "stderr": stderr[:200],
                }
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "python": sys.version.split()[0],
        "commit": _git_commit(),
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": round(time.monotonic() - started, 3),
        "cases": len(results),
        "crashes": crashes,
        "hangs": hangs,
        "results": results,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(
            f"{TOOL_NAME} {TOOL_VERSION}: {len(results)} сценариев, "
            f"{summary['duration_seconds']} с; падений {crashes}, зависаний {hangs}"
        )
        for item in results:
            print(f"  {item['name']}: {item['status']} (rc={item['returncode']}) {item['stderr'][:80]}")
    return 1 if crashes or hangs else 0


if __name__ == "__main__":
    raise SystemExit(main())
