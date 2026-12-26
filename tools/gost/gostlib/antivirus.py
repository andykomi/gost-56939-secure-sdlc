"""Учёт отчёта антивирусной проверки (артефакт 5.17.3.5)."""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

from .util import GostError, ensure_within, read_text

PLACEHOLDERS = ("{{", "}}", "[ЗАПОЛНИТЬ]", "TODO:", "TBD")
REQUIRED_FIELDS = (
    "tool",
    "version",
    "database_date",
    "scanned_at",
    "target",
    "target_sha256",
    "result",
    "report",
)


def _has_placeholder(text: str) -> bool:
    upper = text.upper()
    return any(marker in upper for marker in PLACEHOLDERS)


def _parse_date(value: str, label: str, problems: list[str]) -> dt.date | None:
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        problems.append(f"antivirus.{label}: ожидается дата YYYY-MM-DD")
        return None


def _check_file(root: Path, reference: str, label: str, problems: list[str]) -> tuple[Path | None, str]:
    if not reference:
        return None, ""
    try:
        path = ensure_within(root, root / reference)
    except GostError as exc:
        problems.append(f"{label}: {exc}")
        return None, ""
    if not path.is_file():
        problems.append(f"{label} не найден: {reference}")
        return None, ""
    text = read_text(path, 2_000_000) or ""
    if not text.strip():
        problems.append(f"{label} пуст: {reference}")
    elif _has_placeholder(text):
        problems.append(f"{label} содержит шаблонные заглушки: {reference}")
    return path, text


def check(root: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """Проверяет конфигурацию и отчёт антивируса; возвращает состояние 5.17.3.5."""
    conf = cfg.get("antivirus") or {}
    if not conf.get("enabled"):
        return {
            "enabled": False,
            "state": "N",
            "note": "антивирусная проверка не выполнялась",
            "problems": [],
            "report": "",
            "logs": [],
        }

    problems: list[str] = []
    for field in REQUIRED_FIELDS:
        if not str(conf.get(field, "")).strip():
            problems.append(f"antivirus.{field}: не заполнено")

    tool = str(conf.get("tool", "")).strip()
    sha = str(conf.get("target_sha256", "")).strip().lower()
    if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
        problems.append("antivirus.target_sha256: ожидается 64 hex-символа SHA-256")

    report_ref = str(conf.get("report", "")).strip()
    _, report_text = _check_file(root, report_ref, "Отчёт антивируса", problems)
    if report_text:
        if tool and tool.lower() not in report_text.lower():
            problems.append("в отчёте антивируса не указано средство из antivirus.tool")
        if sha and sha not in report_text.lower():
            problems.append("в отчёте антивируса не найден SHA-256 проверенного объекта")

    logs = conf.get("logs") or []
    if not isinstance(logs, list) or not all(isinstance(item, str) for item in logs):
        problems.append("antivirus.logs: ожидается массив путей")
        logs = []
    else:
        for index, item in enumerate(logs, 1):
            _check_file(root, item, f"Журнал антивируса #{index}", problems)

    today = dt.date.today()
    scanned = _parse_date(str(conf.get("scanned_at", "")).strip(), "scanned_at", problems)
    if scanned:
        if scanned > today:
            problems.append("antivirus.scanned_at: дата сканирования в будущем")
        else:
            try:
                max_age = int(conf.get("maxAgeDays", 365))
            except (TypeError, ValueError):
                max_age = 365
                problems.append("antivirus.maxAgeDays: ожидается целое число")
            if max_age <= 0:
                problems.append("antivirus.maxAgeDays: должно быть больше нуля")
            elif (today - scanned).days > max_age:
                problems.append(
                    f"отчёт антивируса устарел: {(today - scanned).days} дн. > {max_age}"
                )
    database_date = _parse_date(
        str(conf.get("database_date", "")).strip(), "database_date", problems
    )
    if database_date and database_date > today:
        problems.append("antivirus.database_date: дата баз в будущем")

    result = str(conf.get("result", "")).strip().lower()
    if result not in ("clean", "infected"):
        problems.append("antivirus.result: ожидается clean или infected")

    if result == "infected":
        state = "F"
        note = "антивирусная проверка выявила угрозы"
        problems.append("Антивирусная проверка выявила угрозы")
    elif problems:
        state = "N"
        note = "; ".join(problems)
    else:
        state = "P"
        note = (
            f"{tool} {conf.get('version', '')}; базы {conf.get('database_date', '')}; "
            f"{Path(str(conf.get('target', ''))).name}; SHA-256 {sha[:12]}…"
        )

    return {
        "enabled": True,
        "state": state,
        "note": note,
        "problems": problems,
        "report": report_ref,
        "logs": list(logs),
        "tool": tool,
        "version": str(conf.get("version", "")).strip(),
        "database_date": str(conf.get("database_date", "")).strip(),
        "scanned_at": str(conf.get("scanned_at", "")).strip(),
        "target": str(conf.get("target", "")).strip(),
        "target_sha256": sha,
        "result": result,
    }
