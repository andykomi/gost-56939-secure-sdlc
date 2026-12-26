"""Учёт журнала сборки и повторяемости (5.13.3.4, 5.13.3.6)."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .util import GostError, ensure_within, read_text

PLACEHOLDERS = ("{{", "}}", "[ЗАПОЛНИТЬ]", "TODO:", "TBD")
ARTIFACTS = ("5.13.3.4", "5.13.3.6")
REQUIRED_FIELDS = (
    "log",
    "report",
    "repeatability_report",
    "tool",
    "version",
    "commit",
    "archive_sha256",
    "built_at",
)
REQUIRED_STEPS = {"prepare", "archive", "extract", "tests", "verify"}


def _has_placeholder(text: str) -> bool:
    upper = text.upper()
    return any(marker in upper for marker in PLACEHOLDERS)


def _check_file(
    root: Path,
    reference: str,
    label: str,
    problems: list[str],
    *,
    check_placeholders: bool = True,
) -> str:
    if not reference:
        problems.append(f"{label}: путь не указан")
        return ""
    try:
        path = ensure_within(root, root / reference)
    except GostError as exc:
        problems.append(f"{label}: {exc}")
        return ""
    if not path.is_file():
        problems.append(f"{label} не найден: {reference}")
        return ""
    text = read_text(path, 2_000_000) or ""
    if not text.strip():
        problems.append(f"{label} пуст: {reference}")
    elif check_placeholders and _has_placeholder(text):
        problems.append(f"{label} содержит шаблонные заглушки: {reference}")
    return text


def _json_log(root: Path, reference: str, label: str, problems: list[str]) -> dict[str, Any]:
    text = _check_file(root, reference, label, problems, check_placeholders=False)
    if not text:
        return {}
    try:
        data = json.loads(text)
    except ValueError as exc:
        problems.append(f"{label}: некорректный JSON ({exc})")
        return {}
    if not isinstance(data, dict):
        problems.append(f"{label}: ожидается JSON-объект")
        return {}
    return data


def _disabled() -> dict[str, Any]:
    notes = {
        "5.13.3.4": "журнал сборки не предъявлен",
        "5.13.3.6": "повторяемость сборки не проверялась",
    }
    return {
        "enabled": False,
        "states": {
            artifact: {"state": "N", "note": note} for artifact, note in notes.items()
        },
        "problems": [],
    }


def check(root: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """Проверяет журнал сборки и отчёт о повторяемости."""
    conf = cfg.get("buildAudit") or {}
    if not conf.get("enabled"):
        return _disabled()

    shared: list[str] = []
    for field in REQUIRED_FIELDS:
        value = conf.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            shared.append(f"buildAudit.{field}: не заполнено")
    commit = str(conf.get("commit", "")).strip()
    sha = str(conf.get("archive_sha256", "")).strip().lower()
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        shared.append("buildAudit.commit: ожидается 40 hex-символов")
    if sha and not re.fullmatch(r"[0-9a-f]{64}", sha):
        shared.append("buildAudit.archive_sha256: ожидается 64 hex-символа")
    reproducible = conf.get("reproducible", True)
    if not isinstance(reproducible, bool):
        shared.append("buildAudit.reproducible: ожидается true или false")

    today = dt.date.today()
    built_raw = str(conf.get("built_at", "")).strip()
    try:
        built = dt.date.fromisoformat(built_raw)
    except ValueError:
        built = None
        shared.append("buildAudit.built_at: ожидается дата YYYY-MM-DD")
    if built:
        if built > today:
            shared.append("buildAudit.built_at: дата в будущем")
        else:
            try:
                max_age = int(conf.get("maxAgeDays", 365))
            except (TypeError, ValueError, OverflowError):
                max_age = 365
                shared.append("buildAudit.maxAgeDays: ожидается целое число")
            if max_age <= 0:
                shared.append("buildAudit.maxAgeDays: должно быть больше нуля")
            elif (today - built).days > max_age:
                shared.append(
                    f"журнал сборки устарел: {(today - built).days} дн. > {max_age}"
                )

    tool = str(conf.get("tool", "")).strip()
    version = str(conf.get("version", "")).strip()
    log_ref = str(conf.get("log", "")).strip()
    report_ref = str(conf.get("report", "")).strip()
    repeat_ref = str(conf.get("repeatability_report", "")).strip()

    build_problems = list(shared)
    repeat_problems = list(shared)

    report_text = _check_file(root, report_ref, "Отчёт о сборке", build_problems)
    if report_text:
        for value, label in ((tool, "tool"), (version, "version"), (commit, "commit"), (built_raw, "built_at")):
            if value and value not in report_text:
                build_problems.append(f"в отчёте о сборке не указан {label}")
    log = _json_log(root, log_ref, "Журнал сборки", build_problems)
    if log:
        if log.get("result") != "pass":
            build_problems.append("журнал сборки: result не равен pass")
        if log.get("working_tree_clean") is not True:
            build_problems.append("журнал сборки: рабочее дерево не было чистым")
        if str(log.get("tool", "")) != tool:
            build_problems.append("журнал сборки: tool не совпадает с конфигурацией")
        if str(log.get("version", "")) != version:
            build_problems.append("журнал сборки: version не совпадает с конфигурацией")
        if str(log.get("commit", "")) != commit:
            build_problems.append("журнал сборки: commit не совпадает с конфигурацией")
        if not str(log.get("started_at", "")).strip() or not str(log.get("finished_at", "")).strip():
            build_problems.append("журнал сборки: не указаны started_at/finished_at")
        steps = log.get("steps")
        if not isinstance(steps, list) or not steps:
            build_problems.append("журнал сборки: отсутствует список шагов")
        else:
            names = {str(item.get("name", "")) for item in steps if isinstance(item, dict)}
            if not REQUIRED_STEPS.issubset(names):
                missing = ", ".join(sorted(REQUIRED_STEPS - names))
                build_problems.append(f"журнал сборки: нет шагов {missing}")
            if not all(isinstance(item, dict) and item.get("status") == "ok" for item in steps):
                build_problems.append("журнал сборки: есть шаг не в статусе ok")
        artifacts = log.get("artifacts")
        if not isinstance(artifacts, list) or not artifacts:
            build_problems.append("журнал сборки: отсутствует перечень артефактов")
        elif not any(
            isinstance(item, dict)
            and str(item.get("sha256", "")).lower() == sha
            and str(item.get("path", "")).endswith(".zip")
            for item in artifacts
        ):
            build_problems.append("журнал сборки: SHA-256 архива не совпадает с артефактом")
        events = log.get("security_events")
        if not isinstance(events, list) or not events:
            build_problems.append("журнал сборки: отсутствуют события безопасности")
        repro = log.get("reproducibility")
        if not isinstance(repro, dict):
            build_problems.append("журнал сборки: отсутствует блок reproducibility")

    repeat_text = _check_file(
        root, repeat_ref, "Отчёт о повторяемости сборки", repeat_problems
    )
    if repeat_text:
        for value, label in ((tool, "tool"), (built_raw, "built_at"), (sha, "archive_sha256")):
            if value and value not in repeat_text:
                repeat_problems.append(f"в отчёте о повторяемости не указан {label}")
    repro = log.get("reproducibility") if log else None
    identical = False
    if isinstance(repro, dict):
        identical = repro.get("identical") is True
        runs = repro.get("runs")
        hashes = repro.get("hashes")
        if not isinstance(runs, int) or runs < 2:
            repeat_problems.append("журнал сборки: reproducibility.runs меньше 2")
        if not isinstance(hashes, list) or len(hashes) < 2:
            repeat_problems.append("журнал сборки: reproducibility.hashes меньше 2 значений")
        elif any(str(value).lower() != sha for value in hashes):
            repeat_problems.append("журнал сборки: хэши повторной сборки не совпадают с архивом")
        if reproducible is True and not identical:
            repeat_problems.append("повторяемость заявлена, но сборки различаются")
    else:
        repeat_problems.append("журнал сборки: нет данных повторяемости")

    def state(problems: list[str], ref: str) -> dict[str, str]:
        if problems:
            return {"state": "N", "note": "; ".join(problems), "ref": ref}
        return {"state": "P", "note": "отчёт и журнал проверены", "ref": ref}

    states = {
        "5.13.3.4": state(build_problems, report_ref),
        "5.13.3.6": state(repeat_problems, repeat_ref),
    }
    return {
        "enabled": True,
        "states": states,
        "problems": sorted(set(build_problems + repeat_problems)),
        "summary": {
            "tool": tool,
            "version": version,
            "commit": commit,
            "archive_sha256": sha,
            "built_at": built_raw,
            "identical": identical,
            "reproducible": reproducible,
        },
    }
