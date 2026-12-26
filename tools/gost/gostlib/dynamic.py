"""Учёт динамического анализа и фаззинга (5.11.3.2, 5.11.3.5, 5.11.3.6)."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .util import GostError, ensure_within, read_text

PLACEHOLDERS = ("{{", "}}", "[ЗАПОЛНИТЬ]", "TODO:", "TBD")
ARTIFACTS = ("5.11.3.2", "5.11.3.5", "5.11.3.6")
REQUIRED_FIELDS = (
    "tools_report",
    "dynamic_report",
    "fuzz_report",
    "dynamic_log",
    "fuzz_log",
    "tools",
    "fuzz_seed",
    "fuzz_iterations",
    "fuzz_crashes",
    "fuzz_hangs",
    "fuzz_covered_lines",
    "cases",
    "dynamic_crashes",
    "dynamic_hangs",
    "scanned_at",
    "commit",
)


def _has_placeholder(text: str) -> bool:
    upper = text.upper()
    return any(marker in upper for marker in PLACEHOLDERS)


def _check_file(root: Path, reference: str, label: str, problems: list[str]) -> str:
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
    elif _has_placeholder(text):
        problems.append(f"{label} содержит шаблонные заглушки: {reference}")
    return text


def _json_log(root: Path, reference: str, label: str, problems: list[str]) -> dict[str, Any]:
    text = _check_file(root, reference, label, problems)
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
    return {
        "enabled": False,
        "states": {
            artifact: {"state": "N", "note": "динамический анализ не выполнялся"}
            for artifact in ARTIFACTS
        },
        "problems": [],
    }


def check(root: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """Проверяет отчёты динамического анализа и фаззинга; возвращает состояния 5.11.3.x."""
    conf = cfg.get("dynamicAnalysis") or {}
    if not conf.get("enabled"):
        return _disabled()

    shared: list[str] = []
    for field in REQUIRED_FIELDS:
        value = conf.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            shared.append(f"dynamicAnalysis.{field}: не заполнено")
    tools = conf.get("tools") or []
    if not isinstance(tools, list) or not tools or not all(isinstance(x, str) and x.strip() for x in tools):
        shared.append("dynamicAnalysis.tools: ожидается непустой массив строк")
        tools = []
    for field in (
        "fuzz_seed",
        "fuzz_iterations",
        "fuzz_crashes",
        "fuzz_hangs",
        "fuzz_covered_lines",
        "cases",
        "dynamic_crashes",
        "dynamic_hangs",
    ):
        if field in conf and not isinstance(conf.get(field), int):
            shared.append(f"dynamicAnalysis.{field}: ожидается целое число")
    try:
        seed = int(conf.get("fuzz_seed", 0))
        iterations = int(conf.get("fuzz_iterations", 0))
        fuzz_crashes = int(conf.get("fuzz_crashes", 0))
        fuzz_hangs = int(conf.get("fuzz_hangs", 0))
        covered_lines = int(conf.get("fuzz_covered_lines", 0))
        cases = int(conf.get("cases", 0))
        dynamic_crashes = int(conf.get("dynamic_crashes", 0))
        dynamic_hangs = int(conf.get("dynamic_hangs", 0))
    except (TypeError, ValueError):
        seed = iterations = covered_lines = cases = 0
        fuzz_crashes = fuzz_hangs = dynamic_crashes = dynamic_hangs = 1
    if iterations <= 0:
        shared.append("dynamicAnalysis.fuzz_iterations: должно быть больше нуля")
    if cases <= 0:
        shared.append("dynamicAnalysis.cases: должно быть больше нуля")
    commit = str(conf.get("commit", "")).strip()
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        shared.append("dynamicAnalysis.commit: ожидается 40 hex-символов")

    today = dt.date.today()
    scanned_raw = str(conf.get("scanned_at", "")).strip()
    try:
        scanned = dt.date.fromisoformat(scanned_raw)
    except ValueError:
        scanned = None
        shared.append("dynamicAnalysis.scanned_at: ожидается дата YYYY-MM-DD")
    if scanned:
        if scanned > today:
            shared.append("dynamicAnalysis.scanned_at: дата в будущем")
        else:
            try:
                max_age = int(conf.get("maxAgeDays", 365))
            except (TypeError, ValueError, OverflowError):
                max_age = 365
                shared.append("dynamicAnalysis.maxAgeDays: ожидается целое число")
            if max_age <= 0:
                shared.append("dynamicAnalysis.maxAgeDays: должно быть больше нуля")
            elif (today - scanned).days > max_age:
                shared.append(
                    f"отчёт динамического анализа устарел: {(today - scanned).days} дн. > {max_age}"
                )

    tools_report = str(conf.get("tools_report", "")).strip()
    dynamic_report = str(conf.get("dynamic_report", "")).strip()
    fuzz_report = str(conf.get("fuzz_report", "")).strip()
    dynamic_log_ref = str(conf.get("dynamic_log", "")).strip()
    fuzz_log_ref = str(conf.get("fuzz_log", "")).strip()

    tools_problems = list(shared)
    dynamic_problems = list(shared)
    fuzz_problems = list(shared)

    tools_text = _check_file(root, tools_report, "Перечень инструментов", tools_problems)
    if tools_text:
        for tool in tools:
            if tool.lower() not in tools_text.lower():
                tools_problems.append(f"в перечне инструментов не указан {tool!r}")

    dynamic_text = _check_file(root, dynamic_report, "Отчёт динамического анализа", dynamic_problems)
    if dynamic_text and scanned_raw and scanned_raw not in dynamic_text:
        dynamic_problems.append("в отчёте динамического анализа не указана дата scanned_at")
    if dynamic_text and commit and commit not in dynamic_text:
        dynamic_problems.append("в отчёте динамического анализа не указан коммит из конфигурации")
    dynamic_log = _json_log(root, dynamic_log_ref, "Журнал динамического анализа", dynamic_problems)
    if dynamic_log:
        if str(dynamic_log.get("commit", "")) != commit:
            dynamic_problems.append("журнал динамического анализа: commit не совпадает с конфигурацией")
        if dynamic_log.get("crashes") != dynamic_crashes:
            dynamic_problems.append("журнал динамического анализа: crashes не совпадает с конфигурацией")
        if dynamic_log.get("hangs") != dynamic_hangs:
            dynamic_problems.append("журнал динамического анализа: hangs не совпадает с конфигурацией")
        if dynamic_log.get("cases") != cases:
            dynamic_problems.append("журнал динамического анализа: cases не совпадает с конфигурацией")

    fuzz_text = _check_file(root, fuzz_report, "Отчёт фаззинга", fuzz_problems)
    if fuzz_text:
        if "gost-fuzz" not in fuzz_text.lower():
            fuzz_problems.append("в отчёте фаззинга не указан инструмент gost-fuzz")
        if str(seed) not in fuzz_text:
            fuzz_problems.append("в отчёте фаззинга не указан seed из конфигурации")
        if str(iterations) not in fuzz_text:
            fuzz_problems.append("в отчёте фаззинга не указано число итераций из конфигурации")
        if scanned_raw and scanned_raw not in fuzz_text:
            fuzz_problems.append("в отчёте фаззинга не указана дата scanned_at")
        if commit and commit not in fuzz_text:
            fuzz_problems.append("в отчёте фаззинга не указан коммит из конфигурации")
    fuzz_log = _json_log(root, fuzz_log_ref, "Журнал фаззинга", fuzz_problems)
    if fuzz_log:
        if str(fuzz_log.get("commit", "")) != commit:
            fuzz_problems.append("журнал фаззинга: commit не совпадает с конфигурацией")
        for key, value in (
            ("seed", seed),
            ("iterations", iterations),
            ("crashes", fuzz_crashes),
            ("hangs", fuzz_hangs),
            ("covered_lines", covered_lines),
        ):
            if fuzz_log.get(key) != value:
                fuzz_problems.append(f"журнал фаззинга: {key} не совпадает с конфигурацией")

    if dynamic_crashes or dynamic_hangs:
        dynamic_problems.append("динамический анализ: выявлены аварийные завершения или зависания")
    if fuzz_crashes or fuzz_hangs:
        fuzz_problems.append("фаззинг: выявлены аварийные завершения или зависания")

    def state(problems: list[str], ref: str, fatal: bool) -> dict[str, str]:
        if problems:
            return {"state": "F" if fatal else "N", "note": "; ".join(problems), "ref": ref}
        return {"state": "P", "note": "отчёт и журнал проверены", "ref": ref}

    states = {
        "5.11.3.2": state(tools_problems, tools_report, False),
        "5.11.3.5": state(dynamic_problems, dynamic_report, bool(dynamic_crashes or dynamic_hangs)),
        "5.11.3.6": state(fuzz_problems, fuzz_report, bool(fuzz_crashes or fuzz_hangs)),
    }
    return {
        "enabled": True,
        "states": states,
        "problems": sorted(set(tools_problems + dynamic_problems + fuzz_problems)),
        "summary": {
            "seed": seed,
            "iterations": iterations,
            "crashes": fuzz_crashes,
            "hangs": fuzz_hangs,
            "covered_lines": covered_lines,
            "cases": cases,
            "dynamic_crashes": dynamic_crashes,
            "dynamic_hangs": dynamic_hangs,
            "scanned_at": scanned_raw,
            "commit": commit,
        },
    }
