"""Конфигурация проекта и профили строгости."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from .util import GostError, write_json

PROFILES = ("P0", "P1", "P2", "P3")

PROFILE_REQUIRED: dict[str, list[str]] = {
    "P0": [],
    "P1": [
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
    ],
    "P2": [
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
        "docs/security/ARCHITECTURE.md",
        "docs/security/THREAT-MODEL.md",
        "docs/security/VULNERABILITY-REGISTER.md",
        "docs/security/TEST-REPORT.md",
    ],
    "P3": [
        "SECURITY.md",
        "docs/security/SECURITY-REQUIREMENTS.md",
        "docs/security/ARCHITECTURE.md",
        "docs/security/THREAT-MODEL.md",
        "docs/security/VULNERABILITY-REGISTER.md",
        "docs/security/TEST-REPORT.md",
        "docs/security/CODE-REVIEW.md",
        "docs/security/ORG-POLICIES.md",
    ],
}

DEFAULTS: dict[str, Any] = {
    "schemaVersion": 2,
    "standard": "ГОСТ Р 56939-2024",
    "project": {
        "name": "",
        "version": "0.0.0",
        "owner": "",
        "profile": "P2",
    },
    "scope": {"exclude": []},
    "requiredArtifacts": [],
    "organizational": {},
    "triage": ".gost/triage.json",
    "excludeDirs": [
        ".git",
        ".hg",
        ".svn",
        ".gost/reports",
        ".gost/cache",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "/dist",
        "/build",
        "/target",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    ],
    "excludeGlobs": [
        "*.pyc",
        "*.pyo",
        "*.class",
        "*.jar",
        "*.zip",
        "*.tar",
        "*.tar.gz",
        "*.tgz",
        "*.7z",
        "*.png",
        "*.jpg",
        "*.jpeg",
        "*.gif",
        "*.pdf",
        "*.odt",
        "*.docx",
        "*.xlsx",
    ],
    "secretScan": {
        "enabled": True,
        "maxFileBytes": 1_048_576,
        "entropyThreshold": 3.5,
        "failOn": "high",
        "triage": ".gost/triage.json",
        "history": True,
        "historyMaxCommits": 200,
        "historyMaxBytes": 20000000,
        "historyTimeoutSeconds": 120,
    },
    "sast": {
        "enabled": True,
        "failOn": "high",
        "triage": ".gost/triage.json",
        "external": [],
    },
    "deps": {
        "enabled": True,
        "failOnUnpinned": True,
        "failOn": "high",
        "online": False,
        "requirePinnedActions": True,
        "triage": ".gost/triage.json",
    },
    "antivirus": {
        "enabled": False,
        "report": "",
        "logs": [],
        "tool": "",
        "version": "",
        "database_date": "",
        "scanned_at": "",
        "target": "",
        "target_sha256": "",
        "commit": "",
        "result": "",
        "maxAgeDays": 365,
    },
    "dynamicAnalysis": {
        "enabled": False,
        "tools_report": "",
        "dynamic_report": "",
        "fuzz_report": "",
        "dynamic_log": "",
        "fuzz_log": "",
        "tools": [],
        "fuzz_seed": 0,
        "fuzz_iterations": 0,
        "fuzz_crashes": 0,
        "fuzz_hangs": 0,
        "fuzz_covered_lines": 0,
        "cases": 0,
        "dynamic_crashes": 0,
        "dynamic_hangs": 0,
        "scanned_at": "",
        "commit": "",
        "maxAgeDays": 365,
    },
    "buildAudit": {
        "enabled": False,
        "log": "",
        "report": "",
        "repeatability_report": "",
        "tool": "",
        "version": "",
        "commit": "",
        "archive_sha256": "",
        "built_at": "",
        "reproducible": True,
        "maxAgeDays": 365,
    },
    "sbom": {
        "enabled": True,
        "require": True,
        "path": "docs/security/SBOM.json",
        "defaults": {
            "attack_surface": "no",
            "security_function": "no",
        },
        "components": {},
    },
    "source": {
        "requireClean": True,
        "requireSignedTags": False,
        "signaturePolicy": "report",
    },
    "tests": {
        "command": [],
        "timeoutSeconds": 300,
        "required": False,
    },
    "build": {
        "command": [],
        "timeoutSeconds": 900,
        "required": False,
        "outputDir": "dist",
    },
    "release": {
        "requireSbom": True,
        "requireHashes": True,
    },
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _merge(base: dict, override: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config(root: Path) -> dict:
    """Читает .gost/config.json поверх значений по умолчанию."""
    path = root / ".gost" / "config.json"
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise GostError(f"{path}: не удалось прочитать JSON: {exc}") from exc
    else:
        data = {}
    if not isinstance(data, dict):
        raise GostError(f"{path}: ожидается JSON-объект")
    cfg = _merge(DEFAULTS, data)
    cfg["_root"] = str(root)
    cfg["_path"] = str(path)
    validate_config(cfg)
    return cfg


def save_config(root: Path, cfg: dict) -> Path:
    path = root / ".gost" / "config.json"
    clean = {k: v for k, v in cfg.items() if not k.startswith("_")}
    write_json(path, clean)
    return path


def _object(cfg: dict, key: str, *, required: bool = False) -> dict:
    value = cfg.get(key)
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise GostError(f"{key}: ожидается JSON-объект")
    return value


def profile(cfg: dict) -> str:
    project = _object(cfg, "project", required=True)
    value = str(project.get("profile", "P2")).upper()
    if value not in PROFILES:
        raise GostError(f"Неизвестный профиль {value}; допустимо: {', '.join(PROFILES)}")
    return value


def required_artifacts(cfg: dict) -> list[str]:
    configured = cfg.get("requiredArtifacts") or []
    if not isinstance(configured, list):
        raise GostError("requiredArtifacts: ожидается массив путей")
    if configured:
        return [str(x) for x in configured]
    return list(PROFILE_REQUIRED[profile(cfg)])


def validate_config(cfg: dict) -> None:
    profile(cfg)
    scope = _object(cfg, "scope")
    excluded = scope.get("exclude") or []
    if not isinstance(excluded, list):
        raise GostError("scope.exclude: ожидается массив объектов")
    for item in excluded:
        if not isinstance(item, dict):
            raise GostError("scope.exclude: элемент должен быть JSON-объектом")
        process = str(item.get("process", ""))
        if not process.startswith("5."):
            raise GostError(f"scope.exclude: некорректный номер процесса {process!r}")
        if not str(item.get("reason", "")).strip():
            raise GostError(f"scope.exclude: процесс {process} исключён без обоснования")
    for key in ("tests", "build"):
        section = _object(cfg, key)
        command = section.get("command") or []
        if command and (not isinstance(command, list) or not all(isinstance(x, str) for x in command)):
            raise GostError(f"{key}.command: ожидается массив строк (без shell)")
    for key in ("secretScan", "sast", "deps"):
        section = _object(cfg, key)
        fail_on = section.get("failOn", "high")
        if fail_on not in SEVERITY_ORDER:
            raise GostError(f"{key}.failOn: {fail_on!r}; допустимо: {', '.join(SEVERITY_ORDER)}")
    organizational = cfg.get("organizational") or {}
    if not isinstance(organizational, dict):
        raise GostError("organizational: ожидается JSON-объект")
    for artifact, ref in organizational.items():
        if not (str(artifact).startswith("5.") or str(artifact).startswith("A.")):
            raise GostError(f"organizational: некорректный номер артефакта {artifact!r}")
        if not str(ref).strip():
            raise GostError(f"organizational: для {artifact} не указан документ")
    dynamic = cfg.get("dynamicAnalysis") or {}
    if not isinstance(dynamic, dict):
        raise GostError("dynamicAnalysis: ожидается JSON-объект")
    if dynamic.get("enabled"):
        for field in (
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
        ):
            value = dynamic.get(field)
            if value is None or (isinstance(value, str) and not value.strip()):
                raise GostError(f"dynamicAnalysis.{field}: обязательное поле при enabled=true")
        if not isinstance(dynamic.get("tools"), list) or not dynamic.get("tools"):
            raise GostError("dynamicAnalysis.tools: ожидается непустой массив строк")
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
            if not isinstance(dynamic.get(field), int):
                raise GostError(f"dynamicAnalysis.{field}: ожидается целое число")

    build_audit = cfg.get("buildAudit") or {}
    if not isinstance(build_audit, dict):
        raise GostError("buildAudit: ожидается JSON-объект")
    if build_audit.get("enabled"):
        for field in (
            "log",
            "report",
            "repeatability_report",
            "tool",
            "version",
            "commit",
            "archive_sha256",
            "built_at",
        ):
            value = build_audit.get(field)
            if value is None or (isinstance(value, str) and not value.strip()):
                raise GostError(f"buildAudit.{field}: обязательное поле при enabled=true")
        if not isinstance(build_audit.get("reproducible", True), bool):
            raise GostError("buildAudit.reproducible: ожидается true или false")
        try:
            max_age = int(build_audit.get("maxAgeDays", 365))
        except (TypeError, ValueError, OverflowError) as exc:
            raise GostError("buildAudit.maxAgeDays: ожидается целое число") from exc
        if max_age <= 0:
            raise GostError("buildAudit.maxAgeDays: должно быть больше нуля")

    antivirus = cfg.get("antivirus") or {}
    if not isinstance(antivirus, dict):
        raise GostError("antivirus: ожидается JSON-объект")
    if antivirus.get("enabled"):
        for field in (
            "report",
            "tool",
            "version",
            "database_date",
            "scanned_at",
            "target",
            "target_sha256",
            "result",
            "commit",
        ):
            if not str(antivirus.get(field, "")).strip():
                raise GostError(f"antivirus.{field}: обязательное поле при enabled=true")
        try:
            max_age = int(antivirus.get("maxAgeDays", 365))
        except (TypeError, ValueError, OverflowError) as exc:
            raise GostError("antivirus.maxAgeDays: ожидается целое число") from exc
        if max_age <= 0:
            raise GostError("antivirus.maxAgeDays: должно быть больше нуля")
        logs = antivirus.get("logs", [])
        if (
            not isinstance(logs, list)
            or not logs
            or not all(isinstance(item, str) and item.strip() for item in logs)
        ):
            raise GostError("antivirus.logs: ожидается непустой массив строк")


def severity_at_or_above(value: str, threshold: str) -> bool:
    if threshold == "info":
        return True
    if value not in SEVERITY_ORDER or threshold not in SEVERITY_ORDER:
        return False
    return SEVERITY_ORDER.index(value) <= SEVERITY_ORDER.index(threshold)
