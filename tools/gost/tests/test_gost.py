"""Тесты gost-gate: модель, состояния P/N/F, разметка, проверки, шлюз."""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOL_DIR = Path(__file__).resolve().parents[1]
TOOLKIT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(TOOL_DIR))

import gost  # noqa: E402
from gostlib import antivirus as antivirus_mod  # noqa: E402
from gostlib import buildaudit as buildaudit_mod  # noqa: E402
from gostlib import deps as deps_mod  # noqa: E402
from gostlib import dynamic as dynamic_mod  # noqa: E402
from gostlib import sast as sast_mod  # noqa: E402
from gostlib import sbom as sbom_mod  # noqa: E402
from gostlib import secrets as secrets_mod  # noqa: E402
from gostlib.config import DEFAULTS, validate_config  # noqa: E402
from gostlib.model import Model, empty_manifest  # noqa: E402
from gostlib import source as source_mod  # noqa: E402
from gostlib import triage as triage_mod  # noqa: E402
from gostlib.triage import Entry, Triage  # noqa: E402
import training_check  # noqa: E402
import fuzz  # noqa: E402
from gostlib.util import (  # noqa: E402
    GostError,
    ensure_within,
    iter_files,
    sha256_text,
)


def _today_utc() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def _future(days: int = 30) -> str:
    return (_today_utc() + dt.timedelta(days=days)).isoformat()


def _past(days: int = 1) -> str:
    return (_today_utc() - dt.timedelta(days=days)).isoformat()


def _aws_key() -> str:
    return "AKIA" + "A" * 16


def _private_key() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


class TempProject(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="gost-test-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def init_project(self, *extra: str) -> int:
        return gost.main(
            [
                "--root",
                str(self.root),
                "init",
                "--project",
                "Test Project",
                "--owner",
                "Tester",
                *extra,
            ]
        )

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path


class ModelTests(unittest.TestCase):
    def test_stats_and_validation(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        stats = model.stats()
        self.assertEqual(stats["processes"], 25)
        self.assertEqual(stats["requirements"], 118)
        self.assertEqual(stats["artifacts"], 98)
        self.assertEqual(stats["mandatory"], 110)
        self.assertIn("5.20.3.4", model.artifact)
        self.assertIn("A.1.3.1", model.artifact)
        self.assertGreater(stats["edges"], 0)

    def test_5_24_3_2_is_optional(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        self.assertEqual(model.version, "0.1.1")
        self.assertEqual(model.artifact["5.24.3.2"].content, "optional")
        process = model.process["5.24"]
        required = [a.id for a in process.required_artifacts]
        self.assertNotIn("5.24.3.2", required)
        self.assertIn("5.24.3.1", required)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {aid: {"state": "P"} for aid in model.artifact}
        manifest["artifacts"]["5.24.3.2"]["state"] = "N"
        report = model.evaluate(manifest)
        result = next(p for p in report.processes if p.id == "5.24")
        self.assertEqual(result.status, "confirmed")
        self.assertIn("5.24.3.2", result.optional_missing)
        self.assertEqual(report.overall, "confirmed")

        manifest["artifacts"]["5.24.3.1"]["state"] = "N"
        report = model.evaluate(manifest)
        result = next(p for p in report.processes if p.id == "5.24")
        self.assertEqual(result.status, "missing")
        self.assertIn("5.24.3.1", result.missing)
        self.assertEqual(report.overall, "missing")

    def test_p_n_f_and_exclusion(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {aid: {"state": "P"} for aid in model.artifact}
        report = model.evaluate(manifest)
        self.assertEqual(report.overall, "confirmed")
        self.assertEqual(report.counts.get("confirmed"), 25)

        manifest["artifacts"]["5.1.3.1"]["state"] = "N"
        report = model.evaluate(manifest)
        self.assertEqual(report.overall, "missing")
        first = next(p for p in report.processes if p.id == "5.1")
        self.assertEqual(first.status, "missing")
        self.assertIn("5.1.3.1", first.missing)

        manifest["artifacts"]["5.1.3.1"]["state"] = "F"
        report = model.evaluate(manifest)
        self.assertEqual(report.overall, "refuted")
        first = next(p for p in report.processes if p.id == "5.1")
        self.assertEqual(first.status, "refuted")
        self.assertIn("5.1.3.1", first.refuted)

        manifest["artifacts"]["5.1.3.1"]["state"] = "P"
        report = model.evaluate(manifest, excluded=["5.1"])
        first = next(p for p in report.processes if p.id == "5.1")
        self.assertEqual(first.status, "excluded")
        self.assertEqual(report.overall, "confirmed")

    def test_cross_process_impact(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {aid: {"state": "P"} for aid in model.artifact}
        manifest["artifacts"]["5.6.3.2"]["state"] = "N"
        report = model.evaluate(manifest)
        impacts = {(item.requirement, item.artifact, item.state) for item in report.impacts}
        self.assertIn(("5.7.2.1", "5.6.3.2", "N"), impacts)

    def test_invalid_state_rejected(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {"5.1.3.1": {"state": "X"}}
        with self.assertRaises(GostError):
            model.evaluate(manifest)

    def test_unknown_artifact_rejected(self) -> None:
        model = Model.load(TOOLKIT_ROOT)
        manifest = empty_manifest("test")
        manifest["artifacts"] = {"5.99.3.1": {"state": "P"}}
        with self.assertRaises(GostError):
            model.evaluate(manifest)


class TriageTests(unittest.TestCase):
    def test_valid_entry_and_expired_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text(
                json.dumps(
                    {
                        "sast": [
                            {
                                "rule": "py-eval",
                                "path": "a.py",
                                "verdict": "false_positive",
                                "reason": "тестовый ввод",
                                "until": _future(),
                            },
                            {
                                "rule": "py-exec",
                                "path": "b.py",
                                "verdict": "accepted",
                                "reason": "ограниченный ввод",
                                "until": _past(),
                            },
                        ]
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            triage = Triage.load(path)
            self.assertEqual(len(triage.entries), 2)
            entry, expired = triage.sast("py-eval", "a.py", 1)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.verdict, "false_positive")
            self.assertEqual(expired, [])
            entry, expired = triage.sast("py-exec", "b.py", 1)
            self.assertIsNone(entry)
            self.assertEqual(len(expired), 1)
            self.assertEqual(expired[0].verdict, "accepted")

    def test_truncated_json_raises_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text('{"sast": [', encoding="utf-8")
            with self.assertRaises(GostError):
                Triage.load(path)

    def test_requires_until_for_non_confirmed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text(
                json.dumps({"sast": [{"rule": "py-eval", "path": "a.py", "verdict": "accepted", "reason": "x"}]}),
                encoding="utf-8",
            )
            with self.assertRaises(GostError):
                Triage.load(path)

    def test_too_far_until_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "triage.json"
            path.write_text(
                json.dumps(
                    {
                        "sast": [
                            {
                                "rule": "py-eval",
                                "path": "a.py",
                                "verdict": "accepted",
                                "reason": "x",
                                "until": _future(500),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(GostError):
                Triage.load(path)

    def test_false_positive_suppresses_sast(self) -> None:
        text = "ev" + "al(value)"
        triage = Triage(
            [
                Entry(
                    "sast",
                    "false_positive",
                    "проверено",
                    rule="py-eval",
                    path="a.py",
                    until=dt.date.today() + dt.timedelta(days=10),
                )
            ]
        )
        findings, expired = sast_mod.scan_text(text, "a.py", ".py", triage)
        self.assertEqual(findings, [])
        self.assertEqual(expired, [])


class SecretTests(unittest.TestCase):
    def test_aws_and_private_key_are_detected_and_redacted(self) -> None:
        text = f"key = {_aws_key()}\n{_private_key()}\n"
        findings, suppressed, expired = secrets_mod.scan_text(text, "a.py", 3.5, Triage([]))
        rules = {item.rule for item in findings}
        self.assertIn("aws-access-key", rules)
        self.assertIn("private-key", rules)
        self.assertEqual(suppressed, [])
        self.assertEqual(expired, [])
        for item in findings:
            self.assertNotIn(_aws_key(), item.preview)

    def test_generic_assignment(self) -> None:
        text = "pass" + "word = \"" + "Q7v!m2Lp#9Rt" + "\"\n"
        findings, _, _ = secrets_mod.scan_text(text, "a.py", 3.0, Triage([]))
        self.assertTrue(any(item.rule == "generic-assignment" for item in findings))

    def test_triage_suppresses_secret(self) -> None:
        text = "key = " + _aws_key() + "\n"
        findings, _, _ = secrets_mod.scan_text(text, "a.py", 3.5, Triage([]))
        fingerprint = findings[0].fingerprint
        triage = Triage(
            [
                Entry(
                    "secret",
                    "false_positive",
                    "тестовое значение",
                    rule="aws-access-key",
                    path="a.py",
                    fingerprint=fingerprint,
                    until=dt.date.today() + dt.timedelta(days=10),
                )
            ]
        )
        findings, suppressed, _ = secrets_mod.scan_text(text, "a.py", 3.5, triage)
        self.assertEqual(findings, [])
        self.assertEqual(len(suppressed), 1)


class SastTests(unittest.TestCase):
    def test_eval_and_shell(self) -> None:
        text = "ev" + "al(user_input)\n" + "run(shell" + "=True)\n"
        findings, expired = sast_mod.scan_text(text, "a.py", ".py", Triage([]))
        rules = {item.rule for item in findings}
        self.assertIn("py-eval", rules)
        self.assertIn("py-shell-true", rules)
        self.assertEqual(expired, [])

    def test_js_child_process(self) -> None:
        text = "child_process." + "ex" + "ec(" + "cmd)\n"
        findings, _ = sast_mod.scan_text(text, "a.js", ".js", Triage([]))
        self.assertTrue(any(item.rule == "js-child-exec" for item in findings))


class SastExternalTests(TempProject):
    def test_missing_external_report_is_blocker(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["sast"]["external"] = [{"tool": "bandit", "path": "reports/bandit.json"}]
        result = sast_mod.scan(self.root, cfg, Triage([]))
        self.assertEqual(result["external"]["tools"], [])
        self.assertTrue(result["external"]["missing"])

        self.assertEqual(self.init_project(), 0)
        cfg_path = self.root / ".gost/config.json"
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        data["sast"]["external"] = [{"tool": "bandit", "path": "reports/bandit.json"}]
        cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        gate_result = gost.gate_mod.run(self.root)
        self.assertFalse(gate_result["ok"])
        self.assertTrue(any("внешних анализаторов" in item for item in gate_result["blockers"]))
        self.assertEqual(gate_result["manifest"]["artifacts"]["5.10.3.4"]["state"], "F")


class DependencyTests(TempProject):
    def test_inventory_and_unpinned(self) -> None:
        self.write("requirements.txt", "requests==2.31.0\nflask>=2.0\n")
        cfg = copy.deepcopy(DEFAULTS)
        data = deps_mod.inventory(self.root, cfg)
        names = {item["name"] for item in data["components"]}
        self.assertIn("requests", names)
        self.assertIn("flask", names)
        issues = [item for item in data["issues"] if item.kind == "unpinned-dependency"]
        self.assertTrue(any(item.package == "flask" for item in issues))

    def test_workflow_action_pinning(self) -> None:
        sha = "a" * 40
        self.write(
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            f"      - uses: actions/setup-python@{sha}\n",
        )
        cfg = copy.deepcopy(DEFAULTS)
        data = deps_mod.inventory(self.root, cfg)
        issues = [item for item in data["issues"] if item.kind == "unpinned-action"]
        self.assertEqual(len(issues), 1)
        self.assertIn("actions/checkout", issues[0].package)

    def test_pyproject(self) -> None:
        self.write(
            "pyproject.toml",
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n"
            "dependencies = [\"requests==2.31.0\", \"click>=8\"]\n",
        )
        cfg = copy.deepcopy(DEFAULTS)
        data = deps_mod.inventory(self.root, cfg)
        names = {item["name"] for item in data["components"]}
        self.assertIn("requests", names)
        self.assertIn("click", names)


class SbomTests(TempProject):
    def test_build_and_validate(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["project"]["name"] = "Demo"
        cfg["project"]["version"] = "1.2.3"
        components = [
            {
                "name": "requests",
                "version": "2.31.0",
                "ecosystem": "pypi",
                "purl": "pkg:pypi/requests@2.31.0",
                "direct": True,
            }
        ]
        data, warnings = sbom_mod.build(self.root, cfg, components)
        self.assertEqual(data["specVersion"], "1.6")
        self.assertEqual(sbom_mod.validate(data), [])
        properties = {item["name"] for item in data["components"][0]["properties"]}
        self.assertIn("GOST:attack_surface", properties)
        self.assertIn("GOST:security_function", properties)
        self.assertIn("GOST:source_langs", properties)
        self.assertTrue(any("vcs" in item for item in warnings))

        cfg["sbom"]["components"] = {
            "pkg:pypi/requests@2.31.0": {
                "vcs": "https://github.com/psf/requests",
                "provided_by": "PyPI",
            }
        }
        data, warnings = sbom_mod.build(self.root, cfg, components)
        self.assertEqual(warnings, [])
        self.assertIn("externalReferences", data["components"][0])

    def test_invalid_purl_rejected(self) -> None:
        data = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "x", "version": "1"}]}
        self.assertTrue(sbom_mod.validate(data))

    def test_build_is_reproducible(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["project"]["name"] = "Demo"
        cfg["project"]["version"] = "1.2.3"
        components = [
            {
                "name": "requests",
                "version": "2.31.0",
                "ecosystem": "pypi",
                "purl": "pkg:pypi/requests@2.31.0",
                "direct": True,
            }
        ]
        first, _ = sbom_mod.build(self.root, cfg, components)
        second, _ = sbom_mod.build(self.root, cfg, components)
        self.assertEqual(first, second)
        self.assertNotIn("timestamp", first["metadata"])

    def test_hashes_exclude_reports(self) -> None:
        self.write("src/a.py", "print(1)\n")
        self.write(".gost/reports/run/report.json", "{}\n")
        cfg = copy.deepcopy(DEFAULTS)
        result = sbom_mod.write_hashes(self.root, cfg)
        text = (self.root / "docs/security/SHA256SUMS").read_text(encoding="utf-8")
        self.assertIn("src/a.py", text)
        self.assertNotIn(".gost/reports", text)
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["sha256"], sha256_text(text))

    def test_hashes_include_nested_build_and_sbom(self) -> None:
        self.write("src/a.py", "print(1)\n")
        self.write("build/root-only.txt", "not included\n")
        self.write("docs/security/build/audit.json", "{}\n")
        self.write("docs/security/SBOM.json", '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}\n')
        cfg = copy.deepcopy(DEFAULTS)
        result = sbom_mod.write_hashes(self.root, cfg)
        text = (self.root / "docs/security/SHA256SUMS").read_text(encoding="utf-8")
        self.assertIn("docs/security/build/audit.json", text)
        self.assertIn("docs/security/SBOM.json", text)
        self.assertNotIn("build/root-only.txt", text)
        self.assertEqual(result["files"], 3)

    def test_iter_files_prefix_exclusion(self) -> None:
        self.write("src/a.py", "print(1)\n")
        self.write(".gost/reports/run/report.json", "{}\n")
        self.write("build/root.txt", "x\n")
        self.write("docs/security/build/log.json", "{}\n")
        files = [
            p.relative_to(self.root).as_posix()
            for p in iter_files(self.root, exclude_dirs=[".gost/reports", "/build"])
        ]
        self.assertIn("src/a.py", files)
        self.assertIn("docs/security/build/log.json", files)
        self.assertNotIn(".gost/reports/run/report.json", files)
        self.assertNotIn("build/root.txt", files)


class ConfigAndPathTests(TempProject):
    def test_invalid_profile(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["project"]["profile"] = "PX"
        with self.assertRaises(GostError):
            validate_config(cfg)

    def test_exclusion_requires_reason(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["scope"]["exclude"] = [{"process": "5.1"}]
        with self.assertRaises(GostError):
            validate_config(cfg)

    def test_ensure_within(self) -> None:
        inside = ensure_within(self.root, self.root / "a" / "b.txt")
        self.assertTrue(str(inside).endswith("b.txt"))
        with self.assertRaises(GostError):
            ensure_within(self.root, self.root.parent / "outside.txt")

    def test_max_age_overflow_rejected(self) -> None:
        cfg = copy.deepcopy(DEFAULTS)
        cfg["antivirus"].update(
            {
                "enabled": True,
                "report": "docs/security/ANTIVIRUS-REPORT.md",
                "logs": ["docs/security/antivirus/scan.txt"],
                "tool": "Dr.Web",
                "version": "12.0",
                "database_date": dt.date.today().isoformat(),
                "scanned_at": dt.date.today().isoformat(),
                "target": "dist/app.zip",
                "target_sha256": "a" * 64,
                "commit": "a" * 40,
                "result": "clean",
                "maxAgeDays": float("inf"),
            }
        )
        with self.assertRaises(GostError):
            validate_config(cfg)

    def test_source_git_status_failure_is_refuted(self) -> None:
        orig = source_mod._git

        def fake(root, args, timeout=120):  # type: ignore[no-untyped-def]
            if args[:1] == ["status"]:
                return subprocess.CompletedProcess(["git"], 128, b"", b"fatal: status failed")
            if args[:1] == ["rev-parse"] and len(args) > 1 and args[1] == "--is-inside-work-tree":
                return subprocess.CompletedProcess(["git"], 0, b"true\n", b"")
            if args[:1] == ["rev-parse"] and len(args) > 1 and args[1] == "HEAD":
                return subprocess.CompletedProcess(["git"], 0, b"d" * 40 + b"\n", b"")
            if args[:1] == ["rev-parse"] and len(args) > 1 and args[1] == "HEAD^{tree}":
                return subprocess.CompletedProcess(["git"], 0, b"e" * 40 + b"\n", b"")
            if args[:1] == ["log"]:
                return subprocess.CompletedProcess(["git"], 0, b"N\n", b"")
            return subprocess.CompletedProcess(["git"], 0, b"", b"")

        with mock.patch.object(source_mod, "_git", side_effect=fake):
            result = source_mod.collect(self.root, {"source": {"requireClean": True}})
        self.assertEqual(result["state_5_14_3_3"], "F")
        self.assertTrue(any("status" in item for item in result["problems"]))
        self.assertFalse(result["clean"])


class AntivirusTests(TempProject):
    def _config(self) -> dict:
        sha = "a" * 64
        commit = "a" * 40
        today = dt.date.today().isoformat()
        self.write(
            "docs/security/ANTIVIRUS-REPORT.md",
            f"Средство: Dr.Web 12.0\nКоммит: {commit}\nДата: {today}\n"
            f"Объект: app.zip\nSHA-256: {sha}\nРезультат: clean\n",
        )
        self.write(
            "docs/security/antivirus/scan.txt",
            "Scan session started\nTotal 1 file are clean\nThere are no infected objects detected\n",
        )
        cfg = copy.deepcopy(DEFAULTS)
        cfg["antivirus"].update(
            {
                "enabled": True,
                "report": "docs/security/ANTIVIRUS-REPORT.md",
                "logs": ["docs/security/antivirus/scan.txt"],
                "tool": "Dr.Web",
                "version": "12.0",
                "database_date": today,
                "scanned_at": today,
                "target": "dist/app.zip",
                "target_sha256": sha,
                "commit": commit,
                "result": "clean",
            }
        )
        return cfg

    def test_clean_report_marks_p(self) -> None:
        result = antivirus_mod.check(self.root, self._config())
        self.assertEqual(result["state"], "P")
        self.assertEqual(result["problems"], [])

    def test_infected_report_marks_f(self) -> None:
        cfg = self._config()
        cfg["antivirus"]["result"] = "infected"
        result = antivirus_mod.check(self.root, cfg)
        self.assertEqual(result["state"], "F")
        self.assertTrue(result["problems"])

    def test_expired_and_missing_report_are_problems(self) -> None:
        cfg = self._config()
        cfg["antivirus"]["scanned_at"] = _past(400)
        result = antivirus_mod.check(self.root, cfg)
        self.assertEqual(result["state"], "N")
        self.assertTrue(any("устарел" in item for item in result["problems"]))
        cfg = self._config()
        cfg["antivirus"]["report"] = "docs/security/missing.md"
        result = antivirus_mod.check(self.root, cfg)
        self.assertEqual(result["state"], "N")
        self.assertTrue(any("не найден" in item for item in result["problems"]))

    def test_missing_logs_are_problems(self) -> None:
        cfg = self._config()
        cfg["antivirus"]["logs"] = []
        result = antivirus_mod.check(self.root, cfg)
        self.assertEqual(result["state"], "N")
        self.assertTrue(any("logs" in item for item in result["problems"]))

    def test_log_without_clean_marker_is_problem(self) -> None:
        cfg = self._config()
        self.write("docs/security/antivirus/scan.txt", "Scan session started\n")
        result = antivirus_mod.check(self.root, cfg)
        self.assertEqual(result["state"], "N")
        self.assertTrue(any("подтверждения чистого результата" in item for item in result["problems"]))


class DynamicAnalysisTests(TempProject):
    def _config(self) -> dict:
        today = dt.date.today().isoformat()
        commit = "b" * 40
        self.write(
            "docs/security/DYNAMIC-ANALYSIS.md",
            "Python 3.15.2\ngost-dynamic-check 1.0.0\ngost-fuzz 1.0.0\n" + today + "\n",
        )
        self.write(
            "docs/security/DYNAMIC-ANALYSIS-REPORT.md",
            "gost-dynamic-check\n" + today + "\n" + commit + "\n",
        )
        self.write(
            "docs/security/FUZZ-REPORT.md",
            "gost-fuzz\nseed 20261226\niterations 5000\n" + today + "\n" + commit + "\n",
        )
        self.write(
            "docs/security/dynamic/dynamic.json",
            json.dumps(
                {"tool": "gost-dynamic-check", "commit": commit, "cases": 11, "crashes": 0, "hangs": 0}
            ),
        )
        self.write(
            "docs/security/dynamic/fuzz.json",
            json.dumps(
                {
                    "tool": "gost-fuzz",
                    "commit": commit,
                    "seed": 20261226,
                    "iterations": 5000,
                    "crashes": 0,
                    "hangs": 0,
                    "covered_lines": 190,
                }
            ),
        )
        cfg = copy.deepcopy(DEFAULTS)
        cfg["dynamicAnalysis"].update(
            {
                "enabled": True,
                "tools_report": "docs/security/DYNAMIC-ANALYSIS.md",
                "dynamic_report": "docs/security/DYNAMIC-ANALYSIS-REPORT.md",
                "fuzz_report": "docs/security/FUZZ-REPORT.md",
                "dynamic_log": "docs/security/dynamic/dynamic.json",
                "fuzz_log": "docs/security/dynamic/fuzz.json",
                "tools": ["Python 3.15.2", "gost-dynamic-check 1.0.0", "gost-fuzz 1.0.0"],
                "fuzz_seed": 20261226,
                "fuzz_iterations": 5000,
                "fuzz_crashes": 0,
                "fuzz_hangs": 0,
                "fuzz_covered_lines": 190,
                "cases": 11,
                "dynamic_crashes": 0,
                "dynamic_hangs": 0,
                "scanned_at": today,
                "commit": commit,
            }
        )
        return cfg

    def test_clean_reports_mark_p(self) -> None:
        result = dynamic_mod.check(self.root, self._config())
        self.assertEqual(result["problems"], [])
        for artifact in ("5.11.3.2", "5.11.3.5", "5.11.3.6"):
            self.assertEqual(result["states"][artifact]["state"], "P")

    def test_crashes_mark_f(self) -> None:
        cfg = self._config()
        cfg["dynamicAnalysis"]["fuzz_crashes"] = 1
        self.write(
            "docs/security/dynamic/fuzz.json",
            json.dumps(
                {
                    "seed": 20261226,
                    "iterations": 5000,
                    "crashes": 1,
                    "hangs": 0,
                    "covered_lines": 190,
                }
            ),
        )
        result = dynamic_mod.check(self.root, cfg)
        self.assertEqual(result["states"]["5.11.3.6"]["state"], "F")
        self.assertTrue(result["problems"])

    def test_missing_report_marks_n(self) -> None:
        cfg = self._config()
        cfg["dynamicAnalysis"]["fuzz_report"] = "docs/security/missing.md"
        result = dynamic_mod.check(self.root, cfg)
        self.assertEqual(result["states"]["5.11.3.6"]["state"], "N")
        self.assertTrue(any("не найден" in item for item in result["problems"]))


class BuildAuditTests(TempProject):
    SHA = "c" * 64
    COMMIT = "d" * 40

    def _config(self) -> dict:
        today = dt.date.today().isoformat()
        self.write(
            "docs/security/BUILD-AUDIT-REPORT.md",
            f"gost-build 1.0.0\nversion 1.0.0\n{self.COMMIT}\n{today}\n",
        )
        self.write(
            "docs/security/BUILD-REPRODUCIBILITY.md",
            f"gost-build 1.0.0\n{today}\n{self.SHA}\n",
        )
        log = {
            "tool": "gost-build 1.0.0",
            "version": "1.0.0",
            "commit": self.COMMIT,
            "started_at": f"{today}T10:00:00Z",
            "finished_at": f"{today}T10:00:05Z",
            "working_tree_clean": True,
            "result": "pass",
            "steps": [
                {"name": name, "status": "ok"}
                for name in ("prepare", "archive", "extract", "tests", "verify")
            ],
            "artifacts": [{"path": "dist/gost-56939-secure-sdlc.zip", "sha256": self.SHA}],
            "security_events": ["рабочее дерево чистое"],
            "reproducibility": {"runs": 2, "identical": True, "hashes": [self.SHA, self.SHA]},
        }
        self.write("docs/security/build/2026-12-26-build.json", json.dumps(log))
        cfg = copy.deepcopy(DEFAULTS)
        cfg["buildAudit"].update(
            {
                "enabled": True,
                "log": "docs/security/build/2026-12-26-build.json",
                "report": "docs/security/BUILD-AUDIT-REPORT.md",
                "repeatability_report": "docs/security/BUILD-REPRODUCIBILITY.md",
                "tool": "gost-build 1.0.0",
                "version": "1.0.0",
                "commit": self.COMMIT,
                "archive_sha256": self.SHA,
                "built_at": today,
            }
        )
        return cfg

    def test_clean_log_marks_p(self) -> None:
        result = buildaudit_mod.check(self.root, self._config())
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["states"]["5.13.3.4"]["state"], "P")
        self.assertEqual(result["states"]["5.13.3.6"]["state"], "P")

    def test_reproducibility_mismatch_marks_n(self) -> None:
        cfg = self._config()
        log_path = self.root / cfg["buildAudit"]["log"]
        log = json.loads(log_path.read_text(encoding="utf-8"))
        log["reproducibility"] = {"runs": 2, "identical": False, "hashes": [self.SHA, "e" * 64]}
        log_path.write_text(json.dumps(log), encoding="utf-8", newline="\n")
        result = buildaudit_mod.check(self.root, cfg)
        self.assertEqual(result["states"]["5.13.3.6"]["state"], "N")
        self.assertTrue(result["problems"])

    def test_missing_report_marks_n(self) -> None:
        cfg = self._config()
        cfg["buildAudit"]["report"] = "docs/security/missing.md"
        result = buildaudit_mod.check(self.root, cfg)
        self.assertEqual(result["states"]["5.13.3.4"]["state"], "N")
        self.assertTrue(any("не найден" in item for item in result["problems"]))


class TrainingCheckTests(TempProject):
    QUIZ = TOOLKIT_ROOT / "docs" / "security" / "TRAINING-QUIZ.md"

    def test_parse_quiz(self) -> None:
        questions, answers = training_check.parse_quiz(self.QUIZ)
        self.assertEqual(len(questions), 25)
        self.assertEqual(len(answers), 25)
        for item in questions:
            self.assertEqual(set(item["options"]), {"A", "B", "C", "D"})
        self.assertEqual(answers[1][0], "B")

    def test_score_threshold(self) -> None:
        _, answers = training_check.parse_quiz(self.QUIZ)
        all_correct = {number: value[0] for number, value in answers.items()}
        passed = training_check.score_answers(answers, all_correct)
        self.assertTrue(passed["quiz_passed"])
        self.assertEqual(passed["correct"], 25)
        almost = dict(all_correct)
        for number in list(almost)[:6]:
            almost[number] = "A" if almost[number] != "A" else "B"
        failed = training_check.score_answers(answers, almost)
        self.assertFalse(failed["quiz_passed"])
        self.assertEqual(failed["correct"], 19)

    def test_cli_writes_record(self) -> None:
        _, answers = training_check.parse_quiz(self.QUIZ)
        inputs = iter([answers[number][0] for number in sorted(answers)] + ["да"])
        with contextlib.redirect_stdout(io.StringIO()):
            code = training_check.main(
                [
                    "--root",
                    str(self.root),
                    "--quiz",
                    str(self.QUIZ),
                    "--name",
                    "Tester",
                ],
                input_func=lambda _prompt: next(inputs),
            )
        self.assertEqual(code, 0)
        records = list((self.root / "docs" / "security" / "training").glob("*-knowledge-check.json"))
        self.assertEqual(len(records), 1)
        data = json.loads(records[0].read_text(encoding="utf-8"))
        self.assertTrue(data["passed"])
        self.assertEqual(data["correct"], 25)
        self.assertEqual(data["participant"], "Tester")
        self.assertIn("| Tester |", data["journal_row"])

    def test_prepare_patch_on_pass(self) -> None:
        self.write(
            ".gost/config.json",
            json.dumps(
                {
                    "organizational": {
                        "5.2.3.1": "docs/security/TRAINING.md",
                        "5.2.3.2": "docs/security/TRAINING.md",
                        "5.2.3.5": "docs/security/TRAINING.md",
                    }
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
        )
        before = (self.root / ".gost/config.json").read_text(encoding="utf-8")
        _, answers = training_check.parse_quiz(self.QUIZ)
        inputs = iter([answers[number][0] for number in sorted(answers)] + ["да"])
        with contextlib.redirect_stdout(io.StringIO()):
            code = training_check.main(
                [
                    "--root",
                    str(self.root),
                    "--quiz",
                    str(self.QUIZ),
                    "--name",
                    "Tester",
                    "--prepare-patch",
                ],
                input_func=lambda _prompt: next(inputs),
            )
        self.assertEqual(code, 0)
        records = list((self.root / "docs" / "security" / "training").glob("*-knowledge-check.json"))
        patches = list((self.root / "docs" / "security" / "training").glob("*-config.patch"))
        self.assertEqual(len(records), 1)
        self.assertEqual(len(patches), 1)
        data = json.loads(records[0].read_text(encoding="utf-8"))
        self.assertEqual(data["config_patch"], patches[0].relative_to(self.root).as_posix())
        patch_text = patches[0].read_text(encoding="utf-8")
        self.assertIn('+    "5.2.3.3": "docs/security/training/', patch_text)
        self.assertIn('+    "5.2.3.4": "docs/security/training/', patch_text)
        self.assertTrue(data["quiz_file"])
        self.assertEqual((self.root / ".gost/config.json").read_text(encoding="utf-8"), before)

    def test_cli_failed_quiz_records_failure(self) -> None:
        _, answers = training_check.parse_quiz(self.QUIZ)
        wrong = {number: ("A" if answers[number][0] != "A" else "B") for number in range(1, 7)}
        responses = [wrong.get(number, answers[number][0]) for number in sorted(answers)] + ["да"]
        inputs = iter(responses)
        with contextlib.redirect_stdout(io.StringIO()):
            code = training_check.main(
                [
                    "--root",
                    str(self.root),
                    "--quiz",
                    str(self.QUIZ),
                    "--name",
                    "Tester",
                ],
                input_func=lambda _prompt: next(inputs),
            )
        self.assertEqual(code, 1)
        records = list((self.root / "docs" / "security" / "training").glob("*-knowledge-check.json"))
        self.assertEqual(len(records), 1)
        data = json.loads(records[0].read_text(encoding="utf-8"))
        self.assertFalse(data["passed"])
        self.assertEqual(data["correct"], 19)
        self.assertFalse(list((self.root / "docs" / "security" / "training").glob("*-config.patch")))


class GateTests(TempProject):
    def test_init_and_gate_pass(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.assertTrue((self.root / "SECURITY.md").is_file())
        self.assertTrue((self.root / "docs/security/ORG-POLICIES.md").is_file())
        result = gost.gate_mod.run(self.root)
        self.assertTrue(result["ok"], result["blockers"])
        self.assertIn("report.md", result["report_paths"]["markdown"])
        self.assertTrue((self.root / result["report_paths"]["markdown"]).is_file())
        self.assertTrue((self.root / "docs/security/SBOM.json").is_file())
        self.assertTrue((self.root / "docs/security/SHA256SUMS").is_file())

    def test_secret_blocks_gate(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.write("src/config.py", "key = " + _aws_key() + "\n")
        result = gost.gate_mod.run(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("секрет" in item.lower() for item in result["blockers"]))

    def test_antivirus_report_marks_5_17_3_5_p(self) -> None:
        self.assertEqual(self.init_project(), 0)
        sha = "b" * 64
        commit = "b" * 40
        today = dt.date.today().isoformat()
        self.write(
            "docs/security/ANTIVIRUS-REPORT.md",
            f"Dr.Web 12.0\n{sha}\n{commit}\n{today}\napp.zip\nclean\n",
        )
        self.write(
            "docs/security/antivirus/scan.txt",
            "Scan session started\nTotal 1 file are clean\nThere are no infected objects detected\n",
        )
        cfg_path = self.root / ".gost/config.json"
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        data["antivirus"] = {
            "enabled": True,
            "report": "docs/security/ANTIVIRUS-REPORT.md",
            "logs": ["docs/security/antivirus/scan.txt"],
            "tool": "Dr.Web",
            "version": "12.0",
            "database_date": today,
            "scanned_at": today,
            "target": "dist/app.zip",
            "target_sha256": sha,
            "commit": commit,
            "result": "clean",
        }
        cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        result = gost.gate_mod.run(self.root)
        self.assertTrue(result["ok"], result["blockers"])
        self.assertEqual(result["manifest"]["artifacts"]["5.17.3.5"]["state"], "P")

    def test_dynamic_analysis_marks_5_11_p(self) -> None:
        self.assertEqual(self.init_project(), 0)
        today = dt.date.today().isoformat()
        commit = "c" * 40
        self.write(
            "docs/security/DYNAMIC-ANALYSIS.md",
            "Python 3.15.2\ngost-dynamic-check 1.0.0\ngost-fuzz 1.0.0\n" + today,
        )
        self.write("docs/security/DYNAMIC-ANALYSIS-REPORT.md", "gost-dynamic-check\n" + today + "\n" + commit)
        self.write("docs/security/FUZZ-REPORT.md", "gost-fuzz\nseed 20261226\niterations 5000\n" + today + "\n" + commit)
        self.write(
            "docs/security/dynamic/dynamic.json",
            json.dumps({"commit": commit, "cases": 11, "crashes": 0, "hangs": 0}),
        )
        self.write(
            "docs/security/dynamic/fuzz.json",
            json.dumps(
                {
                    "commit": commit,
                    "seed": 20261226,
                    "iterations": 5000,
                    "crashes": 0,
                    "hangs": 0,
                    "covered_lines": 190,
                }
            ),
        )
        cfg_path = self.root / ".gost/config.json"
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        data["dynamicAnalysis"] = {
            "enabled": True,
            "tools_report": "docs/security/DYNAMIC-ANALYSIS.md",
            "dynamic_report": "docs/security/DYNAMIC-ANALYSIS-REPORT.md",
            "fuzz_report": "docs/security/FUZZ-REPORT.md",
            "dynamic_log": "docs/security/dynamic/dynamic.json",
            "fuzz_log": "docs/security/dynamic/fuzz.json",
            "tools": ["Python 3.15.2", "gost-dynamic-check 1.0.0", "gost-fuzz 1.0.0"],
            "fuzz_seed": 20261226,
            "fuzz_iterations": 5000,
            "fuzz_crashes": 0,
            "fuzz_hangs": 0,
            "fuzz_covered_lines": 190,
            "cases": 11,
            "dynamic_crashes": 0,
            "dynamic_hangs": 0,
            "scanned_at": today,
            "commit": commit,
        }
        cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        result = gost.gate_mod.run(self.root)
        self.assertTrue(result["ok"], result["blockers"])
        for artifact in ("5.11.3.2", "5.11.3.5", "5.11.3.6"):
            self.assertEqual(result["manifest"]["artifacts"][artifact]["state"], "P")
        process = next(p for p in result["evidence"]["processes"] if p["id"] == "5.11")
        self.assertEqual(process["status"], "confirmed")

    def test_build_audit_marks_5_13_p(self) -> None:
        self.assertEqual(self.init_project(), 0)
        today = dt.date.today().isoformat()
        sha = "c" * 64
        commit = "d" * 40
        self.write("docs/security/BUILD-AUDIT-REPORT.md", f"gost-build 1.0.0\n1.0.0\n{commit}\n{today}\n")
        self.write("docs/security/BUILD-REPRODUCIBILITY.md", f"gost-build 1.0.0\n{today}\n{sha}\n")
        log = {
            "tool": "gost-build 1.0.0",
            "version": "1.0.0",
            "commit": commit,
            "started_at": f"{today}T10:00:00Z",
            "finished_at": f"{today}T10:00:05Z",
            "working_tree_clean": True,
            "result": "pass",
            "steps": [
                {"name": name, "status": "ok"}
                for name in ("prepare", "archive", "extract", "tests", "verify")
            ],
            "artifacts": [{"path": "dist/gost-56939-secure-sdlc.zip", "sha256": sha}],
            "security_events": ["рабочее дерево чистое"],
            "reproducibility": {"runs": 2, "identical": True, "hashes": [sha, sha]},
        }
        self.write("docs/security/build/2026-12-26-build.json", json.dumps(log))
        cfg_path = self.root / ".gost/config.json"
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        data["buildAudit"] = {
            "enabled": True,
            "log": "docs/security/build/2026-12-26-build.json",
            "report": "docs/security/BUILD-AUDIT-REPORT.md",
            "repeatability_report": "docs/security/BUILD-REPRODUCIBILITY.md",
            "tool": "gost-build 1.0.0",
            "version": "1.0.0",
            "commit": commit,
            "archive_sha256": sha,
            "built_at": today,
            "reproducible": True,
        }
        cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        result = gost.gate_mod.run(self.root)
        self.assertTrue(result["ok"], result["blockers"])
        self.assertEqual(result["manifest"]["artifacts"]["5.13.3.4"]["state"], "P")
        self.assertEqual(result["manifest"]["artifacts"]["5.13.3.6"]["state"], "P")

    def test_expired_triage_blocks_gate(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.write("bad.py", "ev" + "al(value)\n")
        triage = {
            "sast": [
                {
                    "rule": "py-eval",
                    "path": "bad.py",
                    "verdict": "false_positive",
                    "reason": "старое решение",
                    "until": _past(),
                }
            ]
        }
        (self.root / ".gost/triage.json").write_text(json.dumps(triage), encoding="utf-8")
        result = gost.gate_mod.run(self.root)
        self.assertFalse(result["ok"])
        self.assertTrue(any("Истекло решение" in item for item in result["blockers"]))

    def test_release_and_verify(self) -> None:
        self.assertEqual(self.init_project(), 0)
        result = gost.gate_mod.run(self.root, release="1.0.0")
        self.assertTrue(result["ok"], result["blockers"])
        release_path = self.root / result["release"]["path"]
        self.assertTrue(release_path.is_file())
        self.assertIn("1.0.0", release_path.read_text(encoding="utf-8"))
        code = gost.main(["--root", str(self.root), "verify"])
        self.assertEqual(code, 0)

    def test_path_traversal_session_rejected(self) -> None:
        self.assertEqual(self.init_project(), 0)
        with self.assertRaises(GostError):
            gost.gate_mod.run(self.root, session="../outside.md")

    def test_init_is_idempotent(self) -> None:
        self.assertEqual(self.init_project(), 0)
        first = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        self.assertEqual(self.init_project(), 0)
        second = (self.root / "SECURITY.md").read_text(encoding="utf-8")
        self.assertEqual(first, second)


class CliTests(TempProject):
    def test_doctor_and_model(self) -> None:
        self.assertEqual(self.init_project(), 0)
        self.assertEqual(gost.main(["--root", str(self.root), "doctor"]), 0)
        self.assertEqual(gost.main(["--root", str(self.root), "model"]), 0)
        self.assertEqual(gost.main(["--root", str(self.root), "triage", "check"]), 0)

    def test_session_new(self) -> None:
        self.assertEqual(self.init_project(), 0)
        code = gost.main(
            ["--root", str(self.root), "session", "new", "--title", "Проверка зависимостей"]
        )
        self.assertEqual(code, 0)
        cards = list((self.root / "docs/security/sessions").glob("*.md"))
        self.assertTrue(any("Проверка-зависимостей" in path.name or "проверка" in path.name.lower() for path in cards))


class FuzzWorkerTests(unittest.TestCase):
    def test_worker_processes_request(self) -> None:
        workdir = Path(tempfile.mkdtemp(prefix="gost-fuzz-test-"))
        try:
            worker = fuzz._Worker(workdir, trace_enabled=False)
            worker.start()
            try:
                response = worker.request("json", b'{"a": 1}\n', timeout=10)
            finally:
                worker.close()
            self.assertEqual(response["kind"], "ok")
            self.assertIsInstance(response["covered"], list)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def test_worker_timeout_kills_process(self) -> None:
        workdir = Path(tempfile.mkdtemp(prefix="gost-fuzz-test-"))
        try:
            worker = fuzz._Worker(
                workdir,
                trace_enabled=False,
                command=[sys.executable, "-c", "import time; time.sleep(30)"],
            )
            worker.start()
            try:
                with self.assertRaises(fuzz._WorkerTimeout):
                    worker.request("json", b"{}", timeout=0.3)
                self.assertIsNone(worker.proc)
            finally:
                worker.close()
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def test_fuzz_main_uses_isolated_worker(self) -> None:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = fuzz.main(
                ["--iterations", "4", "--seed", "20261226", "--iteration-timeout", "10", "--json"]
            )
        self.assertEqual(code, 0)
        result = json.loads(buffer.getvalue())
        self.assertEqual(result["isolation"], "worker-subprocess")
        self.assertEqual(result["iteration_timeout_seconds"], 10.0)
        self.assertEqual(result["crashes"], 0)
        self.assertEqual(result["hangs"], 0)
        self.assertEqual(result["worker_restarts"], 0)


if __name__ == "__main__":
    unittest.main()
