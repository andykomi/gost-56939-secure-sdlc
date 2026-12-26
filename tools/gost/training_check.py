#!/usr/bin/env python3
"""Локальная проверка знаний по программе обучения (stdlib-only).

Запуск:
    python tools/gost/training_check.py --name "Andrey M. Tentyukov"

Инструмент задаёт 25 вопросов из docs/security/TRAINING-QUIZ.md, считает результат,
запрашивает подтверждение практической части и записывает JSON-результат в
docs/security/training/. Статусы артефактов 5.2.3.x он автоматически не меняет.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Callable

TOOL_NAME = "gost-training-check"
TOOL_VERSION = "1.0.0"
ROOT = Path(__file__).resolve().parents[2]
PROGRAM_NAME = "Безопасная разработка для новичка при работе с ИИ-ассистентами"
PASS_MIN = 20
sys.path.insert(0, str(ROOT / "tools" / "gost"))

from gostlib.util import GostError, atomic_write_text, ensure_within, read_text  # noqa: E402


class QuizError(RuntimeError):
    """Ошибка чтения или структуры файла квиза."""


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_quiz(path: Path) -> tuple[list[dict], dict[int, tuple[str, str]]]:
    """Извлекает вопросы, варианты и ключ из Markdown-файла TRAINING-QUIZ.md."""
    text = read_text(path, 500_000)
    if not text:
        raise QuizError(f"Не удалось прочитать квиз: {path}")
    lines = text.splitlines()
    questions: dict[int, dict] = {}
    answers: dict[int, tuple[str, str]] = {}
    section = ""
    current: int | None = None
    for raw in lines:
        line = raw.rstrip()
        if line.startswith("## "):
            if "Часть 1" in line:
                section = "questions"
            elif "Часть 3" in line:
                section = "answers"
            else:
                section = ""
            current = None
            continue
        if section == "questions":
            match = re.match(r"^(\d+)\.\s+(.+?)\s*$", line)
            if match:
                current = int(match.group(1))
                questions[current] = {
                    "id": current,
                    "text": match.group(2).strip(),
                    "options": {},
                }
                continue
            option = re.match(r"^\s+([A-D])\.\s+(.+?)\s*$", line)
            if option and current is not None:
                questions[current]["options"][option.group(1)] = option.group(2).strip()
        elif section == "answers":
            row = re.match(r"^\|\s*(\d+)\s*\|\s*([A-D])\s*\|\s*(.*?)\s*\|", line)
            if row:
                answers[int(row.group(1))] = (row.group(2), row.group(3).strip())
    if not questions or sorted(questions) != list(range(1, len(questions) + 1)):
        raise QuizError("В квизе должны быть вопросы с последовательной нумерацией")
    for number, item in questions.items():
        if set(item["options"]) != {"A", "B", "C", "D"}:
            raise QuizError(f"Вопрос {number}: нужны варианты A-D")
        if number not in answers:
            raise QuizError(f"Вопрос {number}: нет ответа в ключе")
    return [questions[number] for number in sorted(questions)], answers


def score_answers(
    answers_key: dict[int, tuple[str, str]],
    given: dict[int, str],
) -> dict:
    wrong = [
        number
        for number in sorted(answers_key)
        if given.get(number, "").upper() != answers_key[number][0]
    ]
    total = len(answers_key)
    correct = total - len(wrong)
    return {
        "total": total,
        "correct": correct,
        "wrong_questions": wrong,
        "score_percent": round(correct * 100 / total, 1),
        "quiz_passed": correct >= PASS_MIN,
    }


def _read_answer(
    number: int,
    total: int,
    input_func: Callable[[str], str],
) -> str:
    while True:
        try:
            value = input_func(f"Вопрос {number}/{total}, ответ A/B/C/D: ").strip().upper()
        except EOFError as exc:
            raise QuizError("Ввод прерван до завершения квиза") from exc
        if value in {"A", "B", "C", "D"}:
            return value
        print("Ожидается одна буква: A, B, C или D.")


def _read_yes_no(prompt: str, input_func: Callable[[str], str]) -> bool:
    while True:
        try:
            value = input_func(prompt).strip().lower()
        except EOFError as exc:
            raise QuizError("Ввод прерван") from exc
        if value in {"да", "д", "yes", "y"}:
            return True
        if value in {"нет", "н", "no", "n"}:
            return False
        print("Ответьте «да» или «нет».")


def _default_participant(root: Path) -> str:
    try:
        cfg = json.loads((root / ".gost" / "config.json").read_text(encoding="utf-8"))
        return str(cfg.get("project", {}).get("owner", "")).strip()
    except (OSError, ValueError, TypeError):
        return ""


def build_config_patch(root: Path, evidence_relative: str) -> str:
    """Готовит unified diff для .gost/config.json с привязкой 5.2.3.3/.4 к свидетельству."""
    config_path = root / ".gost" / "config.json"
    if not config_path.is_file():
        return ""
    try:
        original = config_path.read_text(encoding="utf-8")
        json.loads(original)
    except (OSError, ValueError):
        return ""
    lines = original.splitlines(keepends=True)
    kept: list[str] = []
    inserted = False
    for line in lines:
        if re.match(r'^\s*"5\.2\.3\.[34]"\s*:', line):
            continue
        if not inserted and re.match(r'^\s*"5\.2\.3\.5"\s*:', line):
            indent = line[: len(line) - len(line.lstrip())]
            for key in ("5.2.3.3", "5.2.3.4"):
                kept.append(f'{indent}"{key}": "{evidence_relative}",\n')
            inserted = True
        kept.append(line)
    if not inserted:
        return ""
    updated = "".join(kept)
    if updated == original:
        return ""
    try:
        json.loads(updated)
    except ValueError:
        return ""
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile="a/.gost/config.json",
            tofile="b/.gost/config.json",
        )
    )


def _next_output(root: Path, relative: str, force: bool) -> Path:
    target = ensure_within(root, root / relative)
    if force or not target.exists():
        return target
    stem = target.stem
    suffix = target.suffix or ".json"
    index = 2
    while True:
        candidate = target.with_name(f"{stem}-{index}{suffix}")
        if not candidate.exists():
            return candidate
        index += 1


def main(
    argv: list[str] | None = None,
    input_func: Callable[[str], str] = input,
) -> int:
    parser = argparse.ArgumentParser(description="Локальная проверка знаний по TRAINING-QUIZ.md")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--quiz", default="docs/security/TRAINING-QUIZ.md")
    parser.add_argument("--name", default="")
    parser.add_argument("--output", default="")
    parser.add_argument("--force", action="store_true", help="перезаписать существующий файл результата")
    parser.add_argument(
        "--prepare-patch",
        action="store_true",
        help="при зачёте подготовить unified diff для .gost/config.json (файл не изменяется)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    quiz_path = Path(args.quiz)
    if not quiz_path.is_absolute():
        quiz_path = root / quiz_path
    try:
        questions, answers_key = parse_quiz(quiz_path)
    except QuizError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2
    participant = args.name.strip() or _default_participant(root)
    if not participant:
        print("Ошибка: укажите участника через --name или project.owner в .gost/config.json", file=sys.stderr)
        return 2

    started_at = _utc_now()
    print(f"Проверка знаний: {PROGRAM_NAME}")
    print(f"Участник: {participant}; вопросов: {len(questions)}; порог: {PASS_MIN} из {len(questions)}.")
    print("Правильные ответы не показываются до завершения.\n")
    given: dict[int, str] = {}
    try:
        for item in questions:
            print(f"{item['id']}. {item['text']}")
            for letter in ("A", "B", "C", "D"):
                print(f"   {letter}. {item['options'][letter]}")
            given[item["id"]] = _read_answer(item["id"], len(questions), input_func)
            print()
        print("Практическая часть: 5 заданий из docs/security/TRAINING-QUIZ.md (команды, отчёты,")
        print("два риска CLI, объяснение статусов 5.2.3.3/.4). Выполните её самостоятельно.")
        practical = _read_yes_no("Практическая часть выполнена полностью? (да/нет): ", input_func)
    except QuizError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2

    result = score_answers(answers_key, given)
    result["practical_confirmed"] = practical
    result["passed"] = bool(result["quiz_passed"] and practical)
    finished_at = _utc_now()
    quiz_bytes = quiz_path.read_bytes()
    default_output = f"docs/security/training/{finished_at[:10]}-knowledge-check.json"
    relative_output = args.output.strip() or default_output
    try:
        target = _next_output(root, relative_output, args.force)
    except (GostError, OSError) as exc:
        print(f"Ошибка пути результата: {exc}", file=sys.stderr)
        return 2
    rel_output = target.relative_to(root).as_posix()
    journal_row = (
        f"| {participant} | {PROGRAM_NAME} | {finished_at[:10]} | {finished_at[:10]} | "
        f"{result['correct']}/{result['total']} ({result['score_percent']}%), "
        f"{'зачёт' if result['passed'] else 'незачёт'} | `{rel_output}` |"
    )
    record = {
        "tool": f"{TOOL_NAME} {TOOL_VERSION}",
        "program": PROGRAM_NAME,
        "participant": participant,
        "started_at": started_at,
        "finished_at": finished_at,
        "date": finished_at[:10],
        "quiz_file": quiz_path.relative_to(root).as_posix() if root in quiz_path.resolve().parents else str(quiz_path),
        "quiz_sha256": hashlib.sha256(quiz_bytes).hexdigest(),
        "threshold_correct": PASS_MIN,
        "quiz_passed": result["quiz_passed"],
        "practical_confirmed": result["practical_confirmed"],
        "passed": result["passed"],
        "total": result["total"],
        "correct": result["correct"],
        "score_percent": result["score_percent"],
        "wrong_questions": result["wrong_questions"],
        "journal_row": journal_row,
        "result": "passed" if result["passed"] else "failed",
    }

    print(f"\nРезультат: {result['correct']} из {result['total']} ({result['score_percent']}%).")
    if result["wrong_questions"]:
        print("Ошибки в вопросах:")
        for number in result["wrong_questions"]:
            answer, explanation = answers_key[number]
            print(f"  - {number}: правильный ответ {answer} — {explanation}")
    if not practical:
        print("Практическая часть не подтверждена — итог не зачтён.")
    print("Итог: " + ("ЗАЧЁТ" if result["passed"] else "НЕ ЗАЧЁТ"))

    patch_rel = ""
    if args.prepare_patch and result["passed"]:
        patch_text = build_config_patch(root, rel_output)
        if patch_text:
            patch_path = target.with_name(target.stem + "-config.patch")
            try:
                patch_path = ensure_within(root, patch_path)
                atomic_write_text(patch_path, patch_text)
                patch_rel = patch_path.relative_to(root).as_posix()
                record["config_patch"] = patch_rel
            except (GostError, OSError) as exc:
                print(f"Ошибка подготовки патча: {exc}", file=sys.stderr)
        else:
            print("Патч .gost/config.json не подготовлен: привязки уже настроены или файл отсутствует.")
    try:
        atomic_write_text(target, json.dumps(record, ensure_ascii=False, indent=2) + "\n")
    except (GostError, OSError) as exc:
        print(f"Ошибка записи результата: {exc}", file=sys.stderr)
        return 2
    print(f"\nРезультат записан: {rel_output}")
    if patch_rel:
        print(f"Патч для .gost/config.json подготовлен: {patch_rel}")
        print("Примените его вручную после проверки: git apply <patch>")
    print("Строка для журнала обучения в docs/security/TRAINING.md:")
    print(journal_row)
    print("\nСтатусы 5.2.3.x автоматически не изменяются: закоммитьте результат и обновите")
    print("привязки в .gost/config.json после проверки.")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
