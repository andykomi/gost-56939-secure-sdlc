# Отчёт динамического анализа (5.11.3.5)

- Дата: 2026-12-27 (UTC; 03:10 местное время UTC+3)
- Коммит: `2f2733f3ad8fc16d75ae8bef0ed805c11a46b7ad`
- Инструмент: `gost-dynamic-check` 1.0.0 (`tools/gost/dynamic_check.py`), Python 3.15.2
- Режим: отдельный процесс `python -X dev tools/gost/gost.py`, таймаут 15 с на случай
- Команда: `python tools/gost/dynamic_check.py --json`
- Журнал: `docs/security/dynamic/2026-12-27-dynamic-check.json`
  (SHA-256 `1339df44bd67ac0271485f10699081a2f65941279380b2b9cea1af10f006c610`)

## Результаты сценариев

Всего сценариев: 11; длительность: 3,204 с; аварийных завершений: 0; зависаний: 0.

| Сценарий | Ожидание | Результат | Код/примечание |
|---|---|---|---|
| `baseline_version` | OK | OK | `--version` |
| `config_truncated` | Ошибка | Ожидаемая ошибка | обрезанный JSON конфигурации |
| `config_wrong_project_type` | Ошибка | Ожидаемая ошибка | `project: ожидается JSON-объект` |
| `config_scope_exclude_not_list` | Ошибка | Ожидаемая ошибка | `scope.exclude: ожидается массив объектов` |
| `config_antivirus_bad_type` | Ошибка | Ожидаемая ошибка | `antivirus: ожидается JSON-объект` |
| `config_large_unknown_field` | OK | OK | поле 100 КБ не ломает загрузку |
| `model_truncated` | Ошибка | Ожидаемая ошибка | JSON модели обрезан |
| `model_processes_not_list` | Ошибка | Ожидаемая ошибка | `Модель.processes: ожидается массив` |
| `model_process_without_id` | Ошибка | Ожидаемая ошибка | `processes[0]: отсутствует поле id` |
| `triage_wrong_type` | Ошибка | Ожидаемая ошибка | `sast должен быть массивом` |
| `session_path_traversal_title` | OK | OK | `../` в заголовке нормализован в имя карточки |

## Срабатывания и обработка ошибок

В ходе анализа (динамические сценарии и фаззинг, см. `FUZZ-REPORT.md`) выявлены и
исправлены дефекты обработки некорректных входов:

1. `config.py`: падения `AttributeError`/`TypeError` при неверных типах `project`,
   `scope.exclude`, `tests`, `build`, `secretScan`, `sast`, `deps`, `organizational`,
   `antivirus` — добавлена проверка типов с `GostError`.
2. `config.py`: обрезанный/невалидный JSON конфигурации молча заменялся значениями по
   умолчанию — теперь `load_config` возвращает `GostError`, вместо тихого отката.
3. `triage.py`: падения на неверных типах `sast`/`secrets`/`dependencies`, записях не
   объектах, `line` и `ids` — добавлена структурная валидация с `GostError`.
4. `model.py`: падения `KeyError`/`TypeError`/`AttributeError` на неверной структуре
   модели — добавлена проверка JSON-объектов, массивов и обязательных полей.

Повторный прогон после исправлений: аварийных завершений и зависаний нет.
