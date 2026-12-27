# Сессия: GitHub: Dependabot и ограничение Actions

- Дата: 2026-12-27 (местное время UTC+3; 2026-12-26 UTC)
- Проект: GOST 56939 Secure SDLC Toolkit
- Владелец: Andrey M. Tentyukov (ORCID: https://orcid.org/0009-0000-5513-7969)
- Профиль: P2

## 1. Цель и границы

Настроить оставшиеся параметры безопасности GitHub-репозитория (кроме подписи/аттестаций):
Dependabot alerts и security updates, ограничение Actions GitHub-owned действиями,
обязательное закрепление действий полным SHA, права токена workflow по умолчанию.
Зафиксировать фактическое состояние в документах и проверить, что CI работает при новых
ограничениях. В границах: настройки GitHub, `SECURITY.md`, `ORG-POLICIES.md`,
`PROCESS-INITIATION.md`, `CODE-REVIEW.md`, карточка, `CHANGE-REGISTER.md`, `CHANGELOG.md`,
`SHA256SUMS`. Не входит: подпись кода/аттестации, изменение кода инструмента, выпуск 1.0.0.

## 2. Активы и угрозы

| Актив | Угроза | Мера | Проверка |
|---|---|---|---|
| Зависимости и Actions | Уязвимые версии действий и зависимостей | Dependabot alerts и security updates включены | `gh api .../vulnerability-alerts`, `automated-security-fixes` |
| CI | Исполнение сторонних или непроверенных Actions | `allowed_actions=selected`: только GitHub-owned (`github_owned_allowed=true`, `verified_allowed=false`), `sha_pinning_required=true` | `gh api .../actions/permissions`, прогон CI |
| Токен workflow | Избыточные права `GITHUB_TOKEN` | `default_workflow_permissions=read`, `can_approve_pull_request_reviews=false` | `gh api .../actions/permissions/workflow` |

Новые угрозы и изменения поверхности атаки: нет, права CI сужены.

## 3. План работ

1. Включить Dependabot alerts и security updates.
2. Ограничить Actions GitHub-owned действиями и включить обязательный pin SHA.
3. Повторно проверить недоступные функции secret scanning.
4. Обновить документы, пройти PR с обязательной проверкой и слить в `main`.

## 4. Изменения

| Файл / компонент | Что изменено | Риск |
|---|---|---|
| Настройки GitHub | Dependabot alerts + security updates; Actions: selected (GitHub-owned), `sha_pinning_required=true`; токен workflow `read` | низкий |
| `SECURITY.md` | Раздел «Зависимости»: Dependabot и ограничения Actions | низкий |
| `docs/security/ORG-POLICIES.md`, `PROCESS-INITIATION.md`, `CODE-REVIEW.md` | Зафиксированы фактические настройки | низкий |
| `docs/security/CHANGE-REGISTER.md`, `CHANGELOG.md` | CR-023 и запись в `[Unreleased]` | низкий |

## 5. Проверки

| Проверка | Команда | Результат |
|---|---|---|
| Тесты | `python -m unittest discover -s tools/gost/tests` | 58 тестов, OK |
| Секреты, SAST, зависимости | `secrets`, `sast`, `deps` | 0 находок |
| Полный шлюз | `gate --run-tests --session <карточка> --strict` | PASS; `confirmed` 96/98, 25/25 процессов |
| Контрольные суммы | `gost.py verify` | PASS, 0 расхождений |
| Dependabot alerts | `gh api repos/.../vulnerability-alerts` | 204 (включены) |
| Dependabot security updates | `gh api repos/.../automated-security-fixes` | `enabled: true`, `paused: false` |
| Actions | `gh api repos/.../actions/permissions` | `allowed_actions=selected`, `sha_pinning_required=true`; selected: только GitHub-owned |
| Токен workflow | `gh api repos/.../actions/permissions/workflow` | `read`, одобрение PR — `false` |
| CI на PR и после слияния | GitHub Actions `gost-gate` | PASS при новых ограничениях Actions |

## 6. Решения и остаточные риски

| Решение | Обоснование | Владелец | Срок |
|---|---|---|---|
| Разрешить только GitHub-owned Actions | Workflow использует только `actions/checkout`, `actions/setup-python`, `actions/upload-artifact`; сторонние действия не нужны | Andrey M. Tentyukov | 2026-12-27 |
| Включить `sha_pinning_required=true` | Соответствует правилу закрепления полным SHA; существующие действия уже закреплены | Andrey M. Tentyukov | 2026-12-27 |
| Не включать dependabot version updates (`dependabot.yml`) | Внешних runtime-зависимостей нет; security updates включены. Версионные PR для Actions можно добавить позже | Andrey M. Tentyukov | по необходимости |
| non-provider patterns и validity checks оставить выключенными | GitHub API оставляет их `disabled`; недоступны на текущем плане | Andrey M. Tentyukov | при изменении плана |

Остаточные риски: подпись/аттестации не настроены (по решению владельца отложены);
M-6 не закрыта; необязательные `5.22.3.4` и `5.24.3.2` — `N`.

## 7. Итог

- Технический шлюз: PASS (`gate --run-tests --session docs/security/sessions/2026-12-27-github-dependabot-и-ограничение-actions.md --strict`)
- Полнота свидетельств: `confirmed` (96 из 98; 25/25 процессов; `N` только необязательные 5.22.3.4, 5.24.3.2)
- Отчёт: локальный `.gost/reports/latest.json` (каталог исключён из git)
- Ссылка на выпуск: не выпускалась

## 8. Следующие шаги

- При появлении второго участника включить 1 обязательное одобрение ревьюера.
- Закрыть или принять P2-находку M-6; при выпуске 1.0.0 повторить проверки на релизном коммите.
