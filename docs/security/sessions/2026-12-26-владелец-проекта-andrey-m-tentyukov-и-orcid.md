# Сессия: Владелец проекта: Andrey M. Tentyukov и ORCID

- Дата: 2026-12-26
- Проект: GOST 56939 Secure SDLC Toolkit
- Владелец: Andrey M. Tentyukov (ORCID: https://orcid.org/0009-0000-5513-7969)
- Профиль: P2

## 1. Цель и границы

Заменить условного владельца и правообладателя «Security Engineering» на персону
Andrey M. Tentyukov, включить его ORCID https://orcid.org/0009-0000-5513-7969 и описать
его вклад по CRediT/ORCID, исключив вклад ИИ-модели. В границах: `LICENSE`, `NOTICE`,
`.gost/config.json`, `SECURITY.md`, `AI-USAGE.md`, документы `docs/security/*`,
`docs/gost-56939/CHECKLIST.md`, карточки сессий, `CHANGELOG.md`, новая карточка сессии.
Не входит: изменение условий Apache 2.0/CC BY 4.0, логики шлюза и оценка соответствия
п. 4.4; GitHub-логин в `CODEOWNERS` и URL в `ISSUE_TEMPLATE/config.yml` остаются
условными до предоставления реального логина.

## 2. Активы и угрозы

| Актив | Угроза | Мера | Проверка |
|---|---|---|---|
| Атрибуция и лицензия | Неопределённый правообладатель в `LICENSE` и `NOTICE` | Указаны Andrey M. Tentyukov и ORCID | Сверка `LICENSE`, `NOTICE`, `.gost/config.json` |
| Вклад по CRediT | Вклад модели ошибочно приписан человеку | У человека только Conceptualization, Project administration, Supervision, Validation, Writing – review & editing; ИИ описан как инструмент | Сверка `NOTICE`, `AI-USAGE.md` |
| Персональные данные | Лишнее раскрытие ORCID | ORCID указан только в `NOTICE`, `SECURITY.md`, `AI-USAGE.md`, `CHANGELOG.md` и новой карточке | `git grep 0009-0000-5513-7969` |

Новые угрозы и изменения поверхности атаки: нет, исполняемый код шлюза не меняется.

## 3. План работ

1. Заменить `Security Engineering` на `Andrey M. Tentyukov` в юридических, конфигурационных
   и проектных документах, включая исторические карточки сессий.
2. Добавить ORCID и вклад по CRediT в `NOTICE` и `AI-USAGE.md`.
3. Обновить `CHANGELOG.md`, карточку сессии и `INDEX.md`.
4. Выполнить локальные проверки, `gate --run-tests --session <карточка>` и `verify`.
5. Отдельно запросить GitHub-логин для `CODEOWNERS` и URL уязвимостей.

## 4. Изменения

| Файл / компонент | Что изменено | Риск |
|---|---|---|
| `LICENSE` | `Copyright 2026 Andrey M. Tentyukov` | низкий |
| `NOTICE` | Правообладатель, ORCID, вклад CRediT, оговорка об ИИ-инструментах | низкий |
| `.gost/config.json` | `project.owner` = `Andrey M. Tentyukov` | низкий |
| `SECURITY.md` | Владелец и ORCID; контакт для сообщений об уязвимостях | низкий |
| `AI-USAGE.md` | Ответственный, ORCID, его CRediT-роли и исключённый вклад ИИ | низкий |
| `docs/security/*.md` | Поле «Владелец» и записи решений | низкий |
| `docs/gost-56939/CHECKLIST.md` | Пример `owner` в JSON | низкий |
| `docs/security/sessions/*.md`, `INDEX.md` | Замена владельца в исторических записях; GitHub-плейсхолдер переформулирован | низкий |
| `CHANGELOG.md` | Запись в `[Unreleased]` | низкий |

## 5. Проверки

| Проверка | Команда | Результат |
|---|---|---|
| Секреты | `gost.py secrets` | найдено 0, блокирующих 0 |
| SAST | `gost.py sast` | срабатываний 0 |
| Зависимости | `gost.py deps` | компонентов 0, проблем 0 |
| SBOM | `gost.py sbom` (в составе шлюза) | сформирован, без замечаний |
| Тесты | `python -m unittest discover -s tools/gost/tests` | 34 теста, OK |
| Полный шлюз | `gost.py gate --run-tests --session <карточка>` | технический PASS; полнота `missing`, 91/98; `--strict` FAIL ожидаемо |
| Контрольные суммы | `gost.py verify` и `verify` на чистом экспорте `git archive HEAD` | PASS, 77 файлов, 0 расхождений |

## 6. Решения и остаточные риски

| Решение | Обоснование | Владелец | Срок |
|---|---|---|---|
| Правообладатель и владелец — Andrey M. Tentyukov | Персона подтверждена владельцем; ORCID сверен с публичной записью ORCID | Andrey M. Tentyukov | 2026-12-26 |
| Вклад человека по CRediT: Conceptualization, Project administration, Supervision, Validation, Writing – review & editing | Исключён вклад ИИ: Software, Writing – original draft, Data curation, Formal analysis, Investigation, Visualization | Andrey M. Tentyukov | 2026-12-26 |
| Условный GitHub-владелец оставлен в `.github/CODEOWNERS` и `ISSUE_TEMPLATE/config.yml` | Реальный GitHub-логин не предоставлен; выдумывать логин нельзя | Andrey M. Tentyukov | до публикации |

Остаточный риск: в `.github/CODEOWNERS` и `.github/ISSUE_TEMPLATE/config.yml` остаётся
8 вхождений `@SecurityEngineering` / `SecurityEngineering` как условный GitHub-плейсхолдер;
их нужно заменить после получения реального логина.

## 7. Итог

- Технический шлюз: PASS (`gate --run-tests --session docs/security/sessions/2026-12-26-владелец-проекта-andrey-m-tentyukov-и-orcid.md`)
- Полнота свидетельств: `missing` (91 из 98; 22 confirmed, 3 missing; `--strict` FAIL ожидаемо)
- Отчёт: `.gost/reports/latest.json` (архив прогонов в `.gost/reports/`)
- Ссылка на выпуск: не выпускалась

## 8. Следующие шаги

- Получить GitHub-логин и заменить условного владельца в `.github/CODEOWNERS` и URL в
  `.github/ISSUE_TEMPLATE/config.yml`.
- При необходимости указать CRediT-роли в ORCID для работы и синхронизировать корневой
  `NOTICE` с полным описанием изменений модели в `compliance/NOTICE.md`.
