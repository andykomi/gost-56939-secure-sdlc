# Сессия: GitHub-владелец andykomi в CODEOWNERS и URL уязвимостей

- Дата: 2026-12-26
- Проект: GOST 56939 Secure SDLC Toolkit
- Владелец: Andrey M. Tentyukov (ORCID: https://orcid.org/0009-0000-5513-7969)
- Профиль: P2

## 1. Цель и границы

Заменить условный GitHub-плейсхолдер `@SecurityEngineering` на реальный аккаунт
`@andykomi` (https://github.com/andykomi) в `.github/CODEOWNERS` и в URL приватного
канала сообщений об уязвимостях `.github/ISSUE_TEMPLATE/config.yml`. В границах:
указанные файлы, `CHANGELOG.md`, карточки сессий. Не входит: создание репозитория или
настройка защиты ветки на GitHub, изменение логики шлюза.

## 2. Активы и угрозы

| Актив | Угроза | Мера | Проверка |
|---|---|---|---|
| Код и чувствительные пути | Условный владелец в `CODEOWNERS` не назначает ревьюера | Указан реальный владелец `@andykomi` | Чтение `.github/CODEOWNERS` |
| Приватный канал уязвимостей | Ссылка ведёт на несуществующий аккаунт | URL ведёт на `github.com/andykomi/gost-56939-secure-sdlc` | Чтение `config.yml` |
| Подлинность аккаунта | Логин может не соответствовать владельцу | Публичный профиль GitHub подтверждает имя Andrey, г. Сыктывкар (совпадает с ORCID) | API GitHub |

Новые угрозы и изменения поверхности атаки: нет, меняются только статические
конфигурационные файлы.

## 3. План работ

1. Заменить плейсхолдеры в `CODEOWNERS` и `ISSUE_TEMPLATE/config.yml`.
2. Обновить `CHANGELOG.md`, новую и связанные карточки сессий.
3. Выполнить локальные проверки, `gate --run-tests --session <карточка>` и `verify`.

## 4. Изменения

| Файл / компонент | Что изменено | Риск |
|---|---|---|
| `.github/CODEOWNERS` | `@SecurityEngineering` → `@andykomi` во всех строках и комментарии | низкий |
| `.github/ISSUE_TEMPLATE/config.yml` | URL приватного канала уязвимостей → `https://github.com/andykomi/gost-56939-secure-sdlc/security/advisories/new` | низкий |
| `CHANGELOG.md` | Запись в `[Unreleased]` | низкий |
| `docs/security/sessions/2026-12-26-владелец-проекта-andrey-m-tentyukov-и-orcid.md` | Отметка о снятии остаточного риска | низкий |
| `docs/security/sessions/2026-12-26-github-оформление-gost-56939-secure-sdlc-toolkit.md` | Отметка о выполнении шага | низкий |

## 5. Проверки

| Проверка | Команда | Результат |
|---|---|---|
| Секреты | `gost.py secrets` | найдено 0, блокирующих 0 |
| SAST | `gost.py sast` | срабатываний 0 |
| Зависимости | `gost.py deps` | компонентов 0, проблем 0 |
| SBOM | `gost.py sbom` (в составе шлюза) | сформирован, без замечаний |
| Тесты | `python -m unittest discover -s tools/gost/tests` | 34 теста, OK |
| Полный шлюз | `gost.py gate --run-tests --session <карточка>` | технический PASS; полнота `missing`, 91/98; `--strict` FAIL ожидаемо |
| Контрольные суммы | `gost.py verify` и `verify` на чистом экспорте `git archive HEAD` | PASS, 0 расхождений |

## 6. Решения и остаточные риски

| Решение | Обоснование | Владелец | Срок |
|---|---|---|---|
| Использовать `@andykomi` как GitHub-владельца | Логин предоставлен владельцем; профиль GitHub соответствует владельцу | Andrey M. Tentyukov | 2026-12-26 |

Остаточный риск: настройки репозитория на GitHub (защита ветки, private vulnerability
reporting, secret scanning) вне репозитория и требуют выполнения после публикации.

## 7. Итог

- Технический шлюз: PASS (`gate --run-tests --session docs/security/sessions/2026-12-26-github-владелец-andykomi-в-codeowners-и-url-уязв.md`)
- Полнота свидетельств: `missing` (91 из 98; 22 confirmed, 3 missing; `--strict` FAIL ожидаемо)
- Отчёт: `.gost/reports/latest.json` (архив прогонов в `.gost/reports/`)
- Ссылка на выпуск: не выпускалась

## 8. Следующие шаги

- После создания репозитория `https://github.com/andykomi/gost-56939-secure-sdlc`
  включить защиту `main`, private vulnerability reporting и secret scanning.
