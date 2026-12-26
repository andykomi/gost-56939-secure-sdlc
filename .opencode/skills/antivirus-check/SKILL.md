---
name: antivirus-check
description: Антивирусная проверка проекта Dr.Web для артефакта 5.17.3.5 ГОСТ Р 56939-2024: запуск dwscancl.exe, журналы и отчёт, секция antivirus в .gost/config.json, шлюз и типичные ошибки. Использовать при закрытии 5.17, подготовке релиза, жалобах на «антивирусная проверка не выполнялась» и при обновлении ANTIVIRUS-REPORT.md.
---

# Навык: антивирусная проверка Dr.Web (5.17.3.5)

Закрывает обязательный артефакт 5.17.3.5 «Результаты анализа на вредоносное ПО (отчёты
антивирусной проверки)». Стандарт требует как минимум отчёты сканирования средств
антивирусной защиты; в этом проекте используется установленный Dr.Web.

## 1. Подготовить артефакт

Из чистого коммита (рабочее дерево не должно содержать незакоммиченных правок кода):

```powershell
git archive --format=zip --prefix=gost-56939-secure-sdlc/ HEAD -o dist\gost-56939-secure-sdlc.zip
(Get-FileHash dist\gost-56939-secure-sdlc.zip -Algorithm SHA256).Hash.ToLower()
git rev-parse HEAD
```

Распаковать архив во временный каталог, например
`C:\Users\<user>\AppData\Local\Temp\opencode\av_scan_extract`.

## 2. Запустить Dr.Web

Сканер: `C:\Program Files\DrWeb\dwscancl.exe` (Dr.Web Security Space 12.x).
Проверять действия `/A...:R` (Report) — сканер не должен лечить или удалять файлы.

```powershell
$log = "C:\Users\<user>\AppData\Local\Temp\opencode\drweb_scan_report.txt"

& "C:\Program Files\DrWeb\dwscancl.exe" /BI /SLS `
  /AIN:R /AIC:R /ARW:R /ASU:R /AES:R /ADL:R /AHT:R /AJK:R /AML:R /AAR:R `
  /RP:$log "<путь-к-распакованному-дереву>"

$log2 = "C:\Users\<user>\AppData\Local\Temp\opencode\drweb_scan_archive_report.txt"

& "C:\Program Files\DrWeb\dwscancl.exe" /BI /SLS /AR `
  /AIN:R /AIC:R /ARW:R /ASU:R /AES:R /ADL:R /AHT:R /AJK:R /AML:R /AAR:R `
  /RP:$log2 "dist\gost-56939-secure-sdlc.zip"
```

Проверить в журнале:

- `Scan session started/completed` — дата и время;
- `Total N virus bases are loaded`, `Engine ...`, `Last updated ...` — базы и движок;
- `Total ... files scanned`, `Total ... files are clean`, `There are no infected objects detected`.

Журнал Dr.Web пишется в кодировке Windows-1251. Декодировать через `cp1251`, а не
`utf-8` (иначе `UnicodeDecodeError`).

## 3. Сохранить доказательства

1. Обезличить копии журналов: убрать локальное имя пользователя/компьютера, временный
   путь распаковки и строку владельца лицензионного ключа Dr.Web. Результаты сканирования,
   версии баз и движка не менять. В `docs/security/antivirus/README.md` указать, что
   именно было удалено.
2. Положить журналы в `docs/security/antivirus/<дата>-drweb-extracted.txt` и
   `docs/security/antivirus/<дата>-drweb-archive.txt`.
3. Заполнить `docs/security/ANTIVIRUS-REPORT.md`: дата, средство и версия, движок и базы,
   объект (архив, SHA-256, коммит), команды, результаты, кто проверял. SHA-256 в отчёте
   должен быть в нижнем регистре и совпадать с `target_sha256` в конфигурации.

## 4. Настроить шлюз

В `.gost/config.json` добавить/обновить секцию:

```json
"antivirus": {
  "enabled": true,
  "report": "docs/security/ANTIVIRUS-REPORT.md",
  "logs": [
    "docs/security/antivirus/2026-12-26-drweb-extracted.txt",
    "docs/security/antivirus/2026-12-26-drweb-archive.txt"
  ],
  "tool": "Dr.Web Security Space",
  "version": "12.6.20.11061",
  "database_date": "2026-12-26",
  "scanned_at": "2026-12-26",
  "target": "dist/gost-56939-secure-sdlc.zip",
  "target_sha256": "<64 hex-символа SHA-256 архива>",
  "result": "clean",
  "maxAgeDays": 365
}
```

Логика `tools/gost/gostlib/antivirus.py`:

- `enabled: false` — `5.17.3.5 = N` («антивирусная проверка не выполнялась»);
- `result: clean` и все проверки пройдены — `5.17.3.5 = P`;
- `result: infected` — `5.17.3.5 = F`, шлюз блокируется;
- нет отчёта/журнала, заглушки, нет `tool` или `target_sha256` в тексте отчёта, дата в
  будущем или отчёт старше `maxAgeDays` — `5.17.3.5 = N` и блокер шлюза с причиной.

## 5. Проверка и фиксация

```text
python tools/gost/gost.py secrets
python tools/gost/gost.py sast
python tools/gost/gost.py deps
python tools/gost/gost.py gate --run-tests --session <карточка>
python tools/gost/gost.py verify
```

Ожидается: `5.17.3.5 = P`, процесс 5.17 `confirmed`; при незакрытых 5.11 и 5.13 полнота
`92 из 98`, `--strict` FAIL ожидаемо. Обновить `EVIDENCE-PLAN.md`, `README.md`,
`CHANGELOG.md` и карточку сессии. Не забыть закоммитить `docs/security/SHA256SUMS`
после шлюза и повторить `gate --run-tests`.

## 6. Ловушки

- Не выдавать `ANTIVIRUS-REPORT.md` за сырой журнал: сырой экспорт хранится отдельно.
- Не сканировать только рабочее дерево с несохранёнными файлами — объектом должен быть
  зафиксированный коммит/архив с SHA-256.
- Перед выпуском отчёт должен быть не старше 365 дней и относиться к финальному
  артефакту; после изменения кода повторить сканирование.
- Не использовать `/AIN:C`, `/AIN:D` и аналогичные лечащие действия.
- Не коммитить лицензионный ключ и локальные пути с именем пользователя.
- `result: infected` нельзя «замаскировать» правкой отчёта: шлюз ставит `F`.
