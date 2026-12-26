#Requires -Version 7.0
<#
.SYNOPSIS
    Разворачивает каркас безопасной разработки ГОСТ Р 56939-2024 в целевом проекте.

.DESCRIPTION
    Копирует инструмент шлюза (tools/gost), модель стандарта (compliance) и CI-шлюз
    в целевой проект, затем инициализирует .gost/, документы и журнал сессий и
    фиксирует версию каркаса в .gost/toolkit.json.

    Источник каркаса определяется по расположению скрипта, поэтому toolkit можно
    переносить. Повторный запуск с -Force обновляет инструмент и CI, не затрагивая
    уже заполненные документы и конфигурацию.

.PARAMETER Project
    Каталог целевого проекта. По умолчанию — текущий каталог.

.PARAMETER Name
    Название проекта в документах. По умолчанию — имя каталога проекта.

.PARAMETER Owner
    Владелец процесса безопасности.

.PARAMETER Profile
    Профиль строгости: P0, P1, P2, P3.

.PARAMETER VersionTag
    Версия проекта для .gost/config.json.

.PARAMETER TestCommand
    Команда тестов (строка, без shell), например "python -m unittest discover -s tests".

.PARAMETER Force
    Перезаписать существующие файлы инструмента и CI-шлюза. Документы и
    .gost/config.json, .gost/triage.json не перезаписываются никогда.

.EXAMPLE
    pwsh -File tools/bootstrap.ps1 -Project ../new-project -Name "New Project" -Owner "Ivanov" -Profile P2
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Project = ".",

    [string]$Name = "",

    [string]$Owner = "не назначен",

    [ValidateSet("P0", "P1", "P2", "P3")]
    [string]$Profile = "P2",

    [string]$VersionTag = "0.1.0",

    [string]$TestCommand = "",

    [switch]$Force
)

$ErrorActionPreference = "Stop"
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

$ToolkitRoot = Split-Path -Parent $PSScriptRoot
$SourceGate = Join-Path $ToolkitRoot "tools\gost\gost.py"

function Write-Step([string]$Text) {
    Write-Host ""
    Write-Host "== $Text" -ForegroundColor Cyan
}

function Write-Item([string]$Kind, [string]$Path) {
    switch ($Kind) {
        "new" { Write-Host "  создано:   $Path" -ForegroundColor Green }
        "upd" { Write-Host "  обновлено: $Path" -ForegroundColor Yellow }
        "skip" { Write-Host "  сохранено: $Path" -ForegroundColor DarkGray }
    }
}

if (-not (Test-Path -LiteralPath $SourceGate)) {
    throw "Не найден инструмент шлюза: $SourceGate"
}

# --- 1. Целевой проект ---------------------------------------------------------
if (Test-Path -LiteralPath $Project) {
    $Target = (Resolve-Path -LiteralPath $Project).Path
}
else {
    New-Item -ItemType Directory -Path $Project -Force | Out-Null
    $Target = (Resolve-Path -LiteralPath $Project).Path
}

if ($Target.TrimEnd("\") -eq $ToolkitRoot.TrimEnd("\")) {
    throw "Целевой проект совпадает с репозиторием каркаса. Укажите другой каталог."
}

if ([string]::IsNullOrWhiteSpace($Name)) {
    $Name = Split-Path -Leaf $Target
}
if ([string]::IsNullOrWhiteSpace($Name)) {
    $Name = "project"
}

Write-Host "Каркас ГОСТ Р 56939-2024"
Write-Host "  источник: $ToolkitRoot"
Write-Host "  проект:   $Target"
Write-Host "  профиль:  $Profile; владелец: $Owner"

function Copy-Tree {
    param(
        [string]$Source,
        [string]$Destination
    )
    if (-not (Test-Path -LiteralPath $Destination)) {
        New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    }
    foreach ($item in Get-ChildItem -LiteralPath $Source -Force) {
        if ($item.Name -eq "__pycache__") { continue }
        $dest = Join-Path $Destination $item.Name
        $rel = $dest.Substring($Target.Length).TrimStart("\")
        if ($item.PSIsContainer) {
            Copy-Tree -Source $item.FullName -Destination $dest
        }
        elseif ((Test-Path -LiteralPath $dest) -and -not $Force) {
            Write-Item "skip" $rel
        }
        elseif (Test-Path -LiteralPath $dest) {
            Copy-Item -LiteralPath $item.FullName -Destination $dest -Force
            Write-Item "upd" $rel
        }
        else {
            Copy-Item -LiteralPath $item.FullName -Destination $dest
            Write-Item "new" $rel
        }
    }
}

function Copy-File([string]$Source, [string]$Relative) {
    if (-not (Test-Path -LiteralPath $Source)) { return }
    $dest = Join-Path $Target $Relative
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }
    if ((Test-Path -LiteralPath $dest) -and -not $Force) {
        Write-Item "skip" $Relative
    }
    elseif (Test-Path -LiteralPath $dest) {
        Copy-Item -LiteralPath $Source -Destination $dest -Force
        Write-Item "upd" $Relative
    }
    else {
        Copy-Item -LiteralPath $Source -Destination $dest
        Write-Item "new" $Relative
    }
}

# --- 2. Инструмент и данные ----------------------------------------------------
Write-Step "Инструмент, шаблоны и модель стандарта"
Copy-Tree -Source (Join-Path $ToolkitRoot "tools\gost") -Destination (Join-Path $Target "tools\gost")
Copy-Tree -Source (Join-Path $ToolkitRoot "compliance") -Destination (Join-Path $Target "compliance")
Copy-File -Source (Join-Path $ToolkitRoot "LICENSE") -Relative "LICENSE"
Copy-File -Source (Join-Path $ToolkitRoot "NOTICE") -Relative "NOTICE"

# --- 3. CI-шлюз ----------------------------------------------------------------
Write-Step "CI-шлюз"
Copy-File -Source (Join-Path $ToolkitRoot ".github\workflows\gost-gate.yml") -Relative ".github\workflows\gost-gate.yml"
Copy-File -Source (Join-Path $ToolkitRoot ".gitverse\workflows\gost-gate.yaml") -Relative ".gitverse\workflows\gost-gate.yaml"

# --- 4. Инициализация каркаса --------------------------------------------------
Write-Step "Инициализация .gost/ и документов"
$VendoredGate = Join-Path $Target "tools\gost\gost.py"
$initArgs = @($VendoredGate, "--root", $Target, "init", "--project", $Name, "--owner", $Owner, "--profile", $Profile, "--version-tag", $VersionTag)
if (-not [string]::IsNullOrWhiteSpace($TestCommand)) {
    $initArgs += @("--test-command", $TestCommand)
}
# init вызывается без --force: уже заполненные документы и конфигурация сохраняются.
& python @initArgs
if ($LASTEXITCODE -ne 0) {
    throw "init завершился с кодом $LASTEXITCODE"
}

# --- 5. Фиксация версии каркаса ------------------------------------------------
Write-Step "Фиксация версии каркаса"
$commit = $null
if (Get-Command git -ErrorAction SilentlyContinue) {
    $commitOutput = & git -C $ToolkitRoot rev-parse HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and $commitOutput) {
        $commit = ($commitOutput | Select-Object -First 1).ToString().Trim()
    }
}
$toolVersion = $null
$versionOutput = & python $VendoredGate --version 2>$null
if ($LASTEXITCODE -eq 0 -and $versionOutput) {
    $toolVersion = ($versionOutput | Select-Object -First 1).ToString().Trim()
}
$marker = [ordered]@{
    source        = $ToolkitRoot
    source_commit = $commit
    tool_version  = $toolVersion
    profile       = $Profile
    synced_at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}
$markerPath = Join-Path $Target ".gost\toolkit.json"
$marker | ConvertTo-Json | Set-Content -LiteralPath $markerPath -Encoding utf8
Write-Item "new" ".gost\toolkit.json"

Write-Host ""
Write-Host "Готово. Дальше:" -ForegroundColor Cyan
Write-Host "  1) заполнить шаблоны в docs/security (заглушки шлюз блокирует намеренно);"
Write-Host "  2) python tools/gost/gost.py session new --title `"<цель>`""
Write-Host "  3) python tools/gost/gost.py gate --run-tests"
