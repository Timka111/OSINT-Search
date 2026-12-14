@echo off
chcp 65001 >nul
set "OSINT_BAT_PATH=%~f0"
set "OSINT_ROOT=%~dp0"
set "OSINT_MODE_ARG=%~1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c=[System.IO.File]::ReadAllText($env:OSINT_BAT_PATH,[System.Text.UTF8Encoding]::new($false)); $i=$c.LastIndexOf('#__GEOINTEL_PS__'); & ([scriptblock]::Create($c.Substring($i)))"
exit /b %ERRORLEVEL%
#__GEOINTEL_PS__
$ModeArg = if ($env:OSINT_MODE_ARG) { $env:OSINT_MODE_ARG } else { "" }

[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Host.UI.RawUI.WindowTitle = "OSINT-Search // GeoIntel Auto-Setup"

$Root = $env:OSINT_ROOT.TrimEnd('\')
$CfgDir = Join-Path $Root "config"
$CfgFile = Join-Path $CfgDir "geointel_config.json"
$AppExe = Join-Path $Root "release\OSINT-Search.exe"
if (-not (Test-Path $AppExe)) {
    $AppExe = Join-Path $Root "build\OSINT-Search.exe"
}

function Get-HardwareInfo {
    $ramGb = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
    $gpu = (Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name) -join ", "
    $vramMb = 0
    $smi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
    if ($smi) {
        try {
            $v = & nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | Select-Object -First 1
            if ($v -match '\d+') { $vramMb = [int]$Matches[0] }
        } catch {}
    }
    if ($vramMb -ge 7500) {
        $recModel = "qwen2.5vl:7b"
    } elseif ($vramMb -ge 3500) {
        $recModel = "gemma3:4b"
    } else {
        $recModel = "qwen2.5vl:3b"
    }
    return [pscustomobject]@{
        Gpu = $gpu
        VramMb = $vramMb
        RamGb = $ramGb
        RecModel = $recModel
    }
}

function Find-OllamaExe {
    $cmd = Get-Command ollama -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $p1 = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
    if (Test-Path $p1) { return $p1 }
    $p2 = Join-Path $env:ProgramFiles "Ollama\ollama.exe"
    if (Test-Path $p2) { return $p2 }
    return $null
}

function Save-GeoIntelConfig {
    param(
        [int]$Mode,
        [string]$ApiKey,
        [string]$Model,
        [string]$Endpoint,
        [string]$WebUrl,
        [string]$CliPath,
        [int]$TimeoutSec
    )
    if (-not (Test-Path $CfgDir)) {
        New-Item -ItemType Directory -Path $CfgDir -Force | Out-Null
    }
    $obj = [ordered]@{
        mode        = $Mode
        api_key     = $ApiKey
        model       = $Model
        endpoint    = $Endpoint
        web_url     = $WebUrl
        cli_path    = $CliPath
        timeout_sec = $TimeoutSec
    }
    $json = $obj | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($CfgFile, $json, [System.Text.UTF8Encoding]::new($false))
    Write-Host "  [OK] Конфиг сохранён: $CfgFile" -ForegroundColor Green
}

function Test-OllamaApi {
    try {
        return Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 2
    } catch {
        return $null
    }
}

function Show-Diagnostics {
    $hw = Get-HardwareInfo
    $ollamaExe = Find-OllamaExe
    Write-Host "============================================================================" -ForegroundColor Cyan
    Write-Host "  OSINT-SEARCH // ДИАГНОСТИКА GEOINTEL" -ForegroundColor Cyan
    Write-Host "============================================================================" -ForegroundColor Cyan
    Write-Host "  GPU          : $($hw.Gpu) ($($hw.VramMb) MB VRAM)"
    Write-Host "  RAM          : $($hw.RamGb) GB"
    Write-Host "  Рек. модель  : $($hw.RecModel) (локально БЕЗ API ключей)" -ForegroundColor Green
    if ($ollamaExe) {
        Write-Host "  Ollama       : УСТАНОВЛЕН ($ollamaExe)" -ForegroundColor Green
    } else {
        Write-Host "  Ollama       : НЕ УСТАНОВЛЕН (выберите [1] для автоустановки)" -ForegroundColor Yellow
    }
    $tags = Test-OllamaApi
    if ($tags) {
        $names = ($tags.models | ForEach-Object { $_.name }) -join ", "
        if (-not $names) { $names = "(нет скачанных моделей)" }
        Write-Host "  Ollama API   : ONLINE | Модели: $names" -ForegroundColor Green
    } else {
        Write-Host "  Ollama API   : OFFLINE (127.0.0.1:11434)" -ForegroundColor DarkGray
    }
    try {
        Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/health" -TimeoutSec 2 | Out-Null
        Write-Host "  GeoIntel Web : ONLINE (127.0.0.1:5000)" -ForegroundColor Green
    } catch {
        Write-Host "  GeoIntel Web : OFFLINE (127.0.0.1:5000)" -ForegroundColor DarkGray
    }
    if ($env:GEMINI_API_KEY) {
        Write-Host "  GEMINI_KEY   : ЗАДАН в переменных среды" -ForegroundColor Green
    } else {
        Write-Host "  GEMINI_KEY   : Не задан" -ForegroundColor DarkGray
    }
    if (Test-Path $CfgFile) {
        Write-Host "  Конфиг       : НАЙДЕН ($CfgFile)" -ForegroundColor Green
        Get-Content $CfgFile -Raw | Write-Host -ForegroundColor DarkGray
    } else {
        Write-Host "  Конфиг       : Не создан (OSINT-Search работает в режиме Auto без API)" -ForegroundColor Yellow
    }
    Write-Host "============================================================================" -ForegroundColor Cyan
}

function Offer-LaunchApp {
    param([bool]$AutoSilent = $false)
    if ($AutoSilent) { return }
    Write-Host ""
    if (Test-Path $AppExe) {
        $ans = Read-Host "Запустить OSINT-Search.exe сейчас? [Y/n]"
        if ($ans -notin @("n", "N", "н", "Н")) {
            Start-Process -FilePath $AppExe
        }
    }
    Read-Host "Нажмите Enter для выхода"
}

function Run-SetupOllama {
    param([bool]$AutoSilent = $false)
    $hw = Get-HardwareInfo
    $selectedModel = $hw.RecModel

    if (-not $AutoSilent) {
        Write-Host ""
        Write-Host "----------------------------------------------------------------------------" -ForegroundColor Cyan
        Write-Host "  НАСТРОЙКА ЛОКАЛЬНОГО VISION GEOINTEL БЕЗ API КЛЮЧЕЙ (OLLAMA)" -ForegroundColor Cyan
        Write-Host "----------------------------------------------------------------------------" -ForegroundColor Cyan
        Write-Host "  Доступные локальные Vision-модели:"
        Write-Host "    [1] gemma3:4b     (~3.3 ГБ — оптимально для 4 ГБ VRAM / RTX 3050, отлично знает мир)"
        Write-Host "    [2] qwen2.5vl:3b  (~3.2 ГБ — компактная, отлично читает кириллицу и вывески)"
        Write-Host "    [3] qwen2.5vl:7b  (~6.0 ГБ — максимальная точность, для 8+ ГБ VRAM или 16 ГБ RAM)"
        Write-Host ""
        $mc = Read-Host "Выберите модель [Enter = $selectedModel]"
        if ($mc -eq "1") { $selectedModel = "gemma3:4b" }
        elseif ($mc -eq "2") { $selectedModel = "qwen2.5vl:3b" }
        elseif ($mc -eq "3") { $selectedModel = "qwen2.5vl:7b" }
    }

    Write-Host ""
    Write-Host "[1/4] Проверка наличия Ollama..." -ForegroundColor Cyan
    $ollamaExe = Find-OllamaExe
    if ($ollamaExe) {
        Write-Host "  [OK] Ollama найден: $ollamaExe" -ForegroundColor Green
    } else {
        Write-Host "  Ollama не установлен. Выполняется автоматическая установка..." -ForegroundColor Yellow
        $winget = Get-Command winget -ErrorAction SilentlyContinue
        if ($winget) {
            Write-Host "  Установка через winget (Ollama.Ollama)..."
            & winget install -e --id Ollama.Ollama --accept-package-agreements --accept-source-agreements
        }
        $ollamaExe = Find-OllamaExe
        if (-not $ollamaExe) {
            Write-Host "  Загрузка официального установщика с ollama.com..."
            $setupTmp = Join-Path $env:TEMP "OllamaSetup.exe"
            try {
                Invoke-WebRequest -Uri "https://ollama.com/download/OllamaSetup.exe" -OutFile $setupTmp
                if (Test-Path $setupTmp) {
                    Write-Host "  Запуск тихой установки Ollama..."
                    Start-Process -FilePath $setupTmp -ArgumentList "/VERYSILENT", "/NORESTART" -Wait
                    Remove-Item $setupTmp -Force -ErrorAction SilentlyContinue
                }
            } catch {
                Write-Host "  [ОШИБКА] Не удалось скачать установщик: $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        $ollamaExe = Find-OllamaExe
        if (-not $ollamaExe) {
            Write-Host "  [ОШИБКА] Ollama не найден после установки. Скачайте вручную: https://ollama.com/download" -ForegroundColor Red
            if (-not $AutoSilent) { Read-Host "Нажмите Enter" }
            exit 1
        }
        Write-Host "  [OK] Ollama установлен: $ollamaExe" -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "[2/4] Запуск локального сервера Ollama (127.0.0.1:11434)..." -ForegroundColor Cyan
    $tags = Test-OllamaApi
    if (-not $tags) {
        Start-Process -FilePath $ollamaExe -ArgumentList "serve" -WindowStyle Hidden
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Seconds 1
            $tags = Test-OllamaApi
            if ($tags) { break }
        }
    }
    if ($tags) {
        Write-Host "  [OK] Сервер Ollama активен на http://127.0.0.1:11434" -ForegroundColor Green
    } else {
        Write-Host "  [WARN] Сервер Ollama ещё инициализируется, пробую загрузить модель..." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "[3/4] Загрузка Vision-модели $selectedModel (один раз, далее работает офлайн без API)..." -ForegroundColor Cyan
    & $ollamaExe pull $selectedModel
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  [ОШИБКА] Не удалось скачать модель $selectedModel." -ForegroundColor Red
        if (-not $AutoSilent) { Read-Host "Нажмите Enter" }
        exit 1
    }

    Write-Host ""
    Write-Host "[4/4] Сохранение конфигурации OSINT-Search..." -ForegroundColor Cyan
    Save-GeoIntelConfig -Mode 1 -ApiKey "" -Model $selectedModel `
        -Endpoint "http://127.0.0.1:11434/v1/chat/completions" `
        -WebUrl "http://127.0.0.1:5000" -CliPath "geointel" -TimeoutSec 120

    Write-Host ""
    Write-Host "============================================================================" -ForegroundColor Green
    Write-Host "  ГОТОВО! GeoIntel работает локально БЕЗ API КЛЮЧЕЙ (Ollama)" -ForegroundColor Green
    Write-Host "  Модель   : $selectedModel" -ForegroundColor Green
    Write-Host "  Endpoint : http://127.0.0.1:11434/v1/chat/completions" -ForegroundColor Green
    Write-Host "============================================================================" -ForegroundColor Green
    Offer-LaunchApp -AutoSilent $AutoSilent
}

function Run-SetupGemini {
    Write-Host ""
    Write-Host "----------------------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "  НАСТРОЙКА БЕСПЛАТНОГО GEMINI API (Google AI Studio)" -ForegroundColor Cyan
    Write-Host "----------------------------------------------------------------------------" -ForegroundColor Cyan
    $open = Read-Host "Открыть https://aistudio.google.com/apikey в браузере? [Y/n]"
    if ($open -notin @("n", "N", "н", "Н")) {
        Start-Process "https://aistudio.google.com/apikey"
    }
    $key = Read-Host "Вставьте API ключ (AIza...)"
    if ([string]::IsNullOrWhiteSpace($key)) {
        if ($env:GEMINI_API_KEY) {
            $key = $env:GEMINI_API_KEY
            Write-Host "  Используется переменная среды GEMINI_API_KEY." -ForegroundColor Yellow
        } else {
            Write-Host "  [ОШИБКА] Ключ не введён." -ForegroundColor Red
            return
        }
    }
    $key = $key.Trim()
    [System.Environment]::SetEnvironmentVariable("GEMINI_API_KEY", $key, "User")
    Write-Host "  Проверка API ключа и подбор актуальной модели..."
    $bestModel = "gemini-3-flash-preview"
    $pingBody = '{"contents":[{"parts":[{"text":"Reply OK"}]}],"generationConfig":{"maxOutputTokens":32}}'
    $verified = $false
    foreach ($cand in @("gemini-3-flash-preview", "gemini-3.1-flash-lite", "gemini-flash-lite-latest")) {
        try {
            $r = Invoke-RestMethod -Method Post -Uri "https://generativelanguage.googleapis.com/v1beta/models/${cand}:generateContent" `
                -Headers @{ "x-goog-api-key" = $key; "Content-Type" = "application/json" } -Body $pingBody -TimeoutSec 20
            if ($r.candidates) {
                $bestModel = $cand
                $verified = $true
                Write-Host "  [OK] Ключ подтверждён! Активная модель: $bestModel" -ForegroundColor Green
                break
            }
        } catch {}
    }
    if (-not $verified) {
        Write-Host "  [WARN] Не удалось подтвердить генерацию, сохранена модель по умолчанию: $bestModel" -ForegroundColor Yellow
    }

    Save-GeoIntelConfig -Mode 0 -ApiKey $key -Model $bestModel `
        -Endpoint "https://generativelanguage.googleapis.com/v1beta/models" `
        -WebUrl "http://127.0.0.1:5000" -CliPath "geointel" -TimeoutSec 90
    Offer-LaunchApp
}

function Run-SetupWeb {
    Write-Host ""
    Write-Host "----------------------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "  УСТАНОВКА ОРИГИНАЛЬНОГО atiilla/GeoIntel (geointel --web)" -ForegroundColor Cyan
    Write-Host "----------------------------------------------------------------------------" -ForegroundColor Cyan
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
    if (-not $py) {
        Write-Host "  [ОШИБКА] Python не найден. Установите Python 3.10+ или выберите [1] Ollama." -ForegroundColor Red
        Read-Host "Нажмите Enter"
        return
    }
    Write-Host "  Установка geointel через pip..."
    & $py.Source -m pip install --upgrade geointel
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  [ОШИБКА] Ошибка pip install geointel." -ForegroundColor Red
        Read-Host "Нажмите Enter"
        return
    }
    $key = $env:GEMINI_API_KEY
    if (-not $key) {
        $key = Read-Host "Введите Gemini API ключ для geointel --web (можно оставить пустым)"
    }
    if ($key) {
        [System.Environment]::SetEnvironmentVariable("GEMINI_API_KEY", $key.Trim(), "User")
    }
    Save-GeoIntelConfig -Mode 2 -ApiKey ($key.Trim()) -Model "gemini-3-flash-preview" `
        -Endpoint "https://generativelanguage.googleapis.com/v1beta/models" `
        -WebUrl "http://127.0.0.1:5000" -CliPath "geointel" -TimeoutSec 90

    Write-Host "  Запуск веб-сервера atiilla/GeoIntel на http://127.0.0.1:5000..." -ForegroundColor Green
    Start-Process -FilePath $py.Source -ArgumentList "-m", "geointel", "--web", "--host", "127.0.0.1", "--port", "5000"
    Offer-LaunchApp
}

switch ($ModeArg.ToLowerInvariant()) {
    "--ollama" { Run-SetupOllama -AutoSilent $true; exit 0 }
    "--auto"   { Run-SetupOllama -AutoSilent $true; exit 0 }
    "--gemini" { Run-SetupGemini; exit 0 }
    "--web"    { Run-SetupWeb; exit 0 }
    "--check"  { Show-Diagnostics; exit 0 }
}

while ($true) {
    Clear-Host
    $hw = Get-HardwareInfo
    Write-Host "============================================================================" -ForegroundColor Cyan
    Write-Host "  OSINT-SEARCH // GEOINTEL AUTO-SETUP" -ForegroundColor Cyan
    Write-Host "  Визуальная геолокация (atiilla/GeoIntel + Local Vision без API)" -ForegroundColor Cyan
    Write-Host "============================================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Оборудование : $($hw.Gpu) ($($hw.VramMb) MB VRAM) | RAM: $($hw.RamGb) GB"
    Write-Host "  Рекомендация : $($hw.RecModel) (локально, БЕЗ API ключей)" -ForegroundColor Green
    Write-Host ""
    Write-Host "  [1] БЕЗ API КЛЮЧЕЙ — Установить Ollama + Vision модель ($($hw.RecModel)) [Рекомендуется]" -ForegroundColor Green
    Write-Host "      * Полностью локально, бесплатно, без лимитов и регистрации"
    Write-Host "      * Автоматически установит Ollama, скачает модель и настроит OSINT-Search"
    Write-Host ""
    Write-Host "  [2] БЕСПЛАТНЫЙ GEMINI API — Настроить ключ Google AI Studio (облако)"
    Write-Host "      * Не нагружает видеокарту и диск, 10 секунд на настройку"
    Write-Host ""
    Write-Host "  [3] ОРИГИНАЛЬНЫЙ atiilla/GeoIntel — pip install geointel + веб-сервер"
    Write-Host "      * Подключает локальный сервер geointel --web (http://127.0.0.1:5000)"
    Write-Host ""
    Write-Host "  [4] ДИАГНОСТИКА — Проверить Ollama, модели, GPU, API ключ и конфиг"
    Write-Host "  [0] Выход"
    Write-Host ""
    $ch = Read-Host "Выберите вариант [1-4, Enter = 1]"
    if ([string]::IsNullOrWhiteSpace($ch)) { $ch = "1" }
    switch ($ch) {
        "1" { Run-SetupOllama; exit 0 }
        "2" { Run-SetupGemini; exit 0 }
        "3" { Run-SetupWeb; exit 0 }
        "4" { Show-Diagnostics; Write-Host ""; Read-Host "Нажмите Enter для возврата в меню" }
        "0" { exit 0 }
    }
}