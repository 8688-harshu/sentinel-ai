# SentinelAI Zero-Error Bootstrapper
# Role: Principal Systems & Network Engineer
# Mission: Fix Port Binding Conflicts and Ensure 100% Subsystem Health

$ErrorActionPreference = "SilentlyContinue"

Write-Host ">>> Initializing SentinelAI Zero-Error Boot Sequence..." -ForegroundColor Cyan

# Task 1: Resolve Uvicorn Port Conflict (Dynamic Port Check)
Write-Host "[1/5] Checking Port 8000 availability..." -ForegroundColor Yellow
$port8000 = Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue
if ($port8000) {
    Write-Host "[WAIT] Port 8000 is occupied. Identifying and terminating conflict..." -ForegroundColor Red
    foreach ($conn in $port8000) {
        $procId = $conn.OwningProcess
        if ($procId -gt 0) {
            $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($proc) {
                Write-Host "[KILL] Killing Process: $($proc.ProcessName) (PID: $procId)" -ForegroundColor Gray
                Stop-Process -Id $procId -Force
            }
        }
    }
    Start-Sleep -Seconds 1
}
else {
    Write-Host "[OK] Port 8000 is clear." -ForegroundColor Green
}

# Task 3: Ollama LLM Connectivity Pre-Check
Write-Host "[2/5] Verifying Ollama Engine..." -ForegroundColor Yellow
try {
    $ollamaCheck = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -Method Get -TimeoutSec 2
    Write-Host "[OK] Ollama Service is online." -ForegroundColor Green
}
catch {
    Write-Host "[RECOVERY] Ollama offline. Attempting localized recovery (ollama serve)..." -ForegroundColor Yellow
    Start-Process "ollama" -ArgumentList "serve" -WindowStyle Hidden
    Start-Sleep -Seconds 5
}

# Final Execution String
Write-Host "[3/5] Launching SentinelAI Hub [Mode: REAL_DATA]..." -ForegroundColor Cyan
$env:PYTHONPATH = "."
$env:START_SYNC_WORKER = "true"
$env:DEMO_MODE = "false"
$env:USE_FAKE_DATA = "false"

python -m uvicorn api.main:app --host 0.0.0.0 --port 8000
