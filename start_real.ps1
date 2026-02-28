# ╔══════════════════════════════════════════════════════════════════╗
# ║             SENTINELAI — REAL DATA STARTUP (WINDOWS)             ║
# ╚══════════════════════════════════════════════════════════════════╝

Write-Host "🚀 Booting SentinelAI in REAL DATA mode..." -ForegroundColor Cyan

# 1. Check for .env
if (!(Test-Path ".env")) {
    Write-Host "❌ .env file missing! Copying .env.example..." -ForegroundColor Red
    Copy-Item ".env.example" ".env"
    Write-Host "⚠️  Please update .env with your real credentials and run this script again." -ForegroundColor Yellow
    exit
}

# 2. Start Backend
Write-Host "🛰️  Starting Backend (FastAPI)..." -ForegroundColor Green
$env:PYTHONPATH = ".;$env:PYTHONPATH"
Start-Process python -ArgumentList "-m uvicorn api.main:app --host 0.0.0.0 --port 8000" -NoNewWindow

# 3. Start Frontend
Write-Host "💻 Starting Frontend (React)..." -ForegroundColor Green
Set-Location frontend
npm run dev
