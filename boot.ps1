# Boot SentinelAI in Real Data Mode with Visible Terminals

Write-Host "🚀 Launching SentinelAI Full Stack..." -ForegroundColor Cyan

# 1. Start Backend in a new visible window
Write-Host "🛰️  Starting Backend (FastAPI + Real Sensors) in a new window..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd 'C:\Users\SRI RAM\.gemini\antigravity\scratch\sentinel_ai'; .\start_sentinel.ps1" -WindowStyle Normal

# 2. Start Frontend in a new visible window
Write-Host "💻 Starting Frontend (React) in a new window..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd 'C:\Users\SRI RAM\.gemini\antigravity\scratch\sentinel_ai\frontend'; npm run dev" -WindowStyle Normal

Write-Host "✅ Both services are starting up! Check the new windows for real-time logs." -ForegroundColor Yellow
Write-Host "🌍 Once ready, open your browser to: http://localhost:5173" -ForegroundColor White
