# Run from the ai-eval-studio root directory
$ErrorActionPreference = "Stop"

if (-not (Test-Path ".\.venv")) {
    Write-Host "Creating Python virtual environment..." -ForegroundColor Cyan
    python -m venv .venv
}

Write-Host "Activating virtual environment and installing dependencies..." -ForegroundColor Cyan
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt

Write-Host "Starting AI Eval Studio on http://127.0.0.1:8000 ..." -ForegroundColor Green
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload