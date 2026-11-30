<#
.SYNOPSIS
    LogsTracker One-Click Startup Script
.DESCRIPTION
    Safely checks prerequisites, verifies ports, activates the Python virtual environment,
    starts the FastAPI backend on port 8001, and starts the Vite frontend on port 5173.
#>

[CmdletBinding()]
param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

# Set Project Roots
$ProjectRoot = $PSScriptRoot
$BackendDir = Join-Path $ProjectRoot "backend"
$FrontendDir = Join-Path $ProjectRoot "frontend"
$VenvPython = Join-Path $BackendDir "venv\Scripts\python.exe"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "       LogsTracker — Local Environment Launcher          " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Project Location: $ProjectRoot" -ForegroundColor Gray

# ----------------------------------------------------------------------
# 1. Prerequisite Checks
# ----------------------------------------------------------------------
Write-Host "`n[1/5] Checking prerequisites..." -ForegroundColor Yellow

if (-not (Test-Path $VenvPython)) {
    Write-Host "ERROR: Python virtual environment not found at:" -ForegroundColor Red
    Write-Host "  $VenvPython" -ForegroundColor Red
    Write-Host "Please create the venv: cd backend; python -m venv venv" -ForegroundColor Red
    exit 1
}

$PyVer = & $VenvPython --version
Write-Host "  [OK] Backend Python: $PyVer" -ForegroundColor Green

# Check Node and npm
try {
    $NodeVer = & node -v
    Write-Host "  [OK] Node.js: $NodeVer" -ForegroundColor Green
} catch {
    Write-Host "ERROR: Node.js is not installed or not in PATH." -ForegroundColor Red
    exit 1
}

# ----------------------------------------------------------------------
# 2. Port Conflict Checks (Ports 8001 & 5173)
# ----------------------------------------------------------------------
Write-Host "`n[2/5] Checking port availability..." -ForegroundColor Yellow

function Check-PortBusy {
    param([int]$Port)
    $conn = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue | Where-Object { $_.State -eq "Listen" }
    return $conn
}

$BackendPortConn = Check-PortBusy -Port 8001
if ($BackendPortConn) {
    $PidUsingPort = $BackendPortConn[0].OwningProcess
    $ProcName = (Get-Process -Id $PidUsingPort -ErrorAction SilentlyContinue).ProcessName
    Write-Host "  [WARNING] Port 8001 is currently occupied by PID $PidUsingPort ($ProcName)." -ForegroundColor Yellow
    $choice = Read-Host "  Do you want to terminate this process to start LogsTracker backend? (y/n)"
    if ($choice -eq 'y' -or $choice -eq 'Y') {
        Stop-Process -Id $PidUsingPort -Force
        Start-Sleep -Seconds 1
        Write-Host "  [OK] Process $PidUsingPort terminated. Port 8001 is now free." -ForegroundColor Green
    } else {
        Write-Host "  Startup aborted by user." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "  [OK] Port 8001 (Backend API) is available." -ForegroundColor Green
}

$FrontendPortConn = Check-PortBusy -Port 5173
if ($FrontendPortConn) {
    $PidUsingPort = $FrontendPortConn[0].OwningProcess
    $ProcName = (Get-Process -Id $PidUsingPort -ErrorAction SilentlyContinue).ProcessName
    Write-Host "  [WARNING] Port 5173 is currently occupied by PID $PidUsingPort ($ProcName)." -ForegroundColor Yellow
    $choice = Read-Host "  Do you want to terminate this process to start LogsTracker frontend? (y/n)"
    if ($choice -eq 'y' -or $choice -eq 'Y') {
        Stop-Process -Id $PidUsingPort -Force
        Start-Sleep -Seconds 1
        Write-Host "  [OK] Process $PidUsingPort terminated. Port 5173 is now free." -ForegroundColor Green
    } else {
        Write-Host "  Startup aborted by user." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "  [OK] Port 5173 (Frontend UI) is available." -ForegroundColor Green
}

# ----------------------------------------------------------------------
# 3. Start Backend Process (FastAPI / Uvicorn)
# ----------------------------------------------------------------------
Write-Host "`n[3/5] Starting FastAPI Backend on port 8001..." -ForegroundColor Yellow

$BackendCmd = "cd '$BackendDir'; & '$VenvPython' -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload"
$BackendProcess = Start-Process powershell.exe -ArgumentList "-NoExit", "-Command", $BackendCmd -PassThru

Write-Host "  Backend process started with PID: $($BackendProcess.Id)" -ForegroundColor Cyan
Write-Host "  Waiting for backend health readiness..." -ForegroundColor Gray

# Poll /health up to 15 seconds
$IsReady = $false
for ($i = 1; $i -le 15; $i++) {
    Start-Sleep -Seconds 1
    try {
        $response = Invoke-RestMethod -Uri "http://127.0.0.1:8001/health" -TimeoutSec 2 -ErrorAction SilentlyContinue
        if ($response.status -eq "healthy") {
            $IsReady = $true
            break
        }
    } catch {}
}

if ($IsReady) {
    Write-Host "  [OK] Backend is healthy and ready!" -ForegroundColor Green
} else {
    Write-Host "  [WARNING] Backend did not respond within 15 seconds. Please check the backend console window for errors." -ForegroundColor Yellow
}

# ----------------------------------------------------------------------
# 4. Start Frontend Process (Vite Dev Server)
# ----------------------------------------------------------------------
Write-Host "`n[4/5] Starting Vite Frontend on port 5173..." -ForegroundColor Yellow

$FrontendCmd = "cd '$FrontendDir'; npm run dev"
$FrontendProcess = Start-Process powershell.exe -ArgumentList "-NoExit", "-Command", $FrontendCmd -PassThru

Write-Host "  Frontend process started with PID: $($FrontendProcess.Id)" -ForegroundColor Cyan
Start-Sleep -Seconds 3

# ----------------------------------------------------------------------
# 5. Summary & URLs
# ----------------------------------------------------------------------
Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "       LogsTracker is Now Running Successfully!           " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "`nAccess URLs:" -ForegroundColor White
Write-Host "  Frontend UI:               http://localhost:5173" -ForegroundColor Cyan
Write-Host "  Backend API:                http://127.0.0.1:8001" -ForegroundColor Cyan
Write-Host "  Interactive Swagger Docs:   http://127.0.0.1:8001/docs" -ForegroundColor Cyan
Write-Host "  Health Status Endpoint:     http://127.0.0.1:8001/health" -ForegroundColor Cyan
Write-Host "`nTo Stop LogsTracker:" -ForegroundColor Yellow
Write-Host "  Run: .\stop_logs_tracker.ps1" -ForegroundColor Yellow
Write-Host "  Or simply close the separate Backend and Frontend PowerShell windows.`n" -ForegroundColor Gray

# Open browser if requested
if (-not $NoBrowser) {
    Start-Process "http://localhost:5173"
}
