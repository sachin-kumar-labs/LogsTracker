<#
.SYNOPSIS
    LogsTracker Safe Shutdown Script
.DESCRIPTION
    Safely terminates any backend process listening on port 8001 and frontend process on port 5173.
#>

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "       LogsTracker — Safe Shutdown Utility               " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

function Stop-PortProcess {
    param([int]$Port, [string]$ServiceName)
    $connections = Get-NetTCPConnection -LocalPort $Port -ErrorAction SilentlyContinue | Where-Object { $_.State -eq "Listen" }
    if ($connections) {
        $pids = $connections | Select-Object -ExpandProperty OwningProcess -Unique
        foreach ($pidToStop in $pids) {
            $proc = Get-Process -Id $pidToStop -ErrorAction SilentlyContinue
            if ($proc) {
                Write-Host "Stopping $ServiceName (PID $pidToStop, Process: $($proc.ProcessName)) on port $Port..." -ForegroundColor Yellow
                Stop-Process -Id $pidToStop -Force
                Write-Host "[OK] $ServiceName stopped successfully." -ForegroundColor Green
            }
        }
    } else {
        Write-Host "[OK] No active process listening on port $Port ($ServiceName)." -ForegroundColor Gray
    }
}

Stop-PortProcess -Port 8001 -ServiceName "Backend API (Uvicorn)"
Stop-PortProcess -Port 5173 -ServiceName "Frontend UI (Vite)"

Write-Host "`nLogsTracker shutdown complete.`n" -ForegroundColor Green
