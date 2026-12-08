<#
.SYNOPSIS
    Tu dong kiem tra, cai dat hoac nap cau hinh Sysmon (bao gom Event ID 22) cho PrivacyGuard.
    An toan: khong bao gio lam sap luong khoi dong neu may khong co quyen hoac thieu Sysmon64.exe.
#>

param(
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Continue"

$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $ProjectRoot "collector\sysmonconfig.xml"
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   PRIVACYGUARD - KIEM TRA & CAU HINH SYSMON (EVENT 22)     " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

if (-not (Test-Path $ConfigPath)) {
    Write-Host "[!] Khong tim thay file cau hinh Sysmon: $ConfigPath" -ForegroundColor Yellow
    Write-Host "    PrivacyGuard van se khoi dong o che do co ban/demo." -ForegroundColor Gray
    exit 0
}

$bundledSysmon = Join-Path $ProjectRoot "assets\sysmon\Sysmon64.exe"
$sysmonSvc = Get-Service -Name "Sysmon64", "Sysmon" -ErrorAction SilentlyContinue | Select-Object -First 1

function Find-SysmonExecutable {
    if (Test-Path $bundledSysmon) {
        return $bundledSysmon
    }
    $cmd = Get-Command "Sysmon64.exe", "Sysmon.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) {
        return $cmd.Source
    }
    foreach ($winPath in @(
        (Join-Path $env:SystemRoot "Sysmon64.exe"),
        (Join-Path $env:SystemRoot "Sysmon.exe")
    )) {
        if (Test-Path $winPath) {
            return $winPath
        }
    }
    return $null
}

if ($null -ne $sysmonSvc) {
    Write-Host "[+] Phat hien dich vu Sysmon dang co tren may: $($sysmonSvc.Name) ($($sysmonSvc.Status))" -ForegroundColor Green
    if ($sysmonSvc.Status -ne "Running") {
        try {
            Start-Service -Name $sysmonSvc.Name -ErrorAction Stop
            Write-Host "[+] Da khoi dong dich vu $($sysmonSvc.Name)." -ForegroundColor Green
        } catch {
            Write-Host "[!] Khong the khoi dong $($sysmonSvc.Name) (can quyen Admin): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    $sysmonExe = Find-SysmonExecutable
    if ($sysmonExe) {
        Write-Host "[*] Dang nap cau hinh Event ID 22 tu $ConfigPath..." -ForegroundColor Cyan
        try {
            & $sysmonExe -c $ConfigPath 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "[+] Da cap nhat cau hinh Sysmon (bao gom DNS Event 22) thanh cong!" -ForegroundColor Green
            } else {
                Write-Host "[!] Cap nhat cau hinh Sysmon tra ve ma $LASTEXITCODE (co the can quyen Admin)." -ForegroundColor Yellow
            }
        } catch {
            Write-Host "[!] Khong the nap cau hinh Sysmon: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        Write-Host "[i] Sysmon da duoc cai san nhung khong tim thay Sysmon64.exe de nap lai XML; giu nguyen cau hinh hien tai." -ForegroundColor Gray
    }
    exit 0
}

# Sysmon chua duoc cai dat
if (Test-Path $bundledSysmon) {
    Write-Host "[*] Chua co Sysmon. Dang tu dong cai dat tu $bundledSysmon..." -ForegroundColor Cyan
    try {
        & $bundledSysmon -accepteula -i $ConfigPath 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[+] Da cai dat Sysmon va bat giam sat DNS (Event 22) thanh cong!" -ForegroundColor Green
        } else {
            Write-Host "[!] Cai dat Sysmon tra ve ma $LASTEXITCODE. Hay chay bang quyen Administrator." -ForegroundColor Yellow
        }
    } catch {
        Write-Host "[!] Loi khi cai Sysmon: $($_.Exception.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host "[i] May chua cai Sysmon va khong co file assets\sysmon\Sysmon64.exe di kem." -ForegroundColor Yellow
    Write-Host "    PrivacyGuard van se khoi dong binh thuong o che do co ban / Demo chong lua dao." -ForegroundColor Yellow
    Write-Host "    (Neu muon giam sat he thong sau hon, chi can chep Sysmon64.exe vao assets\sysmon\ va chay lai.)" -ForegroundColor Gray
}

exit 0
