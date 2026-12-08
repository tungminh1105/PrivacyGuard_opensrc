param(
    [string]$DbPath = "",
    [switch]$Toast
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($DbPath)) {
    $DbPath = Join-Path $ProjectRoot "data\privacyguard.db"
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "   PRIVACYGUARD - SAFE ANTI-SCAM TEST (KHONG GAY HAI)       " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# 1. Tao tep gia lap trong data/FakeDocuments. Day la tep van ban gia,
#    KHONG phai ma thuc thi va KHONG bao gio duoc chay boi script nay.
$docsDir = Join-Path $ProjectRoot "data\FakeDocuments"
if (-not (Test-Path $docsDir)) {
    New-Item -ItemType Directory -Path $docsDir -Force | Out-Null
}
$sampleFile = Join-Path $docsDir "VNeID_CapNhat_2026.exe"
$safePayload = "PRIVACYGUARD SAFE TEST FILE - THIS IS NOT AN EXECUTABLE. DO NOT RUN." * 5
Set-Content -Path $sampleFile -Value $safePayload -Encoding ASCII

# 2. Gan ADS Zone.Identifier mo phong trinh duyet tai tu domain gia mao.
$zoneContent = @"
[ZoneTransfer]
ZoneId=3
HostUrl=https://dichvucong-vneid.xyz/VNeID_CapNhat_2026.exe
ReferrerUrl=https://dichvucong-vneid.xyz/
"@
Set-Content -Path "${sampleFile}:Zone.Identifier" -Value $zoneContent -Encoding ASCII
Write-Host "[1/3] Da tao tep gia lap + ADS Zone.Identifier:" -ForegroundColor Green
Write-Host "      $sampleFile" -ForegroundColor DarkGray

# 3. Kich hoat mot truy van DNS that (neu Sysmon dang bat, Event 22 co the
#    duoc ghi nhan). Day chi la truy van ten mien gia, khong tai/khong mo file.
Write-Host "[2/3] Dang kich hoat truy van DNS gia lap dichvucong-vneid.xyz..." -ForegroundColor Yellow
try {
    Resolve-DnsName -Name "dichvucong-vneid.xyz" -ErrorAction SilentlyContinue | Out-Null
} catch {
    # Domain gia co the khong ton tai; khong anh huong den phan mo phong.
}
Write-Host "      -> Da gui truy van DNS (neu co Sysmon, Event 22 se xuat hien)." -ForegroundColor Green

# 4. Chay guard_service voi du lieu mo phong de sinh canh bao that vao DB.
Write-Host "[3/3] Dang chay Anti-Scam Engine va ghi canh bao vao DB..." -ForegroundColor Yellow
$pyExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $pyExe)) {
    $pyExe = "python"
}
$env:PYTHONPATH = $ProjectRoot
$env:PYTHONIOENCODING = "utf-8"

$pyCode = @'
import json
import os
import sys
import time

from core.store import EventStore
from core.guard_service import RealtimeGuardService

db_path = os.path.abspath(sys.argv[1])
project_root = os.path.abspath(sys.argv[2])
sample_file = os.path.abspath(sys.argv[3])
enable_toast = len(sys.argv) > 4 and sys.argv[4] == "1"
config_path = os.path.join(project_root, "config.yaml")

now = time.time()
run_id = f"scam-test-{int(now * 1000)}"
service = RealtimeGuardService(
    db_path=db_path,
    config_path=config_path,
    enable_toast=enable_toast,
    poll_sysmon=False,
)
# This is a safe synthetic replay; let the guard consider events from the
# last few minutes as if it had already been running.
service._monitoring_since = now - 300.0
store = service.store

browser_key = "{" + run_id + "-browser}"
browser_pid = 41001
store.upsert_process({
    "proc_key": browser_key,
    "pid": browser_pid,
    "ppid": 40000,
    "name": "chrome.exe",
    "exe_path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "signed": 1,
    "publisher": "Google",
    "start_ts": now - 30.0,
    "end_ts": None,
})

# Scenario A: phishing DNS domain (Event 22).
store.insert_events_batch([{
    "ts": now - 20.0,
    "pid": browser_pid,
    "ppid": 40000,
    "proc_key": browser_key,
    "type": "dns_query",
    "path": "dichvucong-vneid.xyz",
    "dest_ip": None,
    "dest_port": 53,
    "proto": "dns",
    "nbytes": 0,
    "source": "sysmon",
    "extra_json": {
        "query_name": "dichvucong-vneid.xyz",
        "query_results": "",
        "query_status": "0",
        "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    },
}])

# Scenario B: fake VNeID download with ADS Zone.Identifier.
store.upsert_file_zone({
    "path": sample_file,
    "host_domain": "dichvucong-vneid.xyz",
    "referrer_domain": "dichvucong-vneid.xyz",
    "zone_id": "3",
    "proc_key": browser_key,
    "ts": now - 15.0,
})
store.insert_events_batch([{
    "ts": now - 15.0,
    "pid": browser_pid,
    "ppid": 40000,
    "proc_key": browser_key,
    "type": "file_create",
    "path": sample_file,
    "dest_ip": None,
    "dest_port": None,
    "proto": None,
    "nbytes": 0,
    "source": "sysmon",
    "extra_json": {
        "zone": {
            "host_domain": "dichvucong-vneid.xyz",
            "referrer_domain": "dichvucong-vneid.xyz",
            "zone_id": "3",
        }
    },
}])

# Scenario C: remote-control tool starts from the download folder shortly after.
remote_key = "{" + run_id + "-remote}"
remote_pid = 41002
remote_exe = os.path.join(project_root, "data", "FakeDocuments", "UltraViewer_Setup.exe")
store.upsert_process({
    "proc_key": remote_key,
    "pid": remote_pid,
    "ppid": browser_pid,
    "name": "UltraViewer_Setup.exe",
    "exe_path": remote_exe,
    "signed": 0,
    "publisher": None,
    "start_ts": now - 5.0,
    "end_ts": None,
})
store.insert_events_batch([{
    "ts": now - 5.0,
    "pid": remote_pid,
    "ppid": browser_pid,
    "proc_key": remote_key,
    "type": "proc_start",
    "path": remote_exe,
    "dest_ip": None,
    "dest_port": None,
    "proto": None,
    "nbytes": 0,
    "source": "sysmon",
    "extra_json": {"image": remote_exe},
}])

try:
    created = service.scan_now(poll_sysmon=False)
    cur = service.store.conn.cursor()
    cur.execute(
        "SELECT id, ts, proc_key, score, severity, evidence FROM alerts "
        "WHERE detector = 'AntiScamEngine' ORDER BY id DESC LIMIT 12"
    )
    rows = cur.fetchall()

    print("")
    print(f"DB: {db_path}")
    print(f"Alerts created in this scan: {created}")
    print("3 SAMPLE ANTI-SCAM ALERTS")
    print("=" * 60)
    shown = 0
    seen_types = set()
    for row in rows:
        try:
            ev = json.loads(row[5]) if isinstance(row[5], str) else dict(row[5] or {})
        except Exception:
            continue
        scam_type = ev.get("scam_type", "UNKNOWN")
        if scam_type in seen_types:
            continue
        seen_types.add(scam_type)
        item = {
            "alert_id": row[0],
            "score": ev.get("score", ev.get("score_100")),
            "severity": ev.get("severity", row[4]),
            "category": ev.get("category", "ANTI_SCAM"),
            "scam_type": scam_type,
            "user_title": ev.get("user_title"),
            "user_summary": ev.get("user_summary"),
            "recommended_action": ev.get("recommended_action"),
        }
        print(json.dumps(item, ensure_ascii=False))
        shown += 1
        if shown >= 3:
            break
    if shown == 0:
        print("(Khong co canh bao moi. Hay kiem tra config.yaml va DB.)")
finally:
    service.stop()
'@

$toastFlag = if ($Toast) { "1" } else { "0" }
$tempPy = Join-Path ([System.IO.Path]::GetTempPath()) ("privacyguard_scam_test_{0}.py" -f [guid]::NewGuid().ToString("N"))
[System.IO.File]::WriteAllText($tempPy, $pyCode, (New-Object System.Text.UTF8Encoding($false)))
try {
    & $pyExe $tempPy $DbPath $ProjectRoot $sampleFile $toastFlag
} finally {
    Remove-Item -LiteralPath $tempPy -Force -ErrorAction SilentlyContinue
}

Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "Hoan tat. Tep gia lap chi nam trong data/FakeDocuments." -ForegroundColor Cyan
Write-Host "Khong co tep that nao bi xoa, khong co ma doc nao duoc chay." -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
