<#
Run-UbuntuAtomics.ps1
Safe Atomic Red Team batch for Ubuntu-Victim-1 (10.20.3.185).

Safety:
  - Explicit test numbers only. A technique never runs "all tests".
  - Wipe/destructive techniques are banned (T1070, T1485, T1561, T1490, T1529).
  - Pre-flight reads every test's real command and REFUSES TO START if any
    matches a destructive pattern (recursive rm, rm -f /, shred, dd, mkfs,
    truncate, wipefs, writes to raw disks, shutdown/reboot).
  - Every test is cleaned up right after it runs.

Dry run (prints each test's command, runs nothing):
  sudo pwsh /home/ubuntu/Run-UbuntuAtomics.ps1 -DryRun

Real run, detached so it survives SSH drops:
  cd /home/ubuntu && sudo nohup pwsh /home/ubuntu/Run-UbuntuAtomics.ps1 -Rounds 3 > atomics_run.log 2>&1 &

Writes /home/ubuntu/ubuntu_atomic_manifest.csv one line per test:
  technique,test,run,start_utc,end_utc,malicious
#>
param(
  [int]$Rounds = 3,
  [switch]$DryRun,
  [string]$Atomics = "/home/ubuntu/AtomicRedTeam/atomics",
  [string]$Manifest = "/home/ubuntu/ubuntu_atomic_manifest.csv",
  [int]$GapSeconds = 8
)

Import-Module /home/ubuntu/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1 -Force

# TECHNIQUE:TEST  (test numbers confirmed with -ShowDetailsBrief on 2026-11-19)
$Tests = @(
  "T1136.001:1",   # Create a user account on a Linux system
  "T1136.001:6",   # Create a new user in Linux with root UID and GID

  "T1003.008:1",   # Access /etc/shadow (Local)
  "T1003.008:3",   # Access /etc/passwd (Local)
  "T1003.008:4",   # Access shadow/passwd with a standard bin that's not cat
  "T1087.001:1",   # Enumerate all accounts (Local)
  "T1087.001:3",   # View accounts with UID 0
  "T1087.001:6",   # Enumerate users and groups
  "T1082:3",       # List OS Information
  "T1082:8",       # Hostname Discovery
  "T1057:1",       # Process Discovery - ps
  "T1016:3",       # System Network Configuration Discovery
  "T1033:2",       # System Owner/User Discovery
  "T1083:4",       # Nix File and Directory Discovery 2
  "T1053.003:3",   # Cron - Add script to /etc/cron.d folder
  "T1110.001:5"    # SUDO Brute Force - Debian
)

$Banned = @('T1070','T1485','T1561','T1490','T1529')
$Danger = @(
  'rm\s+-[a-zA-Z]*r',               # any recursive rm
  'rm\s+-[a-zA-Z]*f\s+/(\s|\*|$)',  # rm -f / or rm -f /*
  '\bshred\b', '\bdd\s', '\bmkfs', '\btruncate\b', '\bwipefs\b',
  '>\s*/dev/(sd|nvme|xvd)',
  '\bshutdown\b', '\breboot\b', '\bhalt\b', '\bpoweroff\b'
)

function Get-TestInfo($tech, $num) {
  $yaml = Join-Path $Atomics "$tech/$tech.yaml"
  $t = (Get-AtomicTechnique -Path $yaml).atomic_tests[$num - 1]
  return @{ name = $t.name; platforms = ($t.supported_platforms -join ','); command = [string]$t.executor.command }
}

# ---- Pre-flight: check EVERY test before running ANY ----
$plan = @()
foreach ($e in $Tests) {
  $tech, $n = $e.Split(':'); $num = [int]$n
  foreach ($b in $Banned) { if ($tech.StartsWith($b)) { throw "BANNED technique in list: $tech. Nothing was run." } }
  $info = Get-TestInfo $tech $num
  if ($info.platforms -notmatch 'linux') { throw "$tech-$num is not a Linux test ($($info.platforms)). Nothing was run." }
  foreach ($p in $Danger) {
    if ($info.command -match $p) { throw "REFUSED $tech-$num ($($info.name)): command matches '$p'. Nothing was run." }
  }
  $plan += [pscustomobject]@{ tech = $tech; num = $num; name = $info.name; command = $info.command }
}

"Pre-flight passed: $($plan.Count) tests x $Rounds rounds"
foreach ($p in $plan) {
  ""
  "== " + $p.tech + "-" + $p.num + "  " + $p.name
  ($p.command.Trim() -split "`n") | ForEach-Object { "   " + $_ }
}
if ($DryRun) { ""; "Dry run only. Nothing executed."; return }

# ---- Run ----
if (-not (Test-Path $Manifest)) {
  "technique,test,run,start_utc,end_utc,malicious" | Out-File $Manifest -Encoding ascii
}

foreach ($p in $plan) {
  Invoke-AtomicTest $p.tech -TestNumbers $p.num -GetPrereqs -PathToAtomicsFolder $Atomics | Out-Null
}

for ($r = 1; $r -le $Rounds; $r++) {
  foreach ($p in $plan) {
    $s = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
    Invoke-AtomicTest $p.tech -TestNumbers $p.num -PathToAtomicsFolder $Atomics
    $end = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
    Invoke-AtomicTest $p.tech -TestNumbers $p.num -Cleanup -PathToAtomicsFolder $Atomics | Out-Null
    "$($p.tech),$($p.num),$r,$s,$end,1" | Out-File $Manifest -Append -Encoding ascii
    "[$end] round $r done: $($p.tech)-$($p.num)"
    Start-Sleep $GapSeconds
  }
}
""
"Done. Manifest: $Manifest"
