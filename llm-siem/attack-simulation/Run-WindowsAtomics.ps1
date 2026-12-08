<#
Run-WindowsAtomics.ps1
Safe Atomic Red Team batch for the Windows Victim. Same safety design as
Run-UbuntuAtomics.ps1.

Safety:
  - Explicit test numbers only. A technique never runs "all tests".
  - Wipe/destructive techniques are banned (T1070, T1485, T1486, T1490, T1529, T1561).
  - Pre-flight reads every test's real command and REFUSES TO START if any
    matches a destructive pattern.
  - Every test is cleaned up right after it runs.

Add your tests to $Tests below as "TECHNIQUE:TESTNUMBER".
Find test numbers with:
  Invoke-AtomicTest T#### -ShowDetailsBrief -PathToAtomicsFolder C:\AtomicRedTeam\atomics

Dry run (prints each test's command, runs nothing), elevated PowerShell:
  powershell -ExecutionPolicy Bypass -File C:\Run-WindowsAtomics.ps1 -DryRun

Real run, hidden so it survives RDP/session drops:
  Start-Process powershell -WindowStyle Hidden -ArgumentList '-ExecutionPolicy Bypass -File C:\Run-WindowsAtomics.ps1 -Rounds 5'

Writes C:\win_atomic_manifest_v2.csv one line per test:
  technique,test,run,start_utc,end_utc,malicious
Progress log: C:\win_atomics_run.log
#>
param(
  [int]$Rounds = 5,
  [switch]$DryRun,
  [string]$Atomics = "C:\AtomicRedTeam\atomics",
  [string]$Manifest = "C:\win_atomic_manifest_v2.csv",
  [string]$RunLog = "C:\win_atomics_run.log",
  [int]$GapSeconds = 8
)

Import-Module C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1 -Force

# ---- ADD YOUR TESTS HERE: "TECHNIQUE:TESTNUMBER" ----
$Tests = @(
  # "T####:N",
)

$Banned = @('T1070','T1485','T1486','T1490','T1529','T1561')
$Danger = @(
  'Remove-Item\b.*-Recurse',          # recursive delete
  '\b(rd|rmdir)\s+/s',                # cmd recursive delete
  '\bdel\s+.*/s',                     # cmd recursive delete
  '\bformat\s+[a-z]:',                # format a drive
  '\bClear-Disk\b', '\bdiskpart\b', '\bcipher\s+/w',
  '\bvssadmin\b.*\bdelete\b', '\bwbadmin\b.*\bdelete\b',
  '\bbcdedit\b',
  '\bshutdown\b', '\bRestart-Computer\b', '\bStop-Computer\b'
)

function Log($m) { $m; $m | Out-File $RunLog -Append -Encoding ascii }

function Get-TestInfo($tech, $num) {
  $yaml = Join-Path $Atomics "$tech\$tech.yaml"
  if (-not (Test-Path $yaml)) { throw "No atomics file for $tech at $yaml. Nothing was run." }
  $all = (Get-AtomicTechnique -Path $yaml).atomic_tests
  if ($num -lt 1 -or $num -gt $all.Count) { throw "$tech has no test $num (it has $($all.Count)). Nothing was run." }
  $t = $all[$num - 1]
  return @{ name = $t.name; platforms = ($t.supported_platforms -join ','); command = [string]$t.executor.command }
}

if ($Tests.Count -eq 0) { throw "No tests listed. Add entries to `$Tests first. Nothing was run." }

# ---- Pre-flight: check EVERY test before running ANY ----
$plan = @()
foreach ($e in $Tests) {
  $tech, $n = $e.Split(':'); $num = [int]$n
  foreach ($b in $Banned) { if ($tech.StartsWith($b)) { throw "BANNED technique in list: $tech. Nothing was run." } }
  $info = Get-TestInfo $tech $num
  if ($info.platforms -notmatch 'windows') { throw "$tech-$num is not a Windows test ($($info.platforms)). Nothing was run." }
  foreach ($p in $Danger) {
    if ($info.command -match $p) { throw "REFUSED $tech-$num ($($info.name)): command matches '$p'. Nothing was run." }
  }
  $plan += [pscustomobject]@{ tech = $tech; num = $num; name = $info.name; command = $info.command }
}

Log "Pre-flight passed: $($plan.Count) tests x $Rounds rounds"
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
    Invoke-AtomicTest $p.tech -TestNumbers $p.num -PathToAtomicsFolder $Atomics | Out-Null
    $end = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
    Invoke-AtomicTest $p.tech -TestNumbers $p.num -Cleanup -PathToAtomicsFolder $Atomics | Out-Null
    "$($p.tech),$($p.num),$r,$s,$end,1" | Out-File $Manifest -Append -Encoding ascii
    Log "[$end] round $r done: $($p.tech)-$($p.num)"
    Start-Sleep $GapSeconds
  }
}
Log "Done. Manifest: $Manifest"
