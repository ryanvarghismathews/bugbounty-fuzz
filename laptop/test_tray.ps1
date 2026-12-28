# Tests for the tray's auto-freeze decision (run: pwsh -File laptop/test_tray.ps1). Exit 1 on failure.
$src = Get-Content -Raw (Join-Path $PSScriptRoot "tray.ps1")
$m = [regex]::Match($src, '(?s)function Get-AutoAction.*?\n}\n')
if (-not $m.Success) { Write-Output "FAIL Get-AutoAction not found"; exit 1 }
Invoke-Expression $m.Value
$cases = @(
    # reasons, state, autoFrozen, override, expected
    @(1, "running", $false, $false, "freeze"),   # unplugged while running -> freeze
    @(2, "running", $false, $false, "freeze"),   # battery and hotspot
    @(1, "running", $false, $true,  "none"),     # you pressed Resume on battery -> leave it
    @(1, "frozen",  $true,  $false, "none"),     # still on battery -> stay frozen
    @(0, "frozen",  $true,  $false, "resume"),   # plugged back in -> resume
    @(0, "frozen",  $false, $false, "none"),     # you froze it yourself -> never auto-resume
    @(0, "running", $false, $false, "none"),
    @(1, "stopped", $false, $false, "none"),     # stopped stays stopped
    @(0, "stopped", $true,  $false, "none")
)
$bad = 0
foreach ($c in $cases) {
    $got = Get-AutoAction $c[0] $c[1] $c[2] $c[3]
    if ($got -ne $c[4]) { Write-Output "FAIL $($c -join ',') -> $got"; $bad++ }
}
$m2 = [regex]::Match($src, '(?s)function Get-NeedPoll.*?\n}\n')
if (-not $m2.Success) { Write-Output "FAIL Get-NeedPoll not found"; exit 1 }
Invoke-Expression $m2.Value
$poll = @(
    # state, checked, mine (our wsl.exe alive), expected
    @("stopped", $false, $false, $true),    # icon just started: ask once
    @("stopped", $true,  $false, $false),   # known stopped: let Linux sleep, free its RAM
    @("stopped", $true,  $true,  $true),    # just pressed Start: keep asking
    @("running", $true,  $false, $true),    # started earlier (another icon): keep asking
    @("frozen",  $true,  $false, $true),
    @("running", $true,  $true,  $true)
)
foreach ($c in $poll) {
    $got = Get-NeedPoll $c[0] $c[1] $c[2]
    if ($got -ne $c[3]) { Write-Output "FAIL poll $($c -join ',') -> $got"; $bad++ }
}
$m4 = [regex]::Match($src, '(?s)function Get-RestartDecision.*?\n}\n')
if (-not $m4.Success) { Write-Output "FAIL Get-RestartDecision not found"; exit 1 }
Invoke-Expression $m4.Value
$restart = @(
    # state, sawRunning, restarts in the last hour, expected
    @("lost",    $true,  0, "restart"),   # ended from outside while this icon had it running
    @("lost",    $true,  4, "restart"),
    @("lost",    $true,  5, "none"),      # 5 in an hour: stop trying
    @("lost",    $false, 0, "none"),      # icon just started (Windows login): never start a scan by itself
    @("stopped", $true,  0, "none"),      # you pressed Stop
    @("running", $true,  0, "none"),
    @("frozen",  $true,  0, "none")
)
foreach ($c in $restart) {
    $got = Get-RestartDecision $c[0] $c[1] $c[2]
    if ($got -ne $c[3]) { Write-Output "FAIL restart $($c -join ',') -> $got"; $bad++ }
}
$m5 = [regex]::Match($src, '(?s)function Get-ReopenedRunning.*?\n}\n')
if (-not $m5.Success) { Write-Output "FAIL Get-ReopenedRunning not found"; exit 1 }
Invoke-Expression $m5.Value
$reopen = @(
    # minutes since "Close this icon" closed a running one, expected
    @(0.5, $true), @(15, $true), @(16, $false), @(600, $false), @(-1, $false)
)
foreach ($c in $reopen) {
    $got = Get-ReopenedRunning $c[0]
    if ($got -ne $c[1]) { Write-Output "FAIL reopen $($c -join ',') -> $got"; $bad++ }
}
$m3 = [regex]::Match($src, '(?s)function Get-AwakeChange.*?\n}\n')
if (-not $m3.Success) { Write-Output "FAIL Get-AwakeChange not found"; exit 1 }
Invoke-Expression $m3.Value
$awake = @(
    # state, holding now, expected
    @("running", $false, "hold"),      # Start: ask Windows not to sleep
    @("running", $true,  "none"),      # still running: keep holding, don't ask again
    @("frozen",  $true,  "release"),   # Freeze, or auto-freeze on battery: let it sleep
    @("stopped", $true,  "release"),   # Stop
    @("stopped", $false, "none"),      # stopped from the start: never asks
    @("frozen",  $false, "none"),
    @("",        $true,  "release")    # unknown answer: don't hold the laptop awake
)
foreach ($c in $awake) {
    $got = Get-AwakeChange $c[0] $c[1]
    if ($got -ne $c[2]) { Write-Output "FAIL awake $($c -join ',') -> $got"; $bad++ }
}
$t = $null; $e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot "tray.ps1"), [ref]$t, [ref]$e)
if ($e.Count) { $e | ForEach-Object { Write-Output "FAIL parse $($_.Extent.StartLineNumber): $($_.Message)" }; $bad++ }
if ($bad) { exit 1 } else { Write-Output "tray tests: $($cases.Count + $poll.Count + $awake.Count + $restart.Count + $reopen.Count) cases ok, script parses"; exit 0 }
