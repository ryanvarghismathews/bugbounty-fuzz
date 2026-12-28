# Bug bounty scanner: tray icon for Windows (Dec 23).
# Puts a small icon by the clock when you log in. It never starts a scan by itself (owner's choice,
# Dec 24): the scanner runs only after you click Start, until you click Stop or Freeze. Green = running, blue = frozen, grey = stopped, red = needs you.
# Click the icon for Freeze / Resume / Stop / Start. Double-click = freeze or resume.
# "Freeze on battery" and "Freeze on mobile data" (both on by default) freeze it while unplugged or
# on a metered connection (phone hotspot), and resume it when that ends.
param([string]$Distro = "Ubuntu")
$ErrorActionPreference = "SilentlyContinue"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$Ctl = '~/.bugbounty/laptop/ctl.sh'
# Keep Windows awake while a scan runs (Dec 25): idle sleep pauses WSL. The screen may still turn
# off; closing the lid, shutting down and the battery / mobile-data freeze still work as before.
try {
    Add-Type -Namespace BugBounty -Name Power -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);'
} catch { }
$SettingsDir = Join-Path $env:APPDATA "BugBountyScanner"
New-Item -ItemType Directory -Force -Path $SettingsDir | Out-Null
$BatteryFlag = Join-Path $SettingsDir "freeze_on_battery"
# Dec 28: "Close this icon" while it ran leaves this, so reopening the icon right away (to load a new
# version) carries on as before instead of showing Stopped. Older than 15 minutes, it counts for nothing.
$ReopenFlag = Join-Path $SettingsDir "reopen_running"
$MeteredFlag = Join-Path $SettingsDir "freeze_on_metered"
if (-not (Test-Path (Join-Path $SettingsDir "configured"))) {
    Set-Content -Path $BatteryFlag -Value "1"; Set-Content -Path (Join-Path $SettingsDir "configured") -Value "1"
}
if (-not (Test-Path $MeteredFlag)) { Set-Content -Path $MeteredFlag -Value "1" }

function Invoke-Ctl([string]$cmd) {
    $out = & wsl.exe -d $Distro -- bash -lc "$Ctl $cmd" 2>$null
    if ($out) { return ($out | Select-Object -Last 1).ToString().Trim() } else { return "" }
}

function New-Dot([System.Drawing.Color]$c) {
    $bmp = New-Object System.Drawing.Bitmap 16, 16
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = "AntiAlias"
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $c), 2, 2, 12, 12)
    $g.Dispose()
    return [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}
$Icons = @{ running = (New-Dot ([System.Drawing.Color]::SeaGreen)); frozen = (New-Dot ([System.Drawing.Color]::SteelBlue));
           stopped = (New-Dot ([System.Drawing.Color]::Gray)); alert = (New-Dot ([System.Drawing.Color]::Firebrick)) }

$script:Runner = $null
$script:AutoFrozen = $false
$script:AutoReason = ""
$script:UserOverride = $false   # you pressed Resume while on battery / mobile data: leave it running
$script:State = "stopped"
$script:LastAlert = ""
$script:Checked = $false        # asked Ubuntu at least once since the icon started
$script:Awake = $false          # we hold Windows' "don't sleep" request right now
$script:SawRunning = $false     # this icon has seen the scanner running since it was last stopped
$script:Restarts = @()          # times this icon started it again after an outside stop

function Start-Runner([string]$how = "run") {
    # a hidden wsl.exe keeps the Linux side alive for as long as the scanner runs
    # one quoted string: an array is joined with bare spaces and bash would get only "ctl.sh" (Dec 25 bug)
    $script:Runner = Start-Process -FilePath "wsl.exe" -ArgumentList "-d $Distro -- bash -lc `"$Ctl $how`"" -WindowStyle Hidden -PassThru
}

$Tray = New-Object System.Windows.Forms.NotifyIcon
$Tray.Visible = $true
$Menu = New-Object System.Windows.Forms.ContextMenuStrip
$ItemState = $Menu.Items.Add("Scanner: checking...")
$ItemState.Enabled = $false
[void]$Menu.Items.Add("-")
$ItemFreeze = $Menu.Items.Add("Freeze")
$ItemResume = $Menu.Items.Add("Resume")
$ItemStop = $Menu.Items.Add("Stop (frees memory)")
$ItemStart = $Menu.Items.Add("Start")
[void]$Menu.Items.Add("-")
$ItemBattery = New-Object System.Windows.Forms.ToolStripMenuItem "Freeze on battery"
$ItemBattery.CheckOnClick = $true
$ItemBattery.Checked = ((Get-Content $BatteryFlag) -eq "1")
[void]$Menu.Items.Add($ItemBattery)
$ItemMetered = New-Object System.Windows.Forms.ToolStripMenuItem "Freeze on mobile data"
$ItemMetered.CheckOnClick = $true
$ItemMetered.Checked = ((Get-Content $MeteredFlag) -eq "1")
[void]$Menu.Items.Add($ItemMetered)
$ItemCheck = $Menu.Items.Add("Run self-check")
$ItemTest = $Menu.Items.Add("Send test alert")
$ItemBig = $Menu.Items.Add("Run big scan now (up to 3 hours)")
$ItemLog = $Menu.Items.Add("Show recent log")
$ItemErr = $Menu.Items.Add("Show errors")
$ItemUsage = $Menu.Items.Add("Show RAM and CPU use")
$ItemEvents = $Menu.Items.Add("Show when it stopped or slept")
$ItemDrill = $Menu.Items.Add("Run test drill (about 10 minutes)")
$ItemBench = $Menu.Items.Add("Run before/after test (about 30 minutes)")
$ItemQuit = $Menu.Items.Add("Close this icon (the scan pauses; reopening it within 15 minutes carries on)")
$Tray.ContextMenuStrip = $Menu

# Whether to ask Ubuntu for the state (Dec 25): asking wakes WSL, and every 30 s that would keep
# Linux running and holding RAM while the scanner is stopped. Once it is known to be stopped,
# only Start (which runs our own hidden wsl.exe) makes it worth asking again.
function Get-NeedPoll([string]$state, [bool]$checked, [bool]$mine) {
    if (-not $checked) { return $true }
    if ($mine) { return $true }
    return ($state -ne "stopped")
}

# Dec 28: the scanner ended from outside (not Stop), e.g. WSL closed with the last Ubuntu window.
# Start it again, but only if this icon saw it running (so a Windows login never starts a scan on
# its own) and at most 5 times an hour (so something that keeps ending it can't loop).
function Get-RestartDecision([string]$state, [bool]$sawRunning, [int]$recent) {
    if ($state -eq "lost" -and $sawRunning -and $recent -lt 5) { return "restart" }
    return "none"
}

# True when this icon opens straight after "Close this icon" closed one that had the scanner running
function Get-ReopenedRunning([double]$flagAgeMinutes) {
    return ($flagAgeMinutes -ge 0 -and $flagAgeMinutes -le 15)
}

# "hold" the no-sleep request only while running, "release" it otherwise, "none" if it already matches
function Get-AwakeChange([string]$state, [bool]$holding) {
    $want = ($state -eq "running")
    if ($want -and -not $holding) { return "hold" }
    if ((-not $want) -and $holding) { return "release" }
    return "none"
}

function Set-Awake([string]$state) {
    switch (Get-AwakeChange $state $script:Awake) {
        # ES_CONTINUOUS (0x80000000) | ES_SYSTEM_REQUIRED (0x1); no ES_DISPLAY_REQUIRED, so the screen can still go off
        "hold"    { try { [void][BugBounty.Power]::SetThreadExecutionState([uint32]2147483649) } catch { }; $script:Awake = $true }
        "release" { try { [void][BugBounty.Power]::SetThreadExecutionState([uint32]2147483648) } catch { }; $script:Awake = $false }
    }
}

function Update-View {
    $mine = [bool]($script:Runner -and -not $script:Runner.HasExited)
    if (Get-NeedPoll $script:State $script:Checked $mine) {
        $s = Invoke-Ctl "status"
        $script:Checked = $true
    } else { $s = "stopped" }
    if ($s -eq "lost") {
        $cut = (Get-Date).AddHours(-1)
        $script:Restarts = @($script:Restarts | Where-Object { $_ -gt $cut })
        if ((Get-RestartDecision $s $script:SawRunning $script:Restarts.Count) -eq "restart") {
            $script:Restarts += (Get-Date)
            Start-Runner "run restarted-after-an-outside-stop"
        }
    }
    if ($s -notin @("running", "frozen", "stopped")) { $s = "stopped" }
    if ($s -in @("running", "frozen")) { $script:SawRunning = $true }
    $script:State = $s
    Set-Awake $s
    $label = @{ running = "Running"; frozen = "Frozen"; stopped = "Stopped" }[$s]
    if ($s -eq "frozen" -and $script:AutoFrozen) { $label = "Frozen ($script:AutoReason)" }
    $alert = if ($s -ne "stopped") { Invoke-Ctl "alert" } else { "" }
    if ($s -ne "stopped" -and (Invoke-Ctl "bigscan status") -eq "queued") { $label = "$label (big scan)" }
    if ($alert -and $s -ne "stopped") {
        $Tray.Icon = $Icons["alert"]
        $label = "$label, needs you"
        if ($alert -ne $script:LastAlert) {
            $Tray.ShowBalloonTip(15000, "Bug bounty scanner needs you", $alert, [System.Windows.Forms.ToolTipIcon]::Warning)
        }
    } else {
        $Tray.Icon = $Icons[$s]
    }
    $script:LastAlert = $alert
    $Tray.Text = "Bug bounty scanner: $label"
    $ItemState.Text = "Scanner: $label"
    $ItemFreeze.Enabled = ($s -eq "running")
    $ItemResume.Enabled = ($s -eq "frozen")
    $ItemStop.Enabled = ($s -ne "stopped")
    $ItemStart.Enabled = ($s -eq "stopped")
}

# What the 30-second check does: "freeze", "resume" or "none". Kept apart from the UI so it can be tested.
function Get-AutoAction([int]$reasons, [string]$state, [bool]$autoFrozen, [bool]$override) {
    if ($reasons -gt 0 -and $state -eq "running" -and -not $override) { return "freeze" }
    if ($reasons -eq 0 -and $autoFrozen -and $state -eq "frozen") { return "resume" }
    return "none"
}

function On-Metered {
    # Windows marks phone hotspots and data plans as metered (Settings > Network > the Wi-Fi >
    # Metered connection lets you set it by hand)
    try {
        [void][Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $p = [Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile()
        if (-not $p) { return $false }
        $c = $p.GetConnectionCost()
        return ($c.NetworkCostType -ne "Unrestricted" -and $c.NetworkCostType -ne "Unknown") -or $c.Roaming -or $c.OverDataLimit
    } catch { return $false }
}

function On-Battery {
    $b = Get-CimInstance -ClassName Win32_Battery | Select-Object -First 1
    if (-not $b) { return $false }          # desktop PC: no battery
    return ($b.BatteryStatus -eq 1)         # 1 = discharging
}

$ItemFreeze.Add_Click({ $script:AutoFrozen = $false; [void](Invoke-Ctl "freeze"); Update-View })
$ItemResume.Add_Click({ $script:AutoFrozen = $false; $script:UserOverride = $true; [void](Invoke-Ctl "resume"); Update-View })
$ItemStop.Add_Click({ $script:AutoFrozen = $false; $script:SawRunning = $false; [void](Invoke-Ctl "stop"); Update-View })
$ItemStart.Add_Click({ $script:AutoFrozen = $false; Start-Runner "run"
    # Ubuntu can take a while to wake up: look for up to 30 s before showing it as stopped
    for ($i = 0; $i -lt 10; $i++) { Start-Sleep -Seconds 3; Update-View; if ($script:State -ne "stopped") { break } }
})
$ItemBattery.Add_Click({ Set-Content -Path $BatteryFlag -Value ($(if ($ItemBattery.Checked) { "1" } else { "0" })) })
$ItemMetered.Add_Click({ Set-Content -Path $MeteredFlag -Value ($(if ($ItemMetered.Checked) { "1" } else { "0" })) })
$ItemCheck.Add_Click({
    $text = (& wsl.exe -d $Distro -- bash -lc "$Ctl check" 2>$null) -join "`r`n"
    [System.Windows.Forms.MessageBox]::Show($text, "Scanner self-check") | Out-Null
})
$ItemTest.Add_Click({
    $out = Invoke-Ctl "testalert send"
    if ($out -match '^sent #(\d+)$') {
        $n = $Matches[1]
        # close it in a minute, in its own hidden window so this menu doesn't wait
        # one quoted string: Start-Process joins an array with bare spaces, which split the bash command (Dec 25)
        Start-Process -WindowStyle Hidden -FilePath "wsl.exe" -ArgumentList "-d $Distro -- bash -lc `"$Ctl testalert close $n 60`""
        $Tray.ShowBalloonTip(10000, "Test alert sent", "Test lead #$n is open on GitHub. Your phone should ping within a minute or two. It closes itself in a minute.", [System.Windows.Forms.ToolTipIcon]::Info)
    } else {
        if (-not $out) { $out = "no answer from Ubuntu (is WSL installed?)" }
        [System.Windows.Forms.MessageBox]::Show("Test alert didn't send: $out", "Scanner test alert") | Out-Null
    }
})
$ItemBig.Add_Click({
    $out = Invoke-Ctl "bigscan"
    if (-not $out) { $out = "no answer from Ubuntu (is WSL installed?)" }
    $Tray.ShowBalloonTip(10000, "Big scan", $out, [System.Windows.Forms.ToolTipIcon]::Info)
    if ($out -match "starting$") {
        $script:AutoFrozen = $false; Start-Runner "run"
        for ($i = 0; $i -lt 10; $i++) { Start-Sleep -Seconds 3; Update-View; if ($script:State -ne "stopped") { break } }
    } else { Update-View }
})
$ItemLog.Add_Click({
    $text = (& wsl.exe -d $Distro -- bash -lc "$Ctl log 40" 2>$null) -join "`r`n"
    [System.Windows.Forms.MessageBox]::Show($text, "Scanner log (last 40 lines)") | Out-Null
})
$ItemErr.Add_Click({
    $text = (& wsl.exe -d $Distro -- bash -lc "$Ctl errors 40" 2>$null) -join "`r`n"
    if (-not $text) { $text = "No errors saved." }
    [System.Windows.Forms.MessageBox]::Show($text, "Scanner errors (last 40)") | Out-Null
})
$ItemUsage.Add_Click({
    $text = (& wsl.exe -d $Distro -- bash -lc "$Ctl usage" 2>$null) -join "`r`n"
    if (-not $text) { $text = "no answer from Ubuntu (is WSL installed?)" }
    [System.Windows.Forms.MessageBox]::Show($text, "Scanner RAM and CPU use") | Out-Null
})
$ItemEvents.Add_Click({
    $text = (& wsl.exe -d $Distro -- bash -lc "$Ctl events 30" 2>$null) -join "`r`n"
    if (-not $text) { $text = "Nothing recorded yet." }
    [System.Windows.Forms.MessageBox]::Show($text, "Scanner starts, stops, freezes and sleeps (UTC)") | Out-Null
})
# the drill and the before/after test run in a window you can watch; it stays open at the end
function Start-Visible([string]$cmd) {
    Start-Process -FilePath "wsl.exe" -ArgumentList "-d $Distro -- bash -lc `"$Ctl $cmd; echo; read -r -p 'Press Enter to close this window' _`""
}
$ItemDrill.Add_Click({ Start-Visible "drill" })
$ItemBench.Add_Click({ Start-Visible "benchmark" })
$ItemQuit.Add_Click({
    if ($script:State -in @("running", "frozen")) { try { Set-Content -Path $ReopenFlag -Value (Get-Date -Format o) } catch { } }
    Set-Awake "stopped"; $Tray.Visible = $false; [System.Windows.Forms.Application]::Exit()
})
$Tray.Add_MouseDoubleClick({
    if ($script:State -eq "running") { [void](Invoke-Ctl "freeze double-click") }
    elseif ($script:State -eq "frozen") { $script:UserOverride = $true; [void](Invoke-Ctl "resume double-click") }
    $script:AutoFrozen = $false; Update-View
})

$Timer = New-Object System.Windows.Forms.Timer
$Timer.Interval = 30000
$Timer.Add_Tick({
    $why = @()
    if ($ItemBattery.Checked -and (On-Battery)) { $why += "on battery" }
    if ($ItemMetered.Checked -and (On-Metered)) { $why += "on mobile data" }
    if ($why.Count -eq 0) { $script:UserOverride = $false }
    switch (Get-AutoAction $why.Count $script:State $script:AutoFrozen $script:UserOverride) {
        "freeze" { [void](Invoke-Ctl ("freeze " + (($why -join "-") -replace '[^a-z-]', '-'))); $script:AutoFrozen = $true }
        "resume" { [void](Invoke-Ctl "resume back-on-power-or-wifi"); $script:AutoFrozen = $false }
    }
    $script:AutoReason = ($why -join ", ")
    Update-View
})

# no scan at login: the icon starts grey (stopped) until you click Start
if (Test-Path $ReopenFlag) {
    $age = ((Get-Date) - (Get-Item $ReopenFlag).LastWriteTime).TotalMinutes
    if (Get-ReopenedRunning $age) { $script:SawRunning = $true }
    Remove-Item $ReopenFlag -ErrorAction SilentlyContinue
}
Update-View
$Timer.Start()
[System.Windows.Forms.Application]::Run()
