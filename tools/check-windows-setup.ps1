# SPDX-License-Identifier: MIT
# Takes a built setup through its whole life on this PC: over released versions,
# a failure, a removal, a first install, and a removal while Yeager runs.
# For a throwaway machine only, with administrator rights.
#
#   tools\check-windows-setup.ps1 -Setup dist\yeager-setup.exe -Old old\Yeager-Setup-1.9.1.exe
param(
    [Parameter(Mandatory)][string]$Setup,
    [string[]]$Old = @()
)
$ErrorActionPreference = 'Stop'
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B7E8C3A1-4F2D-4E8A-9C1B-3D5F7A8E2B4C}_is1'
$Setup = (Resolve-Path $Setup).Path
$version = (Get-Item $Setup).VersionInfo.ProductVersion
$hash = (Get-FileHash $Setup).Hash
$menu = [Environment]::GetFolderPath('CommonPrograms')
$settings = Join-Path $env:LOCALAPPDATA 'Yeager'

function Assert($that, $otherwise) { if (-not $that) { throw $otherwise } }

function Run($exe, [string[]]$with, $expect = 0) {
    $p = Start-Process $exe -ArgumentList $with -PassThru
    $null = $p.Handle   # keeps the exit code
    Assert $p.WaitForExit(120000) "$exe $with is still running after two minutes"
    Assert ($p.ExitCode -eq $expect) "$exe $with ended with $($p.ExitCode), expected $expect"
}

# Yeager's own window. `MainWindowHandle` would take a helper window for it.
Add-Type -Namespace Native -Name User32 -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string kind, string title);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
'@
function Window { [Native.User32]::FindWindow('Window Class', 'Yeager') }

function Shortcuts { @(Get-ChildItem $menu -Recurse -Filter '*Yeager*.lnk') }

function Check-Installed {
    $entry = Get-ItemProperty $key
    Assert ($entry.DisplayName -eq 'Yeager') "the entry is called $($entry.DisplayName)"
    Assert ($entry.DisplayVersion -eq $version) "the entry says $($entry.DisplayVersion), expected $version"
    $all = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue |
        ForEach-Object { Get-ItemProperty $_.PSPath } | Where-Object { $_.DisplayName -like 'Yeager*' })
    Assert ($all.Count -eq 1) "expected one Yeager under Apps, found $($all.Count)"
    $exe = Join-Path $entry.InstallLocation 'yeager.exe'
    Assert ((Get-FileHash $exe).Hash -eq $hash) 'the installed yeager.exe is not the one from the setup'
    foreach ($name in 'LICENSE', 'THIRD-PARTY-NOTICES.md', 'licenses\GPL-3.0.txt') {
        Assert (Test-Path (Join-Path $entry.InstallLocation $name)) "$name is missing"
    }
    Assert (-not (Get-ChildItem $entry.InstallLocation -Filter 'unins000.*')) 'the old uninstaller is still there'
    Assert ((Shortcuts).Count -eq 1) "expected one shortcut in the Start menu, found $((Shortcuts).Count)"
    $entry
}

# The way Windows Settings does it, which is what the entry has to be right for.
function Uninstall($entry, $more = '') {
    Assert ($entry.QuietUninstallString -match '^"([^"]+)" (.+)$') "cannot read $($entry.QuietUninstallString)"
    Run $Matches[1] @(("$($Matches[2]) $more").Trim())
    Assert (-not (Test-Path $key)) 'the entry under Apps is still there'
    Assert (-not (Test-Path $entry.InstallLocation)) 'the folder is still there'
    Assert ((Shortcuts).Count -eq 0) 'a shortcut is still there'
    Assert (-not (Get-Process yeager -ErrorAction SilentlyContinue)) 'Yeager is still running'
    Assert (-not (Get-ScheduledTask | Where-Object TaskName -like '*Yeager*')) 'the logon task is still there'
    # Fail open: no adapter may be left pointing at the local resolver.
    $loop = Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains '127.0.0.1' -or $_.ServerAddresses -contains '::1' }
    Assert (-not $loop) "DNS still points at the local resolver on: $($loop.InterfaceAlias -join ', ')"
    Resolve-DnsName github.com -Type A | Out-Null
}

New-Item -ItemType Directory -Force $settings | Out-Null
$mark = Join-Path $settings 'kept.txt'
Set-Content $mark 'x'

foreach ($from in $Old) {
    Run (Resolve-Path $from).Path @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-')
    $before = Get-ItemProperty $key
    Write-Host "Installed $($before.DisplayName) at $($before.InstallLocation)"

    # A file nobody may touch: it fails, says so, and the old version stays.
    $exe = Join-Path $before.InstallLocation 'yeager.exe'
    $was = (Get-FileHash $exe).Hash
    $held = [IO.File]::Open($exe, 'Open', 'Read', 'Read')
    try { Run $Setup @('--silent') 3 } finally { $held.Close() }
    Assert ((Get-FileHash $exe).Hash -eq $was) 'a failed update changed yeager.exe'
    Assert ((Get-ItemProperty $key).DisplayVersion -eq $before.DisplayVersion) 'a failed update changed the entry'
    Write-Host 'PASS a failed update leaves the old version'

    Run $Setup @('--silent')
    $entry = Check-Installed
    Assert ($entry.InstallLocation -eq $before.InstallLocation) 'the update moved the folder'
    Write-Host "PASS update from $($before.DisplayVersion) to $version"
    Uninstall $entry
    Assert (Test-Path $mark) 'removing Yeager took the settings along'
    Write-Host 'PASS removal, settings kept'
}

Run $Setup @('/VERYSILENT')
$entry = Check-Installed
Write-Host 'PASS first install, with the switch of the older installers'

Start-Process (Join-Path $entry.InstallLocation 'yeager.exe')
Start-Sleep -Seconds 10
Assert (Get-Process yeager -ErrorAction SilentlyContinue) 'Yeager did not stay open'
Run $Setup @('--silent')
$entry = Check-Installed
Write-Host 'PASS install over a running Yeager'

# As the logon task starts it: in the tray, until a second start asks for the window.
$exe = Join-Path $entry.InstallLocation 'yeager.exe'
$tray = Start-Process $exe -ArgumentList '--tray' -PassThru
Start-Sleep -Seconds 10
$tray.Refresh()
Assert (-not $tray.HasExited) 'Yeager did not stay in the tray'
Assert (-not [Native.User32]::IsWindowVisible((Window))) 'Yeager opened its window at sign-in'
Write-Host "PASS start in the tray, window hidden, $([int]($tray.PrivateMemorySize64 / 1MB)) MB"
Start-Process $exe
Start-Sleep -Seconds 10
Assert ([Native.User32]::IsWindowVisible((Window))) 'the window did not open from the tray'
$owner = 0
$null = [Native.User32]::GetWindowThreadProcessId((Window), [ref]$owner)
Write-Host "PASS window opened from the tray, by the same process: $($owner -eq $tray.Id), $([int]((Get-Process -Id $owner).PrivateMemorySize64 / 1MB)) MB"
Uninstall $entry '--delete-settings'
Assert (-not (Test-Path $mark)) 'the settings are still there'
Write-Host 'PASS removal of a running Yeager, with its settings'
