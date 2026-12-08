# Unit 3: behaviour legs on the fixed build, real input where reachable.
# drag (mouse on title bar), resize (mouse on east edge strip), maximize/restore,
# minimize (caption button) + tray left-click restore, close-to-tray + tray show,
# tray menu Quit (right-click, Up, Enter) with process exit verified.
param([string]$Tag = 'legs', [string]$Renderer = '', [string]$Theme = 'dark')
. "$PSScriptRoot\claude-lib.ps1"
if (-not ('CW.T' -as [type])) {
Add-Type @"
using System; using System.Runtime.InteropServices;
namespace CW { public static class T {
  [StructLayout(LayoutKind.Sequential)] public struct R { public int Left,Top,Right,Bottom; }
  [StructLayout(LayoutKind.Sequential)] public struct NII { public uint cbSize; public IntPtr hWnd; public uint uID; public Guid guidItem; }
  [DllImport("shell32.dll")] public static extern int Shell_NotifyIconGetRect(ref NII id, ref R r);
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte sc, uint f, UIntPtr e);
} }
"@
}
$outDir = "$PSScriptRoot\corners-shots"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$script:LogPath = "$PSScriptRoot\claude-$Tag.log"
"" | Set-Content $script:LogPath
$fail = @()
function Leg($name, $ok, $detail) { $v = if ($ok) { 'PASS' } else { 'FAIL' }; if (-not $ok) { $script:fail += $name }; L "LEG $name $v $detail" }
function Click($x, $y, $down = 0x0002, $up = 0x0004) { [CW.N]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 200; [CW.N]::mouse_event($down, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 80; [CW.N]::mouse_event($up, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 600 }
function DragMouse($x, $y, $dx, $dy) {
    [CW.N]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 250
    [CW.N]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 250
    for ($i = 1; $i -le 10; $i++) { [CW.N]::SetCursorPos($x + [int]($dx * $i / 10), $y + [int]($dy * $i / 10)) | Out-Null; Start-Sleep -Milliseconds 60 }
    Start-Sleep -Milliseconds 200
    [CW.N]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 800
}
function RgnBox($h) { $rb = New-Object CW.N+RECT; $k = [CW.N]::GetWindowRgnBox($h, [ref]$rb); @{ Kind = $k; W = $rb.Right - $rb.Left; H = $rb.Bottom - $rb.Top } }
function TrayRect($procId) {
    $script:trayH = [IntPtr]::Zero
    $cb = [CW.N+EnumProc] { param($h, $l) $wp = 0; [CW.N]::GetWindowThreadProcessId($h, [ref]$wp) | Out-Null; if ($wp -eq $procId -and [CW.N]::Cls($h) -eq 'tray_icon_app') { $script:trayH = $h; return $false }; return $true }
    [CW.N]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
    if ($script:trayH -eq [IntPtr]::Zero) { return $null }
    for ($id = 0; $id -lt 32; $id++) {
        $n = New-Object CW.T+NII; $n.cbSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf($n); $n.hWnd = $script:trayH; $n.uID = [uint32]$id
        $r = New-Object CW.T+R
        if ([CW.T]::Shell_NotifyIconGetRect([ref]$n, [ref]$r) -eq 0) { return @{ Id = $id; R = $r } }
    }
    $null
}

# Win11 puts new tray icons in the overflow flyout; Shell_NotifyIconGetRect then
# returns the chevron. Open the flyout, re-read the rect (now the icon inside
# the flyout) and click that. Returns the point clicked, or $null.
function TrayClick($procId, $down = 0x0002, $up = 0x0004) {
    # Close a flyout left open by an earlier click, so the rect read is the chevron again.
    [CW.T]::keybd_event(0x1B, 0, 0, [UIntPtr]::Zero); [CW.T]::keybd_event(0x1B, 0, 2, [UIntPtr]::Zero); Start-Sleep -Milliseconds 700
    $tr = TrayRect $procId
    if (-not $tr) { L 'TRAY rect not found'; return $null }
    $c1 = "$($tr.R.Left),$($tr.R.Top),$($tr.R.Right),$($tr.R.Bottom)"
    Click ([int](($tr.R.Left + $tr.R.Right) / 2)) ([int](($tr.R.Top + $tr.R.Bottom) / 2))
    Start-Sleep -Milliseconds 700
    $tr2 = TrayRect $procId
    $c2 = "$($tr2.R.Left),$($tr2.R.Top),$($tr2.R.Right),$($tr2.R.Bottom)"
    if ($c2 -eq $c1) { L "TRAY icon on taskbar at $c1 (clicked)"; if ($down -eq 0x0002) { return $c1 } ; Click ([int](($tr.R.Left + $tr.R.Right) / 2)) ([int](($tr.R.Top + $tr.R.Bottom) / 2)) $down $up; return $c1 }
    L "TRAY chevron $c1 opened overflow; icon in flyout at $c2"
    Click ([int](($tr2.R.Left + $tr2.R.Right) / 2)) ([int](($tr2.R.Top + $tr2.R.Bottom) / 2)) $down $up
    return $c2
}

L "start $Tag session=$((Get-Process -Id $PID).SessionId) exe=$((Get-Item $script:Exe).Length)B $((Get-FileHash $script:Exe).Hash.Substring(0,12)) renderer-env='$Renderer' theme=$Theme"
if (Get-Process yeager -ErrorAction SilentlyContinue) { L 'ABORT a yeager is already running (not ours, not touched)'; exit 3 }
$backup = if (Test-Path $script:CfgPath) { Get-Content $script:CfgPath -Raw } else { $null }
$bg = if ($Theme -eq 'dark') { 'White' } else { 'Black' }
Set-Dark ($Theme -eq 'dark')
$bd = Start-Process pwsh -ArgumentList @('-NoProfile', '-File', "$PSScriptRoot\claude-backdrop.ps1", '-Color', $bg, '-X', '0', '-Y', '0', '-W', '1400', '-H', '1000', '-Seconds', '240') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
if ($Renderer) { $env:SLINT_BACKEND = $Renderer } else { Remove-Item Env:SLINT_BACKEND -ErrorAction SilentlyContinue }
$env:SLINT_DEBUG_PERFORMANCE = 'refresh_lazy,console'
$p = Start-Process -FilePath $script:Exe -PassThru -RedirectStandardError "$PSScriptRoot\claude-$Tag-stderr.txt"
Remove-Item Env:SLINT_DEBUG_PERFORMANCE -ErrorAction SilentlyContinue
$null = $p.Handle  # keep the handle so ExitCode is readable after exit
try {
    $h = Wait-Window $p.Id 30
    if ($h -eq [IntPtr]::Zero) { L 'FAIL no window'; exit 4 }
    Start-Sleep -Seconds 2
    L "RENDERER $((Get-Content "$PSScriptRoot\claude-$Tag-stderr.txt" -ErrorAction SilentlyContinue | Select-String 'Backend:' | Select-Object -First 1))"
    Audit "$Tag-firstshow" $h
    [CW.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010) | Out-Null
    [CW.N]::SetForegroundWindow($h) | Out-Null; Start-Sleep -Seconds 1
    $c = Capture-Corners "$Tag-start" $h $outDir | Select-Object -Last 1
    Leg 'corners-start' ($c -eq 4) "$c/4"

    # drag: real mouse on the empty title bar right of the sidebar
    $r0 = Get-Rect $h
    DragMouse ($r0.Left + 250) ($r0.Top + 22) 120 70
    $r1 = Get-Rect $h
    $dx = $r1.Left - $r0.Left; $dy = $r1.Top - $r0.Top
    Leg 'drag' ($dx -eq 120 -and $dy -eq 70) "moved dx=$dx dy=$dy (wanted 120,70)"
    $c = Capture-Corners "$Tag-afterdrag" $h $outDir | Select-Object -Last 1
    Leg 'corners-after-drag' ($c -eq 4) "$c/4"

    # resize: real mouse on the east edge strip (5px), then the south strip
    $r0 = Get-Rect $h
    DragMouse ($r0.Right - 2) ($r0.Top + 300) 90 0
    DragMouse ($r0.Left + 400) ($r0.Bottom - 2) 0 50
    $r1 = Get-Rect $h
    $dw = ($r1.Right - $r1.Left) - ($r0.Right - $r0.Left); $dh = ($r1.Bottom - $r1.Top) - ($r0.Bottom - $r0.Top)
    $rg = RgnBox $h
    Leg 'resize' ($dw -eq 90 -and $dh -eq 50) "dw=$dw dh=$dh (wanted 90,50) size=$($r1.Right-$r1.Left)x$($r1.Bottom-$r1.Top)"
    Leg 'region-follows-resize' ($rg.Kind -eq 3 -and $rg.W -eq ($r1.Right - $r1.Left) -and $rg.H -eq ($r1.Bottom - $r1.Top)) "rgnKind=$($rg.Kind) rgnBox=$($rg.W)x$($rg.H)"
    $c = Capture-Corners "$Tag-afterresize" $h $outDir | Select-Object -Last 1
    Leg 'corners-after-resize' ($c -eq 4) "$c/4"

    # maximize -> no region (square against the screen edge), restore -> region back
    [CW.N]::ShowWindow($h, 3) | Out-Null; Start-Sleep -Seconds 1
    $rg = RgnBox $h; $rm = Get-Rect $h
    Leg 'maximize-no-region' ($rg.Kind -eq 0) "rgnKind=$($rg.Kind) (0=no region) rect=$($rm.Right-$rm.Left)x$($rm.Bottom-$rm.Top)"
    [CW.N]::ShowWindow($h, 9) | Out-Null; Start-Sleep -Seconds 1
    $rg = RgnBox $h; $rr = Get-Rect $h
    Leg 'restore-region-back' ($rg.Kind -eq 3 -and $rg.W -eq ($rr.Right - $rr.Left)) "rgnKind=$($rg.Kind) rgnBox=$($rg.W)x$($rg.H) rect=$($rr.Right-$rr.Left)x$($rr.Bottom-$rr.Top)"
    [CW.N]::SetForegroundWindow($h) | Out-Null; Start-Sleep -Milliseconds 500

    # minimize via the caption button, restore via a real tray left-click
    $r = Get-Rect $h
    Click ($r.Right - 69) ($r.Top + 22)
    Start-Sleep -Milliseconds 500
    Leg 'minimize-button' ([CW.N]::IsIconic($h)) "IsIconic=$([CW.N]::IsIconic($h))"
    $pt = TrayClick $p.Id | Select-Object -Last 1
    $trayVisible = [bool]$pt
    Start-Sleep -Seconds 1
    Leg 'tray-click-restore' ($trayVisible -and -not [CW.N]::IsIconic($h) -and [CW.N]::IsWindowVisible($h)) "clicked=$pt IsIconic=$([CW.N]::IsIconic($h)) visible=$([CW.N]::IsWindowVisible($h))"
    Audit "$Tag-after-tray-restore" $h
    [CW.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010) | Out-Null; Start-Sleep -Milliseconds 700
    $c = Capture-Corners "$Tag-aftertrayrestore" $h $outDir | Select-Object -Last 1
    Leg 'corners-after-minimize-restore' ($c -eq 4) "$c/4"

    # close button hides to tray; tray left-click shows again
    $r = Get-Rect $h
    Click ($r.Right - 23) ($r.Top + 22)
    Start-Sleep -Seconds 1
    $alive = -not $p.HasExited
    Leg 'close-hides-to-tray' ((-not [CW.N]::IsWindowVisible($h)) -and $alive) "visible=$([CW.N]::IsWindowVisible($h)) processAlive=$alive"
    $pt = TrayClick $p.Id | Select-Object -Last 1
    Start-Sleep -Seconds 1
    $h2 = Wait-Window $p.Id 5
    Leg 'tray-show' ($pt -and $h2 -ne [IntPtr]::Zero) "clicked=$pt hwnd=0x$('{0:X}' -f [int64]$h2) same=$($h2 -eq $h)"
    if ($h2 -ne [IntPtr]::Zero) { $h = $h2 }
    Audit "$Tag-after-tray-show" $h
    [CW.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010) | Out-Null; Start-Sleep -Milliseconds 700
    $c = Capture-Corners "$Tag-aftertrayshow" $h $outDir | Select-Object -Last 1
    Leg 'corners-after-tray-show' ($c -eq 4) "$c/4"

    # quit through the tray menu: right-click, Up (wraps to the last item = Quit), Enter
    if ($true) {
        $pt = TrayClick $p.Id 0x0008 0x0010 | Select-Object -Last 1
        Start-Sleep -Milliseconds 900
        [CW.T]::keybd_event(0x26, 0, 0, [UIntPtr]::Zero); [CW.T]::keybd_event(0x26, 0, 2, [UIntPtr]::Zero); Start-Sleep -Milliseconds 300
        [CW.T]::keybd_event(0x0D, 0, 0, [UIntPtr]::Zero); [CW.T]::keybd_event(0x0D, 0, 2, [UIntPtr]::Zero)
        $exited = $p.WaitForExit(15000)
        $code = if ($exited) { $p.ExitCode } else { 'n/a' }
        Leg 'tray-quit' ($exited -and $code -eq 0) "rightClicked=$pt processExited=$exited exitCode=$code stillListed=$([bool](Get-Process -Id $p.Id -ErrorAction SilentlyContinue))"
    } else { Leg 'tray-quit' $false 'tray icon not on screen' }
} finally {
    if (-not $p.HasExited) { L 'CLEANUP stopping our own yeager pid (not counted as quit)'; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $bd.Id -Force -ErrorAction SilentlyContinue
    if ($backup) { [IO.File]::WriteAllText($script:CfgPath, $backup, (New-Object Text.UTF8Encoding($false))) }
    L "SUMMARY failed=[$($fail -join ',')]"
    L 'done'
}
