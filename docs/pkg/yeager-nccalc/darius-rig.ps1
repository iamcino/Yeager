$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName UIAutomationClient

if (-not ('Rig.N' -as [type])) {
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
namespace Rig {
public static class N {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [StructLayout(LayoutKind.Sequential)] public struct NII { public uint cbSize; public IntPtr hWnd; public uint uID; public Guid guidItem; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, ref RECT r);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, ref RECT r);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, int dx, int dy, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte sc, uint f, UIntPtr e);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
  [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern int GetWindowRgnBox(IntPtr h, ref RECT r);
  [DllImport("shell32.dll")] public static extern int Shell_NotifyIconGetRect(ref NII id, ref RECT r);
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  public static string Cls(IntPtr h) { var s = new StringBuilder(256); GetClassName(h, s, 256); return s.ToString(); }
}
}
"@
}

$outDir = Join-Path $PSScriptRoot 'shots'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$script:LogPath = Join-Path $PSScriptRoot 'rig.log'
"" | Set-Content $script:LogPath
$script:fail = @()

function L($m) {
    $line = (Get-Date -Format 'HH:mm:ss') + ' ' + $m
    Add-Content $script:LogPath $line
    Write-Output $line
}
function Leg($name, $ok, $detail) {
    $v = if ($ok) { 'PASS' } else { 'FAIL' }
    if (-not $ok) { $script:fail += $name }
    L "LEG $name $v $detail"
}
function Rgb($c) { "($($c.R),$($c.G),$($c.B))" }
function Dist($a, $b) { [Math]::Sqrt([Math]::Pow($a.R - $b.R, 2) + [Math]::Pow($a.G - $b.G, 2) + [Math]::Pow($a.B - $b.B, 2)) }
function Get-Rect($h) { $r = New-Object Rig.N+RECT; [Rig.N]::GetWindowRect($h, [ref]$r) | Out-Null; $r }
function Get-CRect($h) { $r = New-Object Rig.N+RECT; [Rig.N]::GetClientRect($h, [ref]$r) | Out-Null; $r }
function Get-UiaRect($h) {
    try {
        $el = [System.Windows.Automation.AutomationElement]::FromHandle($h)
        $b = $el.Current.BoundingRectangle
        return "$([int]$b.Left),$([int]$b.Top),$([int]$b.Width)x$([int]$b.Height)"
    } catch { return "uia-err" }
}
function RgnBox($h) { $rb = New-Object Rig.N+RECT; $k = [Rig.N]::GetWindowRgnBox($h, [ref]$rb); @{ Kind = $k; W = $rb.Right - $rb.Left; H = $rb.Bottom - $rb.Top } }

function Find-Main($procId) {
    $script:found = [IntPtr]::Zero
    $cb = [Rig.N+EnumProc] {
        param($h, $l)
        $wp = 0; [Rig.N]::GetWindowThreadProcessId($h, [ref]$wp) | Out-Null
        if ($wp -eq $procId) {
            $r = Get-Rect $h
            if (($r.Right - $r.Left) -ge 300 -and ($r.Bottom - $r.Top) -ge 200 -and [Rig.N]::Cls($h) -notmatch 'tray|Tray|muda') {
                $script:found = $h; return $false
            }
        }
        return $true
    }
    [Rig.N]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
    $script:found
}

function Wait-Window($procId, $sec) {
    for ($i = 0; $i -lt $sec * 4; $i++) {
        $h = Find-Main $procId
        if ($h -ne [IntPtr]::Zero -and [Rig.N]::IsWindowVisible($h)) { return $h }
        Start-Sleep -Milliseconds 250
    }
    [IntPtr]::Zero
}

function Click($x, $y, $down = 0x0002, $up = 0x0004) {
    [Rig.N]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 200
    [Rig.N]::mouse_event($down, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 80
    [Rig.N]::mouse_event($up, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 600
}

function DragMouse($x, $y, $dx, $dy) {
    [Rig.N]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 250
    [Rig.N]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 250
    for ($i = 1; $i -le 10; $i++) {
        [Rig.N]::SetCursorPos($x + [int]($dx * $i / 10), $y + [int]($dy * $i / 10)) | Out-Null
        Start-Sleep -Milliseconds 60
    }
    Start-Sleep -Milliseconds 200
    [Rig.N]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 800
}

function TrayRect($procId) {
    $script:trayH = [IntPtr]::Zero
    $cb = [Rig.N+EnumProc] {
        param($h, $l)
        $wp = 0; [Rig.N]::GetWindowThreadProcessId($h, [ref]$wp) | Out-Null
        if ($wp -eq $procId -and [Rig.N]::Cls($h) -eq 'tray_icon_app') { $script:trayH = $h; return $false }
        return $true
    }
    [Rig.N]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
    if ($script:trayH -eq [IntPtr]::Zero) { return $null }
    for ($id = 0; $id -lt 32; $id++) {
        $n = New-Object Rig.N+NII
        $n.cbSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf($n)
        $n.hWnd = $script:trayH
        $n.uID = [uint32]$id
        $r = New-Object Rig.N+RECT
        if ([Rig.N]::Shell_NotifyIconGetRect([ref]$n, [ref]$r) -eq 0) { return @{ Id = $id; R = $r } }
    }
    $null
}

function TrayClick($procId, $down = 0x0002, $up = 0x0004) {
    [Rig.N]::keybd_event(0x1B, 0, 0, [UIntPtr]::Zero); [Rig.N]::keybd_event(0x1B, 0, 2, [UIntPtr]::Zero); Start-Sleep -Milliseconds 400
    $tr = TrayRect $procId
    if (-not $tr) { L 'TRAY rect not found'; return $null }
    if ($tr.R.Top -ge 740) {
        $cx = [int](($tr.R.Left + $tr.R.Right) / 2)
        $cy = [int](($tr.R.Top + $tr.R.Bottom) / 2)
        # First click may just focus the taskbar if a hidden/closing window held focus; poll before retrying.
        Click $cx $cy
        $tr2 = $null
        for ($w = 0; $w -lt 8; $w++) {
            Start-Sleep -Milliseconds 150
            $cand = TrayRect $procId
            if ($cand -and $cand.R.Top -lt 740) { $tr2 = $cand; break }
        }
        if (-not $tr2) {
            Click $cx $cy
            for ($w = 0; $w -lt 8; $w++) {
                Start-Sleep -Milliseconds 150
                $cand = TrayRect $procId
                if ($cand -and $cand.R.Top -lt 740) { $tr2 = $cand; break }
            }
        }
        if (-not $tr2) {
            # Fallback: Win+B focuses system tray, Enter opens overflow
            [Rig.N]::keybd_event(0x5B, 0, 0, [UIntPtr]::Zero); [Rig.N]::keybd_event(0x42, 0, 0, [UIntPtr]::Zero)
            [Rig.N]::keybd_event(0x42, 0, 2, [UIntPtr]::Zero); [Rig.N]::keybd_event(0x5B, 0, 2, [UIntPtr]::Zero)
            Start-Sleep -Milliseconds 250
            [Rig.N]::keybd_event(0x0D, 0, 0, [UIntPtr]::Zero); [Rig.N]::keybd_event(0x0D, 0, 2, [UIntPtr]::Zero)
            for ($w = 0; $w -lt 8; $w++) {
                Start-Sleep -Milliseconds 150
                $cand = TrayRect $procId
                if ($cand -and $cand.R.Top -lt 740) { $tr2 = $cand; break }
            }
        }
        if (-not $tr2) { L 'TRAY overflow flyout did not open'; return $null }
        Start-Sleep -Milliseconds 250
        $trSettled = TrayRect $procId
        if ($trSettled -and $trSettled.R.Top -lt 740) { $tr2 = $trSettled }
        $c2 = "$($tr2.R.Left),$($tr2.R.Top),$($tr2.R.Right),$($tr2.R.Bottom)"
        Click ([int](($tr2.R.Left + $tr2.R.Right) / 2)) ([int](($tr2.R.Top + $tr2.R.Bottom) / 2)) $down $up
        return $c2
    }
    $c1 = "$($tr.R.Left),$($tr.R.Top),$($tr.R.Right),$($tr.R.Bottom)"
    Click ([int](($tr.R.Left + $tr.R.Right) / 2)) ([int](($tr.R.Top + $tr.R.Bottom) / 2)) $down $up
    return $c1
}

# Composited CopyFromScreen capture + top-strip app-background check + optional 4-corner check.
# Asserts window is visible and presented (non-white ref); retries once on unpresented frame.
function Capture-Check($tag, $h, [bool]$checkCorners = $false) {
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        for ($vw = 0; $vw -lt 8; $vw++) {
            if ([Rig.N]::IsWindowVisible($h) -and (-not [Rig.N]::IsIconic($h))) { break }
            Start-Sleep -Milliseconds 150
        }
        $vis = [Rig.N]::IsWindowVisible($h) -and (-not [Rig.N]::IsIconic($h))
        [Rig.N]::SetCursorPos(5, 5) | Out-Null; Start-Sleep -Milliseconds 350
        $r = Get-Rect $h
        $c = Get-CRect $h
        $w = $r.Right - $r.Left; $hh = $r.Bottom - $r.Top
        $cw = $c.Right - $c.Left; $ch = $c.Bottom - $c.Top
        $uia = Get-UiaRect $h

        $vs = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap($vs.Width, $vs.Height)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($vs.Left, $vs.Top, 0, 0, (New-Object System.Drawing.Size($vs.Width, $vs.Height)))
        $g.Dispose()
        $shotName = "$tag.png"
        $bmp.Save((Join-Path $outDir $shotName), [System.Drawing.Imaging.ImageFormat]::Png)

        $ox = [Math]::Max(0, $r.Left - $vs.Left); $oy = [Math]::Max(0, $r.Top - $vs.Top)
        # Sample dark app background at (+260, +38) (below the 28px caption strip, clear of the Connect button).
        $refX = [Math]::Min($vs.Width - 1, $ox + 260)
        $refY = [Math]::Min($vs.Height - 1, $oy + 38)
        $ref = $bmp.GetPixel($refX, $refY)
        $refLuma = ($ref.R + $ref.G + $ref.B) / 3.0
        $presented = $vis -and ($refLuma -lt 120)

        $maxStripDist = 0.0
        $brightStrip = 0
        $captionPixels = 0
        foreach ($dy in @(4, 10, 16)) {
            foreach ($dx in @(260, 420, 580)) {
                if ($dx -lt $w - 150) {
                    $pxX = [Math]::Min($vs.Width - 1, $ox + $dx)
                    $pxY = [Math]::Min($vs.Height - 1, $oy + $dy)
                    $px = $bmp.GetPixel($pxX, $pxY)
                    $d = Dist $px $ref
                    if ($d -gt $maxStripDist) { $maxStripDist = $d }
                    if (($px.R + $px.G + $px.B) / 3.0 -gt 80) { $brightStrip++ }
                    if ((($px.B - $px.R) -ge 15 -and $px.B -ge 150 -and $px.G -ge 150) -or ((Dist $px ([System.Drawing.Color]::FromArgb(185, 209, 234))) -lt 65)) {
                        $captionPixels++
                    }
                }
            }
        }
        $stripOk = $presented -and ($captionPixels -eq 0) -and ($brightStrip -eq 0) -and ($maxStripDist -lt 45)

        $cornersOk = 0
        $cornerDetail = ""
        if ($checkCorners) {
            $parts = @()
            foreach ($cn in @('tl', 'tr', 'bl', 'br')) {
                $sx = if ($cn -like '*l') { 1 } else { -1 }
                $sy = if ($cn -like 't*') { 1 } else { -1 }
                $cx = if ($sx -eq 1) { $ox } else { $ox + $w - 1 }
                $cy = if ($sy -eq 1) { $oy } else { $oy + $hh - 1 }
                $wx = [Math]::Min([Math]::Max(0, $cx - 6 * $sx), $vs.Width - 1)
                $wy = [Math]::Min([Math]::Max(0, $cy - 6 * $sy), $vs.Height - 1)
                $wp = $bmp.GetPixel($wx, $wy)
                $inner = $bmp.GetPixel($cx + 12 * $sx, $cy + 12 * $sy)
                $cp = $bmp.GetPixel($cx + $sx, $cy + $sy)
                $dW = Dist $cp $wp; $dI = Dist $cp $inner
                if ($dW -lt $dI) { $cornersOk++ }
                $parts += "$cn`:$(Rgb $cp)"
            }
            $cornerDetail = " corners=$cornersOk/4 [" + ($parts -join ' ') + "]"
        }
        $bmp.Dispose()
        if (-not $presented -and $attempt -eq 1) {
            L "RETRY $tag attempt=1 vis=$vis ref=$(Rgb $ref) (window not presented yet)"
            Start-Sleep -Milliseconds 600
            continue
        }
        L "CAPTURE $tag shot=$shotName vis=$vis presented=$presented win=${w}x${hh} client=${cw}x${ch} uia=$uia ref=$(Rgb $ref) maxStripDist=$([Math]::Round($maxStripDist,1)) brightStrip=$brightStrip captionPixels=$captionPixels$cornerDetail"
        return @{ WinW = $w; WinH = $hh; CliW = $cw; CliH = $ch; StripOk = $stripOk; Corners = $cornersOk; Shot = $shotName; Uia = $uia; Presented = $presented }
    }
}

$exe = 'C:\projects\Yeager-nccalc-wt\target\debug\yeager.exe'
$exeHash = [BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($exe))).Replace('-', '').Substring(0, 12)
$cfgPath = Join-Path $env:LOCALAPPDATA 'Yeager\config.json'
$sessId = (Get-Process -Id $PID).SessionId
L "START session=$sessId exe=$exe hash=$exeHash"
if ($sessId -ne 2) { L "ABORT not session 2"; exit 2 }
if (Get-Process yeager -ErrorAction SilentlyContinue) { L 'ABORT foreign yeager already running'; exit 3 }

$backup = if (Test-Path $cfgPath) { Get-Content $cfgPath -Raw } else { $null }
$cfg = if ($backup) { try { $backup | ConvertFrom-Json } catch { [pscustomobject]@{} } } else { [pscustomobject]@{} }
if ($cfg.PSObject.Properties['dark']) { $cfg.dark = $true } else { $cfg | Add-Member -NotePropertyName dark -NotePropertyValue $true }
New-Item -ItemType Directory -Force -Path (Split-Path $cfgPath) | Out-Null
[IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))

$bd = Start-Process powershell.exe -ArgumentList @('-NoProfile', '-File', "$PSScriptRoot\darius-backdrop.ps1", '-Color', 'White', '-X', '0', '-Y', '0', '-W', '1400', '-H', '1000', '-Seconds', '240') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2

$stderrPath = Join-Path $PSScriptRoot 'rig-stderr.txt'
$env:SLINT_BACKEND = 'winit-software'
$env:SLINT_DEBUG_PERFORMANCE = 'refresh_lazy,console'
$p = Start-Process -FilePath $exe -PassThru -RedirectStandardError $stderrPath
Remove-Item Env:SLINT_BACKEND -ErrorAction SilentlyContinue
Remove-Item Env:SLINT_DEBUG_PERFORMANCE -ErrorAction SilentlyContinue
$null = $p.Handle

function Bring-Front($h) {
    [Rig.N]::SetWindowPos($h, [IntPtr](-1), 0, 0, 0, 0, 0x0001 -bor 0x0002 -bor 0x0040) | Out-Null
    [Rig.N]::SetWindowPos($h, [IntPtr](-2), 0, 0, 0, 0, 0x0001 -bor 0x0002 -bor 0x0040) | Out-Null
    [Rig.N]::SetForegroundWindow($h) | Out-Null
}

try {
    $h = Wait-Window $p.Id 30
    if ($h -eq [IntPtr]::Zero) {
        $ex = $p.HasExited
        $ec = if ($ex) { $p.ExitCode } else { 'running' }
        $wins = @()
        $cbDiag = [Rig.N+EnumProc] {
            param($hw, $l)
            $wp = 0; [Rig.N]::GetWindowThreadProcessId($hw, [ref]$wp) | Out-Null
            if ($wp -eq $p.Id) {
                $rr = Get-Rect $hw
                $wins += "hwnd=$hw cls=$([Rig.N]::Cls($hw)) vis=$([Rig.N]::IsWindowVisible($hw)) rect=$($rr.Left),$($rr.Top),$($rr.Right),$($rr.Bottom)"
            }
            return $true
        }
        [Rig.N]::EnumWindows($cbDiag, [IntPtr]::Zero) | Out-Null
        L "FAIL no window hasExited=$ex exitCode=$ec wins=[$($wins -join '; ')]"
        exit 4
    }
    Start-Sleep -Seconds 2
    $backendLine = (Get-Content $stderrPath -ErrorAction SilentlyContinue | Select-String 'Backend:' | Select-Object -First 1)
    L "RENDERER $backendLine"
    L "CRITERION strip: ref=(+260,+38) dark app bg; sample dy=(4,10,16) dx=(260,420,580); pass iff presented==True AND captionPixels==0 (no #B9D1EA-class B-R>=15,B>=150,G>=150 or dist<65) AND brightStrip==0 (luma<=80) AND maxStripDist<45"

    [Rig.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0010) | Out-Null
    Bring-Front $h; Start-Sleep -Milliseconds 800
    $cap = Capture-Check 'start' $h $true
    Leg 'start' ($cap.WinW -eq $cap.CliW -and $cap.WinH -eq $cap.CliH -and $cap.StripOk -and $cap.Corners -eq 4) "shot=$($cap.Shot) win=$($cap.WinW)x$($cap.WinH) cli=$($cap.CliW)x$($cap.CliH) strip=$($cap.StripOk) corners=$($cap.Corners)/4"

    # Tray hide/show x3
    for ($i = 1; $i -le 3; $i++) {
        Bring-Front $h; Start-Sleep -Milliseconds 400
        $r = Get-Rect $h
        Click ($r.Right - 23) ($r.Top + 22)
        $hidden = $false
        for ($hw = 0; $hw -lt 12; $hw++) {
            Start-Sleep -Milliseconds 250
            if ((-not [Rig.N]::IsWindowVisible($h)) -and (-not $p.HasExited)) { $hidden = $true; break }
            if ($hw -eq 5) {
                Bring-Front $h; Start-Sleep -Milliseconds 200
                $r = Get-Rect $h
                Click ($r.Right - 23) ($r.Top + 22)
            }
        }
        $pt = TrayClick $p.Id | Select-Object -Last 1
        $h2 = Wait-Window $p.Id 5
        if ($h2 -ne [IntPtr]::Zero) { $h = $h2 }
        # Capture immediately after show before any repaint can mask a strip
        $cap = Capture-Check "tray-show-$i" $h $false
        $ok = $hidden -and [bool]$pt -and ($h2 -ne [IntPtr]::Zero) -and $cap.Presented -and ($cap.WinW -eq $cap.CliW) -and ($cap.WinH -eq $cap.CliH) -and $cap.StripOk
        Leg "tray-hide-show-$i" $ok "hidden=$hidden clicked=$pt shot=$($cap.Shot) win=$($cap.WinW)x$($cap.WinH) cli=$($cap.CliW)x$($cap.CliH) strip=$($cap.StripOk)"
    }

    # Forced SWP_FRAMECHANGED (SWP_FRAMECHANGED|SWP_NOSIZE|SWP_NOMOVE|SWP_NOZORDER = 0x0027)
    [Rig.N]::SetWindowPos($h, [IntPtr]::Zero, 0, 0, 0, 0, 0x0023) | Out-Null
    Start-Sleep -Milliseconds 700
    $cap = Capture-Check 'swp-framechanged' $h $false
    Leg 'swp-framechanged' ($cap.WinW -eq $cap.CliW -and $cap.WinH -eq $cap.CliH -and $cap.StripOk) "shot=$($cap.Shot) win=$($cap.WinW)x$($cap.WinH) cli=$($cap.CliW)x$($cap.CliH) strip=$($cap.StripOk)"

    # Maximize / Restore
    [Rig.N]::ShowWindow($h, 3) | Out-Null; Start-Sleep -Milliseconds 900
    $wa = [System.Windows.Forms.Screen]::FromHandle($h).WorkingArea
    $rm = Get-Rect $h; $cm = Get-CRect $h; $rgm = RgnBox $h
    $capMax = Capture-Check 'maximized' $h $false
    $maxOk = [Rig.N]::IsZoomed($h) -and ($rgm.Kind -ne 3) -and ($cm.Right -eq $wa.Width) -and ($cm.Bottom -eq $wa.Height) -and $capMax.StripOk
    Leg 'maximize' $maxOk "shot=$($capMax.Shot) zoomed=$([Rig.N]::IsZoomed($h)) rgnKind=$($rgm.Kind) cli=$($cm.Right)x$($cm.Bottom) rcWork=$($wa.Width)x$($wa.Height) strip=$($capMax.StripOk)"

    [Rig.N]::ShowWindow($h, 9) | Out-Null; Start-Sleep -Milliseconds 900
    [Rig.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0010) | Out-Null
    Bring-Front $h; Start-Sleep -Milliseconds 700
    $rgr = RgnBox $h
    $capRest = Capture-Check 'restored' $h $true
    $restOk = (-not [Rig.N]::IsZoomed($h)) -and ($rgr.Kind -eq 3) -and ($capRest.WinW -eq $capRest.CliW) -and ($capRest.WinH -eq $capRest.CliH) -and $capRest.StripOk -and ($capRest.Corners -eq 4)
    Leg 'restore' $restOk "shot=$($capRest.Shot) rgnKind=$($rgr.Kind) win=$($capRest.WinW)x$($capRest.WinH) cli=$($capRest.CliW)x$($capRest.CliH) corners=$($capRest.Corners)/4"

    # Drag
    $r0 = Get-Rect $h
    DragMouse ($r0.Left + 250) ($r0.Top + 22) 120 70
    $r1 = Get-Rect $h
    $dx = $r1.Left - $r0.Left; $dy = $r1.Top - $r0.Top
    $capDrag = Capture-Check 'after-drag' $h $false
    Leg 'drag' ($dx -eq 120 -and $dy -eq 70 -and $capDrag.StripOk) "shot=$($capDrag.Shot) dx=$dx dy=$dy strip=$($capDrag.StripOk)"

    # Resize: position window so south edge (40 + 600 = 640) is clear of taskbar (y=752)
    [Rig.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 40, 0, 0, 0x0001 -bor 0x0010) | Out-Null
    Bring-Front $h; Start-Sleep -Milliseconds 500
    $r0 = Get-Rect $h
    DragMouse ($r0.Right - 3) ($r0.Top + 300) 90 0
    DragMouse ($r0.Left + 400) ($r0.Bottom - 3) 0 50
    $r1 = Get-Rect $h
    $dw = ($r1.Right - $r1.Left) - ($r0.Right - $r0.Left); $dh = ($r1.Bottom - $r1.Top) - ($r0.Bottom - $r0.Top)
    if ($dw -le 0 -or $dh -le 0) {
        L "RETRY resize inset=4 prev_dw=$dw prev_dh=$dh"
        $r0b = Get-Rect $h
        if ($dw -le 0) { DragMouse ($r0b.Right - 4) ($r0b.Top + 300) 90 0 }
        if ($dh -le 0) { DragMouse ($r0b.Left + 400) ($r0b.Bottom - 4) 0 50 }
        $r1 = Get-Rect $h
        $dw = ($r1.Right - $r1.Left) - ($r0.Right - $r0.Left); $dh = ($r1.Bottom - $r1.Top) - ($r0.Bottom - $r0.Top)
    }
    $rgr2 = RgnBox $h
    $capRes = Capture-Check 'after-resize' $h $false
    Leg 'resize' ($dw -gt 0 -and $dh -gt 0 -and $rgr2.Kind -eq 3 -and $rgr2.W -eq ($r1.Right - $r1.Left) -and $rgr2.H -eq ($r1.Bottom - $r1.Top) -and $capRes.StripOk) "shot=$($capRes.Shot) dw=$dw dh=$dh rgnKind=$($rgr2.Kind) rgnBox=$($rgr2.W)x$($rgr2.H) strip=$($capRes.StripOk)"

    # Tray Quit
    $pt = TrayClick $p.Id 0x0008 0x0010 | Select-Object -Last 1
    Start-Sleep -Milliseconds 900
    $invokedQuit = $false
    try {
        $root = [System.Windows.Automation.AutomationElement]::RootElement
        $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Quit')
        $quitItem = $root.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
        if ($quitItem) {
            $ip = $null
            if ($quitItem.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$ip)) {
                $ip.Invoke()
                $invokedQuit = $true
            } else {
                $qp = $quitItem.Current.BoundingRectangle
                Click ([int]($qp.Left + $qp.Width / 2)) ([int]($qp.Top + $qp.Height / 2))
                $invokedQuit = $true
            }
        }
    } catch { }
    if (-not $invokedQuit) {
        [Rig.N]::keybd_event(0x26, 0, 0, [UIntPtr]::Zero); [Rig.N]::keybd_event(0x26, 0, 2, [UIntPtr]::Zero); Start-Sleep -Milliseconds 300
        [Rig.N]::keybd_event(0x0D, 0, 0, [UIntPtr]::Zero); [Rig.N]::keybd_event(0x0D, 0, 2, [UIntPtr]::Zero)
    }
    $exited = $p.WaitForExit(15000)
    $code = if ($exited) { $p.ExitCode } else { 'n/a' }
    Leg 'tray-quit' ($exited -and $code -eq 0) "rightClicked=$pt uiaQuit=$invokedQuit exited=$exited exitCode=$code"
} catch {
    L "EXCEPTION $($_.Exception.Message)"
} finally {
    if (-not $p.HasExited) { L 'CLEANUP stopping our yeager'; Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Stop-Process -Id $bd.Id -Force -ErrorAction SilentlyContinue
    if ($backup) { [IO.File]::WriteAllText($cfgPath, $backup, (New-Object Text.UTF8Encoding($false))) }
    L "SUMMARY failed=[$($script:fail -join ',')]"
    "done" | Set-Content (Join-Path $PSScriptRoot 'rig.done')
}
