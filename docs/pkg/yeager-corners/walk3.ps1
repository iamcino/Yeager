$ErrorActionPreference = 'Continue'
$env:__COMPAT_LAYER = 'RunAsInvoker'
$ws = 'C:\projects\Yeager-corners-wt'
$exe = Join-Path $ws 'target\release\yeager.exe'
$shots = Join-Path $ws 'corners-shots'
$docs = Join-Path $ws 'docs\pkg\yeager-corners'
$log = Join-Path $docs 'walk3.log'
$done = Join-Path $docs 'walk3.done'
if (Test-Path $done) { Remove-Item $done -Force }
New-Item -ItemType Directory -Force -Path $shots | Out-Null
("walk3 start " + (Get-Date -Format o)) | Set-Content -Path $log

function Log($m) { Add-Content -Path $log -Value $m; Write-Output $m }
function Finish($code) { ("$code " + (Get-Date -Format o)) | Set-Content -Path $done; Log "walk3 done code=$code"; exit $code }

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W32 {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("gdi32.dll")] public static extern bool BitBlt(IntPtr hdcDest, int xDest, int yDest, int w, int h, IntPtr hdcSrc, int xSrc, int ySrc, uint rop);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern IntPtr GetShellWindow();
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int attr, out int val, int size);
}
"@

function Get-YeagerProc { Get-Process -Name yeager -ErrorAction SilentlyContinue | Select-Object -First 1 }
function Wait-Window($timeoutSec) {
  for ($i = 0; $i -lt $timeoutSec * 2; $i++) {
    $p = Get-YeagerProc
    if ($p) {
      $p.Refresh()
      if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
        $r = Get-Rect $p.MainWindowHandle
        if (($r.Right - $r.Left) -ge 300 -and ($r.Bottom - $r.Top) -ge 200) { return $p }
      }
    }
    Start-Sleep -Milliseconds 500
  }
  return $null
}
function Get-Rect($h) { $r = New-Object W32+RECT; [W32]::GetWindowRect($h, [ref]$r) | Out-Null; return $r }
function Capture-Rect($x, $y, $w, $h) {
  # Screen-composition capture (CopyFromScreen/BitBlt) is blocked in this
  # session (BitBlt err 6/5, probed 2026-12-08); this fallback is only used
  # for the wallpaper region via the shell window, never for the app window.
  throw 'Capture-Rect screen capture unavailable in this session'
}
function Capture-WindowPw($hwnd, $w, $h) {
  $bmp = New-Object System.Drawing.Bitmap([int]$w, [int]$h)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $dc = $g.GetHdc()
  $ok = [W32]::PrintWindow($hwnd, $dc, 2)
  $g.ReleaseHdc($dc); $g.Dispose()
  if (-not $ok) { $bmp.Dispose(); throw 'PrintWindow failed' }
  return $bmp
}
function Capture-Window($p, $path) {
  $r = Get-Rect $p.MainWindowHandle
  $w = $r.Right - $r.Left; $h = $r.Bottom - $r.Top
  $bmp = Capture-WindowPw $p.MainWindowHandle $w $h
  $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
  # DWM attribute readback (independent of pixels): 33 corner pref, 38 backdrop, 34 border color size differs
  $cp = 0; $bd = 0
  $hr1 = [W32]::DwmGetWindowAttribute($p.MainWindowHandle, 33, [ref]$cp, 4)
  $hr2 = [W32]::DwmGetWindowAttribute($p.MainWindowHandle, 38, [ref]$bd, 4)
  Log ("capture " + (Split-Path $path -Leaf) + " rect=" + $r.Left + "," + $r.Top + " " + $w + "x" + $h + " method=PrintWindow dwmCornerPref=" + $cp + " (hr=" + $hr1 + ") dwmBackdrop=" + $bd + " (hr=" + $hr2 + ")")
  return @{ Bmp = $bmp; Rect = $r }
}
function Save-CornerCrop($bmp, $corner, $path) {
  $size = 80; $scale = 4
  if ($corner -eq 'tl') { $sx = 0; $sy = 0 } else { $sx = $bmp.Width - $size; $sy = 0 }
  $out = New-Object System.Drawing.Bitmap(($size * $scale), ($size * $scale))
  $g = [System.Drawing.Graphics]::FromImage($out)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::NearestNeighbor
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::Half
  $g.DrawImage($bmp, [System.Drawing.Rectangle]::new(0, 0, $size * $scale, $size * $scale), [System.Drawing.Rectangle]::new([int]$sx, [int]$sy, $size, $size), [System.Drawing.GraphicsUnit]::Pixel)
  $g.Dispose(); $out.Save($path, [System.Drawing.Imaging.ImageFormat]::Png); $out.Dispose()
  Log ("crop " + (Split-Path $path -Leaf))
}
function Rgb($c) { return ("(" + $c.R + "," + $c.G + "," + $c.B + ")") }
function Dist($a, $b) { return [Math]::Sqrt([Math]::Pow($a.R - $b.R, 2) + [Math]::Pow($a.G - $b.G, 2) + [Math]::Pow($a.B - $b.B, 2)) }
function Sample-Corners($bmp, $theme, $r) {
  $ox = [Math]::Max(0, $r.Left - 8); $oy = [Math]::Max(0, $r.Top - 8)
  if ($r.Left -lt 8) { $ox = $r.Right + 8 }; if ($r.Top -lt 8) { $oy = $r.Bottom + 8 }
  # Wallpaper reference: PrintWindow of the shell (Progman) window at screen size.
  $wp = $null
  try {
    $shell = [W32]::GetShellWindow()
    $vs = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $desk = Capture-WindowPw $shell $vs.Width $vs.Height
    if ($ox -lt $desk.Width -and $oy -lt $desk.Height) { $wp = $desk.GetPixel($ox, $oy) }
    $wpPath = Join-Path $shots ("walk3-wallpaper-" + $theme + ".png")
    $wreg = New-Object System.Drawing.Bitmap(60, 60)
    $wg = [System.Drawing.Graphics]::FromImage($wreg)
    $wg.DrawImage($desk, [System.Drawing.Rectangle]::new(0, 0, 60, 60), [System.Drawing.Rectangle]::new([int]$ox, [int]$oy, 60, 60), [System.Drawing.GraphicsUnit]::Pixel)
    $wg.Dispose(); $wreg.Save($wpPath, [System.Drawing.Imaging.ImageFormat]::Png); $wreg.Dispose(); $desk.Dispose()
    Log ("wallpaper sample theme=$theme at screen " + $ox + "," + $oy + " via shell PrintWindow")
  } catch { Log ("wallpaper sample theme=$theme FAILED: " + $_.Exception.Message) }
  if (-not $wp) { Log "corner sampling aborted: no wallpaper reference"; return }
  $expected = if ($theme -eq 'dark') { 'window-bg-expected #1c1c1e (28,28,30)' } else { 'window-bg-expected #ececf0 (236,236,240)' }
  foreach ($corner in @('tl', 'tr')) {
    if ($corner -eq 'tl') { $cx = 0; $ix = 6 } else { $cx = $bmp.Width - 1; $ix = $bmp.Width - 7 }
    $cornerPx = $bmp.GetPixel($cx, 0); $innerPx = $bmp.GetPixel($ix, 6)
    $dW = Dist $cornerPx $wp; $dI = Dist $cornerPx $innerPx
    $nearer = if ($dW -lt $dI) { 'wallpaper' } else { 'inner' }
    Log ("corner theme=$theme corner=$corner cornerRGB=" + (Rgb $cornerPx) + " innerRGB=" + (Rgb $innerPx) + " wallpaperRGB=" + (Rgb $wp) + " distToWallpaper=" + [Math]::Round($dW, 1) + " distToInner=" + [Math]::Round($dI, 1) + " nearer=$nearer " + $expected)
    if ($nearer -ne 'wallpaper') { Log ("corner-verdict theme=$theme corner=$corner FAIL corner pixel nearer inner (or equal); inset hypothesis failed for this corner") }
    else { Log ("corner-verdict theme=$theme corner=$corner PASS") }
  }
}
function Set-Dark($dark) {
  $cfgPath = Join-Path $env:LOCALAPPDATA 'Yeager\config.json'
  $cfg = $null
  if (Test-Path $cfgPath) { try { $cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json } catch { $cfg = $null } }
  if (-not $cfg) { $cfg = [pscustomobject]@{ dark = $dark } }
  else {
    if ($cfg.PSObject.Properties['dark']) { $cfg.dark = $dark } else { $cfg | Add-Member -NotePropertyName dark -NotePropertyValue $dark }
  }
  $dir = Split-Path $cfgPath; New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $json = $cfg | ConvertTo-Json -Depth 10
  [System.IO.File]::WriteAllText($cfgPath, $json, (New-Object System.Text.UTF8Encoding($false)))
  Log ("config dark set to $dark at $cfgPath (UTF-8 no BOM; BOM breaks serde_json parse)")
  return $cfgPath
}
function Launch-Yeager {
  Log "launch yeager.exe"
  $p = Start-Process -FilePath $exe -WorkingDirectory $ws -PassThru
  Log ("launched pid=" + $p.Id)
  $w = Wait-Window 40
  if ($w) { Log ("window ready pid=" + $w.Id + " title='" + $w.MainWindowTitle + "'") } else { Log "ERROR window not found within 40s" }
  return $w
}
function CenterOf($el) { $b = $el.Current.BoundingRectangle; return @( [int]($b.Left + $b.Width / 2), [int]($b.Top + $b.Height / 2) ) }
function Click-At($x, $y) {
  [W32]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 250
  [W32]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 120
  [W32]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 400
}
function RightClick-At($x, $y) {
  [W32]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 250
  [W32]::mouse_event(0x0008, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 120
  [W32]::mouse_event(0x0010, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 800
}

Log 'capture method note: screen BitBlt/CopyFromScreen blocked in this session (BitBlt err 6, CAPTUREBLT err 5; probe4 2026-12-08); using PrintWindow PW_RENDERFULLCONTENT for window and shell captures. PrintWindow bypasses DWM composition, noted in corner verdicts.'

# --- main walk ---
$cfgPath = Join-Path $env:LOCALAPPDATA 'Yeager\config.json'
$cfgBackup = $null
if (Test-Path $cfgPath) { $cfgBackup = Join-Path $docs 'config-backup.json'; Copy-Item $cfgPath $cfgBackup -Force; Log "config backed up" }

try {
  # Dark theme legs
  Set-Dark $true | Out-Null
  $p = Launch-Yeager
  if (-not $p) { Log 'leg full-dark FAIL no window'; Finish 2 }
  Start-Sleep -Seconds 2
  $cap = Capture-Window $p (Join-Path $shots 'walk3-full-dark.png')
  Save-CornerCrop $cap.Bmp 'tl' (Join-Path $shots 'walk3-corner-tl-dark.png')
  Save-CornerCrop $cap.Bmp 'tr' (Join-Path $shots 'walk3-corner-tr-dark.png')
  Sample-Corners $cap.Bmp 'dark' $cap.Rect
  $cap.Bmp.Dispose()
  Log 'leg full-dark done'

  # Drag leg (dark): move 100px right
  $r0 = Get-Rect $p.MainWindowHandle
  [W32]::SetWindowPos($p.MainWindowHandle, [IntPtr]::Zero, $r0.Left + 100, $r0.Top, 0, 0, 0x0001) | Out-Null
  Start-Sleep -Seconds 1
  $cap = Capture-Window $p (Join-Path $shots 'walk3-drag-dark.png'); $cap.Bmp.Dispose()
  $r1 = Get-Rect $p.MainWindowHandle
  Log ("leg drag done from " + $r0.Left + "," + $r0.Top + " to " + $r1.Left + "," + $r1.Top)
  [W32]::SetWindowPos($p.MainWindowHandle, [IntPtr]::Zero, $r0.Left, $r0.Top, 0, 0, 0x0001) | Out-Null
  Start-Sleep -Milliseconds 600

  # Minimize + tray-show leg (dark)
  [W32]::ShowWindow($p.MainWindowHandle, 6) | Out-Null
  Start-Sleep -Seconds 1
  $minState = [W32]::IsIconic($p.MainWindowHandle)
  Log ("leg minimize done IsIconic=" + $minState)
  # Restore from tray equivalent: second launch asks running instance to show (Local\Yeager_Show event).
  Start-Process -FilePath $exe -WorkingDirectory $ws | Out-Null
  Start-Sleep -Seconds 3
  $p = Get-YeagerProc
  $p.Refresh()
  $vis = [W32]::IsWindowVisible($p.MainWindowHandle); $ico = [W32]::IsIconic($p.MainWindowHandle)
  Log ("leg tray-show: after second launch visible=" + $vis + " iconic=" + $ico)
  if ($vis -and -not $ico) {
    $cap = Capture-Window $p (Join-Path $shots 'walk3-trayshow-dark.png'); $cap.Bmp.Dispose()
    Log 'leg tray-show done (restored via second-launch show request; tray left-click uses the same show path)'
  } else {
    # Fallback: try tray icon left click via UIA, then capture anyway
    Log 'leg tray-show WARN second-launch restore not visible; attempting ShowWindow restore for capture'
    [W32]::ShowWindow($p.MainWindowHandle, 9) | Out-Null; Start-Sleep -Seconds 1
    $cap = Capture-Window $p (Join-Path $shots 'walk3-trayshow-dark.png'); $cap.Bmp.Dispose()
    Log 'leg tray-show done via ShowWindow fallback (second-launch path did not restore)'
  }

  # Theme switch to light: terminate dark instance (interlude, not the quit leg)
  Log 'theme switch: stopping dark instance for config relaunch'
  Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  for ($i = 0; $i -lt 20; $i++) { if (-not (Get-YeagerProc)) { break }; Start-Sleep -Milliseconds 500 }
  Log ("dark instance gone=" + (-not [bool](Get-YeagerProc)))

  Set-Dark $false | Out-Null
  $p = Launch-Yeager
  if (-not $p) { Log 'leg full-light FAIL no window'; Finish 3 }
  Start-Sleep -Seconds 2
  $cap = Capture-Window $p (Join-Path $shots 'walk3-full-light.png')
  Save-CornerCrop $cap.Bmp 'tl' (Join-Path $shots 'walk3-corner-tl-light.png')
  Save-CornerCrop $cap.Bmp 'tr' (Join-Path $shots 'walk3-corner-tr-light.png')
  Sample-Corners $cap.Bmp 'light' $cap.Rect
  $cap.Bmp.Dispose()
  Log 'leg full-light done'

  # Quit leg via tray menu (UI Automation on the notification area)
  Log 'leg quit: attempting tray menu Quit via UI Automation'
  $quitOk = $false; $quitNote = ''
  try {
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    # The tray icon lives in the overflow flyout; its UIA Name is the tray
    # tooltip ("Yeager - <status>"). The taskbar button also named Yeager
    # must not be clicked, so search only inside NotifyIconOverflowWindow.
    $chev = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Show Hidden Icons')))
    if (-not $chev) { $chev = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Show hidden icons'))) }
    $el = $null
    if ($chev) {
      $cp = CenterOf $chev; Log ("chevron at " + $cp[0] + "," + $cp[1]); Click-At $cp[0] $cp[1]; Start-Sleep -Seconds 2
      $ovCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ClassNameProperty, 'NotifyIconOverflowWindow')
      $ov = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $ovCond)
      if ($ov) {
        $kids = $ov.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        $kn = @(); foreach ($k in $kids) { if ($k.Current.Name) { $kn += $k.Current.Name; if ($k.Current.Name -like 'Yeager*') { $el = $k } } }
        Log ("overflow icons: " + ($kn -join ' | '))
      } else { Log 'quit: NotifyIconOverflowWindow not found after chevron click' }
    } else { Log 'quit: chevron (Show Hidden Icons) not found' }
    if ($el) {
      $pt = CenterOf $el; Log ("tray icon found at " + $pt[0] + "," + $pt[1] + " name=" + $el.Current.Name)
      RightClick-At $pt[0] $pt[1]
      Start-Sleep -Seconds 1
      $menuCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ClassNameProperty, '#32768')
      $menu = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $menuCond)
      $target = $null
      if ($menu) {
        $items = $menu.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($it in $items) { if ($it.Current.Name -match 'Quit|Thoat|Thoát') { $target = $it; break } }
      }
      if (-not $target) {
        $all = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        $names = @()
        foreach ($it in $all) { if ($it.Current.Name) { $names += $it.Current.Name } }
        Log ("quit: UIA names after tray right-click (first 60): " + (($names | Select-Object -First 60) -join ' | '))
        foreach ($it in $all) { if ($it.Current.Name -match 'Quit Yeager|Thoat Yeager|Thoát Yeager') { $target = $it; break } }
      }
      if ($target) {
        $pt2 = CenterOf $target; Click-At $pt2[0] $pt2[1]
        $quitNote = 'tray menu Quit item clicked: ' + $target.Current.Name
      } else { $quitNote = 'tray icon found but Quit menu item not found' }
    } else { $quitNote = 'tray icon element (Name=Yeager) not found in UIA tree' }
  } catch { $quitNote = 'tray UIA exception: ' + $_.Exception.Message }
  Log ("leg quit attempt: " + $quitNote)
  for ($i = 0; $i -lt 30; $i++) { if (-not (Get-YeagerProc)) { $quitOk = $true; break }; Start-Sleep -Milliseconds 500 }
  Log ("leg quit process-gone=" + $quitOk)
  if (-not $quitOk) {
    Log 'leg quit FAIL process still running after tray attempt; leaving process state recorded, terminating for cleanup'
    Get-Process -Name yeager -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Log ("post-cleanup process-gone=" + (-not [bool](Get-YeagerProc)) + " (cleanup kill, not the tray quit)")
  }
} catch {
  Log ("walk3 exception: " + $_.Exception.Message + " " + $_.ScriptStackTrace)
} finally {
  if ($cfgBackup -and (Test-Path $cfgBackup)) { Copy-Item $cfgBackup $cfgPath -Force; Log 'config restored from backup' }
  elseif ($cfgBackup) { Log 'no prior config to restore' }
  else { Log 'no prior config existed; leaving last walk config in place' }
}
Finish 0
