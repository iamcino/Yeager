# claude-lib.ps1 - shared helpers for the Claude corners round 2 probes.
# Composited capture only (CopyFromScreen on the console session). PrintWindow
# is never used as evidence: it bypasses DWM composition.
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
if (-not ('CW.N' -as [type])) {
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
namespace CW {
public static class N {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left,Top,Right,Bottom; }
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h,int a,ref int v,int sz);
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h,int a,ref RECT v,int sz);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, ref RECT r);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, ref RECT r);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int cmd);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f,int dx,int dy,uint d,UIntPtr e);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h,IntPtr a,int x,int y,int cx,int cy,uint f);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
  [DllImport("user32.dll")] public static extern IntPtr GetWindowLongPtr(IntPtr h,int i);
  [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern int GetWindowRgnBox(IntPtr h, ref RECT r);
  [DllImport("user32.dll")] public static extern int GetWindowRgn(IntPtr h, IntPtr rgn);
  [DllImport("gdi32.dll")] public static extern IntPtr CreateRectRgn(int a,int b,int c,int d);
  [DllImport("gdi32.dll")] public static extern bool PtInRegion(IntPtr r,int x,int y);
  [DllImport("gdi32.dll")] public static extern bool DeleteObject(IntPtr o);
  [DllImport("user32.dll")] public static extern bool GetLayeredWindowAttributes(IntPtr h,out uint key,out byte a,out uint f);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  public static string Cls(IntPtr h){ var s=new StringBuilder(256); GetClassName(h,s,256); return s.ToString(); }
}
}
"@
}

function L($m) { $line = (Get-Date -Format 'HH:mm:ss') + ' ' + $m; Add-Content $script:LogPath $line; Write-Output $line }
function Rgb($c) { "($($c.R),$($c.G),$($c.B))" }
function Dist($a, $b) { [Math]::Sqrt([Math]::Pow($a.R - $b.R, 2) + [Math]::Pow($a.G - $b.G, 2) + [Math]::Pow($a.B - $b.B, 2)) }
function Get-Rect($h) { $r = New-Object CW.N+RECT; [CW.N]::GetWindowRect($h, [ref]$r) | Out-Null; $r }

$script:Exe = 'C:\projects\Yeager-corners-wt\target\release\yeager.exe'
$script:CfgPath = Join-Path $env:LOCALAPPDATA 'Yeager\config.json'

function Set-Dark($dark) {
    $cfg = $null
    if (Test-Path $script:CfgPath) { try { $cfg = Get-Content $script:CfgPath -Raw | ConvertFrom-Json } catch {} }
    if (-not $cfg) { $cfg = [pscustomobject]@{ dark = $dark } }
    elseif ($cfg.PSObject.Properties['dark']) { $cfg.dark = $dark }
    else { $cfg | Add-Member -NotePropertyName dark -NotePropertyValue $dark }
    [IO.File]::WriteAllText($script:CfgPath, ($cfg | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
}

# Main visible top-level HWND of a pid, by enumeration (MainWindowHandle misses hidden windows).
function Find-Main($procId) {
    $script:found = [IntPtr]::Zero
    $cb = [CW.N+EnumProc] {
        param($h, $l)
        $wp = 0; [CW.N]::GetWindowThreadProcessId($h, [ref]$wp) | Out-Null
        if ($wp -eq $procId) {
            $r = Get-Rect $h
            if (($r.Right - $r.Left) -ge 300 -and ($r.Bottom - $r.Top) -ge 200 -and [CW.N]::Cls($h) -notmatch 'tray|Tray|muda') { $script:found = $h; return $false }
        }
        return $true
    }
    [CW.N]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
    $script:found
}

function Wait-Window($procId, $sec) {
    for ($i = 0; $i -lt $sec * 4; $i++) {
        $h = Find-Main $procId
        if ($h -ne [IntPtr]::Zero -and [CW.N]::IsWindowVisible($h)) { return $h }
        Start-Sleep -Milliseconds 250
    }
    [IntPtr]::Zero
}

function Dwm-Int($h, $attr) { $v = 0; $hr = [CW.N]::DwmGetWindowAttribute($h, $attr, [ref]$v, 4); "$v(hr=$hr)" }

function Audit($tag, $h) {
    $st = [int64][CW.N]::GetWindowLongPtr($h, -16); $ex = [int64][CW.N]::GetWindowLongPtr($h, -20)
    $r = Get-Rect $h; $c = New-Object CW.N+RECT; [CW.N]::GetClientRect($h, [ref]$c) | Out-Null
    $efb = New-Object CW.N+RECT; $hr = [CW.N]::DwmGetWindowAttribute($h, 9, [ref]$efb, 16)
    $rb = New-Object CW.N+RECT; $rk = [CW.N]::GetWindowRgnBox($h, [ref]$rb)
    $flags = @()
    foreach ($kv in @(@('WS_POPUP', 0x80000000), @('WS_CAPTION', 0x00C00000), @('WS_THICKFRAME', 0x00040000), @('WS_SYSMENU', 0x00080000), @('WS_MINIMIZEBOX', 0x00020000), @('WS_MAXIMIZEBOX', 0x00010000), @('WS_CLIPCHILDREN', 0x02000000), @('WS_CLIPSIBLINGS', 0x04000000))) { if ($st -band $kv[1]) { $flags += $kv[0] } }
    $exf = @()
    foreach ($kv in @(@('WS_EX_LAYERED', 0x80000), @('WS_EX_NOREDIRECTIONBITMAP', 0x200000), @('WS_EX_TRANSPARENT', 0x20), @('WS_EX_TOOLWINDOW', 0x80), @('WS_EX_APPWINDOW', 0x40000), @('WS_EX_WINDOWEDGE', 0x100), @('WS_EX_COMPOSITED', 0x2000000), @('WS_EX_ACCEPTFILES', 0x10))) { if ($ex -band $kv[1]) { $exf += $kv[0] } }
    L ("AUDIT $tag hwnd=0x{0:X} class={1} style=0x{2:X8} [{3}] exstyle=0x{4:X8} [{5}]" -f [int64]$h, [CW.N]::Cls($h), $st, ($flags -join '|'), $ex, ($exf -join '|'))
    L ("AUDIT $tag rect=$($r.Left),$($r.Top),$($r.Right),$($r.Bottom) client=$($c.Right)x$($c.Bottom) efb=$($efb.Left),$($efb.Top),$($efb.Right),$($efb.Bottom)(hr=$hr) rgnKind=$rk rgnBox=$($rb.Left),$($rb.Top),$($rb.Right),$($rb.Bottom) dpi=$([CW.N]::GetDpiForWindow($h))")
    L ("AUDIT $tag dwm ncrendering(2)=$(Dwm-Int $h 1) cornerPref(33)=$(Dwm-Int $h 33) backdrop(38)=$(Dwm-Int $h 38) borderColor(34)=$(Dwm-Int $h 34) cloaked(14)=$(Dwm-Int $h 14)")
}

# Full-screen composited capture plus four-corner sampling. Returns count of corners nearer=wallpaper.
function Capture-Corners($tag, $h, $outDir) {
    [CW.N]::SetCursorPos(5, 5) | Out-Null; Start-Sleep -Milliseconds 400
    $r = Get-Rect $h
    $vs = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap($vs.Width, $vs.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($vs.Left, $vs.Top, 0, 0, (New-Object System.Drawing.Size($vs.Width, $vs.Height))); $g.Dispose()
    $bmp.Save("$outDir\$tag-full.png", [System.Drawing.Imaging.ImageFormat]::Png)
    $ox = $r.Left - $vs.Left; $oy = $r.Top - $vs.Top; $w = $r.Right - $r.Left; $hh = $r.Bottom - $r.Top
    L "CAPTURE $tag rect=$($r.Left),$($r.Top) ${w}x${hh} cornerPref=$(Dwm-Int $h 33)"
    $wins = 0
    foreach ($cn in @('tl', 'tr', 'bl', 'br')) {
        $sx = if ($cn -like '*l') { 1 } else { -1 }; $sy = if ($cn -like 't*') { 1 } else { -1 }
        $cx = if ($sx -eq 1) { $ox } else { $ox + $w - 1 }; $cy = if ($sy -eq 1) { $oy } else { $oy + $hh - 1 }
        # Wallpaper reference: 6px outside the window, diagonally, sampled in the same capture.
        $wx = [Math]::Min([Math]::Max(0, $cx - 6 * $sx), $vs.Width - 1); $wy = [Math]::Min([Math]::Max(0, $cy - 6 * $sy), $vs.Height - 1)
        $wp = $bmp.GetPixel($wx, $wy)
        $inner = $bmp.GetPixel($cx + 12 * $sx, $cy + 12 * $sy)
        $cp = $bmp.GetPixel($cx + $sx, $cy + $sy)   # 1px in on both axes (the outermost diagonal pixel inside the rect)
        $dW = Dist $cp $wp; $dI = Dist $cp $inner
        $near = if ($dW -lt $dI) { 'wallpaper' } else { 'inner' }
        if ($near -eq 'wallpaper') { $wins++ }
        $cnt = 0
        for ($dy = 0; $dy -lt 8; $dy++) { for ($dx = 0; $dx -lt 8; $dx++) { $px = $bmp.GetPixel($cx + $dx * $sx, $cy + $dy * $sy); if ((Dist $px $wp) -lt (Dist $px $inner)) { $cnt++ } } }
        L ("  CORNER $tag $cn corner(1,1)=$(Rgb $cp) inner(12,12)=$(Rgb $inner) wallpaper(-6,-6)=$(Rgb $wp) dW=$([Math]::Round($dW,1)) dI=$([Math]::Round($dI,1)) nearer=$near wallpaperPx8x8=$cnt/64")
        $crop = New-Object System.Drawing.Bitmap(160, 160); $cg = [System.Drawing.Graphics]::FromImage($crop)
        $cg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::NearestNeighbor
        $cg.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::Half
        $srcX = if ($sx -eq 1) { $cx - 4 } else { $cx - 35 }; $srcY = if ($sy -eq 1) { $cy - 4 } else { $cy - 35 }
        $cg.DrawImage($bmp, (New-Object System.Drawing.Rectangle(0, 0, 160, 160)), (New-Object System.Drawing.Rectangle($srcX, $srcY, 40, 40)), [System.Drawing.GraphicsUnit]::Pixel)
        $cg.Dispose(); $crop.Save("$outDir\$tag-corner-$cn.png", [System.Drawing.Imaging.ImageFormat]::Png); $crop.Dispose()
    }
    $bmp.Dispose()
    L "RESULT $tag corners nearer=wallpaper $wins/4"
    $wins
}
