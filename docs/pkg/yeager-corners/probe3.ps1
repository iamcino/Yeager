$ErrorActionPreference='Continue'
$log='C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\probe3.log'
function L($m){ Add-Content $log $m }
"probe3 start" | Set-Content $log
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W32q {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
}
"@
$env:__COMPAT_LAYER='RunAsInvoker'
$p=Start-Process 'C:\projects\Yeager-corners-wt\target\release\yeager.exe' -PassThru
L ("pid=" + $p.Id)
$h=[IntPtr]::Zero
for($i=0;$i -lt 40;$i++){ Start-Sleep -Milliseconds 500; $p.Refresh(); if($p.MainWindowHandle -ne [IntPtr]::Zero){ $h=$p.MainWindowHandle; break } }
L ("handle=" + $h + " title='" + $p.MainWindowTitle + "'")
Start-Sleep -Seconds 3
$r=New-Object W32q+RECT; [W32q]::GetWindowRect($h,[ref]$r)|Out-Null
$w=$r.Right-$r.Left; $hh=$r.Bottom-$r.Top
L ("rect " + $r.Left + "," + $r.Top + " " + $w + "x" + $hh)
[W32q]::SetForegroundWindow($h)|Out-Null; Start-Sleep -Seconds 1
$bmp=New-Object System.Drawing.Bitmap($w,$hh)
$g=[System.Drawing.Graphics]::FromImage($bmp)
$dc=$g.GetHdc(); $ok=[W32q]::PrintWindow($h,$dc,2); $g.ReleaseHdc($dc); $g.Dispose()
L ("PrintWindow ok=" + $ok)
$out='C:\projects\Yeager-corners-wt\corners-shots\probe3-printwindow.png'
New-Item -ItemType Directory -Force -Path 'C:\projects\Yeager-corners-wt\corners-shots' | Out-Null
$bmp.Save($out,[System.Drawing.Imaging.ImageFormat]::Png)
function Rgb($c){ return "(" + $c.R + "," + $c.G + "," + $c.B + ",A=" + $c.A + ")" }
L ("TL corner=" + (Rgb $bmp.GetPixel(0,0)) + " inner6=" + (Rgb $bmp.GetPixel(6,6)))
L ("TR corner=" + (Rgb $bmp.GetPixel($w-1,0)) + " inner6=" + (Rgb $bmp.GetPixel($w-7,6)))
L ("center=" + (Rgb $bmp.GetPixel([int]($w/2),[int]($hh/2))))
$bmp.Dispose()
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
L "probe3 end"
