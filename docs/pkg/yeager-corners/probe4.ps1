$ErrorActionPreference='Continue'
$log='C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\probe4.log'
function L($m){ Add-Content $log $m }
"probe4 start" | Set-Content $log
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W32r {
  [DllImport("user32.dll", SetLastError=true)] public static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("gdi32.dll", SetLastError=true)] public static extern bool BitBlt(IntPtr a, int x, int y, int w, int h, IntPtr b, int xs, int ys, uint rop);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int n);
}
"@
L ("SM_CXSCREEN=" + [W32r]::GetSystemMetrics(0) + " SM_CYSCREEN=" + [W32r]::GetSystemMetrics(1))
$bmp=New-Object System.Drawing.Bitmap(50,50)
$g=[System.Drawing.Graphics]::FromImage($bmp)
$dest=$g.GetHdc(); $src=[W32r]::GetDC([IntPtr]::Zero)
L ("srcDC=" + $src + " destDC=" + $dest)
$ok=[W32r]::BitBlt($dest,0,0,50,50,$src,0,0,0x00CC0020)
L ("BitBlt SRCCOPY ok=" + $ok + " err=" + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error())
$ok2=[W32r]::BitBlt($dest,0,0,50,50,$src,0,0,(0x00CC0020 -bor 0x40000000))
L ("BitBlt CAPTUREBLT ok=" + $ok2 + " err=" + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error())
[W32r]::ReleaseDC([IntPtr]::Zero,$src)|Out-Null
$g.ReleaseHdc($dest); $g.Dispose()
L ("px00=" + $bmp.GetPixel(0,0).ToString() + " px25=" + $bmp.GetPixel(25,25).ToString())
$bmp.Dispose()
L "probe4 end"
