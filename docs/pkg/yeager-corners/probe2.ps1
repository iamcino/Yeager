$ErrorActionPreference='Continue'
$log='C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\probe2.log'
function L($m){ Add-Content $log $m; Write-Output $m }
"probe2 start" | Set-Content $log
L ("session proc=" + (Get-Process -Id $PID).SessionId + " user=" + [Environment]::UserName)
L ("screens=" + [System.Windows.Forms.Screen]::AllScreens.Count)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
L ("primary=" + [System.Windows.Forms.Screen]::PrimaryScreen.Bounds.ToString())
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W32p {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("gdi32.dll")] public static extern bool BitBlt(IntPtr a, int x, int y, int w, int h, IntPtr b, int xs, int ys, uint rop);
}
"@
$dc=[W32p]::GetDC([IntPtr]::Zero); L ("GetDC0=" + $dc)
if($dc -ne [IntPtr]::Zero){ [W32p]::ReleaseDC([IntPtr]::Zero,$dc)|Out-Null }
$env:__COMPAT_LAYER='RunAsInvoker'
$p=Start-Process 'C:\projects\Yeager-corners-wt\target\release\yeager.exe' -PassThru
L ("pid=" + $p.Id)
for($i=0;$i -lt 20;$i++){ Start-Sleep -Milliseconds 700; $p.Refresh(); $r=New-Object W32p+RECT; $ok=[W32p]::GetWindowRect($p.MainWindowHandle,[ref]$r); L ("try$i handle=" + $p.MainWindowHandle + " title='" + $p.MainWindowTitle + "' rect ok=$ok " + $r.Left + "," + $r.Top + " " + ($r.Right-$r.Left) + "x" + ($r.Bottom-$r.Top) + " visible=" + [W32p]::IsWindowVisible($p.MainWindowHandle)) }
try { $b=New-Object System.Drawing.Bitmap(50,50); $g=[System.Drawing.Graphics]::FromImage($b); $g.CopyFromScreen(0,0,0,0,(New-Object System.Drawing.Size(50,50))); L "CopyFromScreen 50x50 OK"; $g.Dispose(); $b.Dispose() } catch { L ("CopyFromScreen fail: " + $_.Exception.Message) }
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
L "probe2 end"
