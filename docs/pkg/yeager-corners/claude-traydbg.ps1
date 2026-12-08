# Diagnose the tray left-click restore leg: does the click reach Yeager, and does show() un-minimize?
param([string]$Tag = 'traydbg')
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
$script:LogPath = "$PSScriptRoot\claude-$Tag.log"; "" | Set-Content $script:LogPath
function Click($x, $y, $down = 0x0002, $up = 0x0004) { [CW.N]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds 200; [CW.N]::mouse_event($down, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 80; [CW.N]::mouse_event($up, 0, 0, 0, [UIntPtr]::Zero); Start-Sleep -Milliseconds 600 }
function TrayRect($procId) {
    $script:trayH = [IntPtr]::Zero
    $cb = [CW.N+EnumProc] { param($h, $l) $wp = 0; [CW.N]::GetWindowThreadProcessId($h, [ref]$wp) | Out-Null; if ($wp -eq $procId -and [CW.N]::Cls($h) -eq 'tray_icon_app') { $script:trayH = $h; return $false }; return $true }
    [CW.N]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
    for ($id = 0; $id -lt 32; $id++) { $n = New-Object CW.T+NII; $n.cbSize = [uint32][Runtime.InteropServices.Marshal]::SizeOf($n); $n.hWnd = $script:trayH; $n.uID = [uint32]$id; $r = New-Object CW.T+R; if ([CW.T]::Shell_NotifyIconGetRect([ref]$n, [ref]$r) -eq 0) { return @{ Id = $id; R = $r } } }
    $null
}
if (Get-Process yeager -ErrorAction SilentlyContinue) { L 'ABORT running'; exit 3 }
$p = Start-Process -FilePath $script:Exe -PassThru
$h = Wait-Window $p.Id 30; Start-Sleep 2
$tr = TrayRect $p.Id; $cx = [int](($tr.R.Left + $tr.R.Right) / 2); $cy = [int](($tr.R.Top + $tr.R.Bottom) / 2)
L "tray $cx,$cy"
# A: window visible and not minimized, hidden by WM_CLOSE path? no: first ShowWindow minimize
[CW.N]::ShowWindow($h, 6) | Out-Null; Start-Sleep 1
L "A ShowWindow(6): iconic=$([CW.N]::IsIconic($h))"
Click $cx $cy; Start-Sleep 1
L "A after tray click: iconic=$([CW.N]::IsIconic($h)) visible=$([CW.N]::IsWindowVisible($h))"
# B: second launch Show event
$p2 = Start-Process -FilePath $script:Exe -PassThru; Start-Sleep 3
L "B after second launch: iconic=$([CW.N]::IsIconic($h)) visible=$([CW.N]::IsWindowVisible($h))"
# C: visible window, click tray: does focus/shell see it? minimize via caption button then tray click twice
$r = Get-Rect $h; Click ($r.Right - 69) ($r.Top + 22); Start-Sleep 1
L "C caption minimize: iconic=$([CW.N]::IsIconic($h))"
Click $cx $cy; Start-Sleep 1
L "C after tray click 1: iconic=$([CW.N]::IsIconic($h))"
Click $cx $cy; Start-Sleep 1
L "C after tray click 2: iconic=$([CW.N]::IsIconic($h))"
Stop-Process -Id $p.Id -Force
L 'done'
