# Control: does DWM round ANY window on this machine? A standard captioned,
# sizable WinForms window (default Win11 policy = rounded) plus a popup window
# with DWMWCP_ROUND set explicitly, both over a white backdrop, composited capture.
. "$PSScriptRoot\claude-lib.ps1"
$outDir = "$PSScriptRoot\corners-shots"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$script:LogPath = "$PSScriptRoot\claude-control.log"
"" | Set-Content $script:LogPath
if (-not ('CW.D' -as [type])) {
Add-Type @"
using System; using System.Runtime.InteropServices;
namespace CW { public static class D { [DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(IntPtr h,int a,ref int v,int sz); } }
"@
}
$bd = Start-Process pwsh -ArgumentList @('-NoProfile', '-File', "$PSScriptRoot\claude-backdrop.ps1", '-Color', 'White', '-Seconds', '60') -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
foreach ($kind in @('captioned', 'popup-round')) {
    $f = New-Object System.Windows.Forms.Form
    $f.StartPosition = 'Manual'; $f.Location = New-Object System.Drawing.Point(160, 160); $f.Size = New-Object System.Drawing.Size(600, 400)
    $f.BackColor = [System.Drawing.Color]::FromArgb(28, 28, 30); $f.TopMost = $true
    if ($kind -eq 'popup-round') { $f.FormBorderStyle = 'None' }
    $f.Show(); [System.Windows.Forms.Application]::DoEvents()
    if ($kind -eq 'popup-round') { $v = 2; $hr = [CW.D]::DwmSetWindowAttribute($f.Handle, 33, [ref]$v, 4); L "set pref hr=$hr" }
    for ($i = 0; $i -lt 20; $i++) { Start-Sleep -Milliseconds 100; [System.Windows.Forms.Application]::DoEvents() }
    Audit "control-$kind" $f.Handle
    Capture-Corners "control-$kind" $f.Handle $outDir | Out-Null
    $f.Close(); $f.Dispose()
}
Stop-Process -Id $bd.Id -Force -ErrorAction SilentlyContinue
L 'done'
