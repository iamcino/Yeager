$bytes=[System.IO.File]::ReadAllBytes('C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\walk3.log')
$txt=[System.Text.Encoding]::Default.GetString($bytes)
$lines=$txt -split "`r?`n"
$lines | Select-Object -Last 22 | ForEach-Object { [Console]::Out.WriteLine($_) }
Write-Output '---done---'
$d='C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\walk3.done'
if(Test-Path $d){ Get-Content $d }
Get-Process yeager -ErrorAction SilentlyContinue | ForEach-Object { Write-Output ("yeager running pid=" + $_.Id) }
