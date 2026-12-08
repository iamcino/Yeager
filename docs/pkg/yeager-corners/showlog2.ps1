$bytes=[System.IO.File]::ReadAllBytes('C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\walk3.log')
$txt=[System.Text.Encoding]::Default.GetString($bytes)
$lines=$txt -split "`r?`n"
$tail=$lines | Select-Object -Last 24
$status=@()
$d='C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\walk3.done'
if(Test-Path $d){ $status += ('donefile: ' + (Get-Content $d -Raw)) } else { $status += 'no donefile yet' }
$p=Get-Process yeager -ErrorAction SilentlyContinue
if($p){ $status += ('yeager running pid=' + $p.Id) } else { $status += 'yeager not running' }
$out=($tail + '---' + $status) -join "`n"
[System.IO.File]::WriteAllText('C:\projects\Yeager-corners-wt\docs\pkg\yeager-corners\walk3-tail.txt', $out, (New-Object System.Text.UTF8Encoding($false)))
