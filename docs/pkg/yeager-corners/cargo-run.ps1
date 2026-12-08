$env:MSBUILDDISABLENODEREUSE = '1'
$env:__COMPAT_LAYER = 'RunAsInvoker'
$ws = 'C:\projects\Yeager-corners-wt'
$log = "$ws\docs\pkg\yeager-corners\cargo-test.log"
$done = "$ws\docs\pkg\yeager-corners\cargo-test.done"
if (Test-Path $done) { Remove-Item $done -Force }
Set-Location $ws
& cargo test --release --offline *> $log
$code = $LASTEXITCODE
Add-Content -Path $log -Value "EXITCODE=$code"
"$code $(Get-Date -Format o)" | Set-Content -Path $done
