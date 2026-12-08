$ErrorActionPreference='Continue'
Write-Output ("user=" + [Environment]::UserName)
$c = Join-Path $env:LOCALAPPDATA 'Yeager\config.json'
Write-Output "config=$c"
if (Test-Path $c) { Get-Content $c -Raw } else { Write-Output 'no config' }
Get-Process yeager -ErrorAction SilentlyContinue | Select-Object Id,MainWindowTitle | Format-Table -AutoSize | Out-String | Write-Output
Write-Output ("interactive=" + [System.Windows.Forms.SystemInformation]::TerminalServerSession)
