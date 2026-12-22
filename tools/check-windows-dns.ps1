# Runs a built yeager.exe on this PC and checks that Windows itself, not only
# a query sent straight to 127.0.0.1, resolves through Yeager: a listed name is
# blocked, other names open, and DNS works again after Yeager is killed.
# Needs administrator rights. Meant for CI: it writes Yeager's own config.
param([Parameter(Mandatory)][string]$Exe)
$ErrorActionPreference = 'Stop'

$listed = 'ads.facebook.com'
$data = Join-Path $env:LOCALAPPDATA 'Yeager'
$lists = Join-Path $data 'blocklists'
if (Test-Path (Join-Path $data 'config.json')) { throw "Yeager is already set up here ($data)" }
New-Item -ItemType Directory -Force $lists | Out-Null
$utf8 = New-Object System.Text.UTF8Encoding $false
[IO.File]::WriteAllText("$data\config.json", '{"blocklist_enabled":true,"doh_enabled":true,"connect_on_launch":false,"check_updates":false}', $utf8)
$names = @("# Title: HaGeZi's test list", $listed) + (1..1500 | ForEach-Object { "ad$_.example" })
[IO.File]::WriteAllText("$lists\pro.txt", ($names -join "`n"), $utf8)
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
[IO.File]::WriteAllText("$lists\meta.json", "{`"pro`":{`"source`":`"test`",`"entries`":1501,`"fetched_at`":$now}}", $utf8)

$rule = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{7E1D6C52-0B1B-4C0E-9A55-3E1B0C6A9F10}'

function Resolve([string]$name) {
  Clear-DnsClientCache
  @(Resolve-DnsName $name -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
}

function Wait-Until([string]$what, [int]$seconds, [scriptblock]$test) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while (-not (& $test)) {
    if ((Get-Date) -gt $deadline) {
      Get-DnsClientServerAddress | Where-Object ServerAddresses | Format-Table InterfaceAlias, ServerAddresses | Out-String | Write-Host
      Get-ItemProperty $rule -ErrorAction SilentlyContinue | Out-String | Write-Host
      Write-Host "$listed -> $(Resolve $listed); example.com -> $(Resolve 'example.com')"
      throw "FAILED: $what"
    }
    Start-Sleep -Milliseconds 500
  }
  Write-Host "ok: $what"
}

$opens = { $ip = Resolve 'example.com'; $ip.Count -gt 0 -and $ip -notcontains '0.0.0.0' }
$blocked = { (Resolve $listed) -contains '0.0.0.0' }
$notBlocked = { $ip = Resolve $listed; $ip.Count -gt 0 -and $ip -notcontains '0.0.0.0' }
try {
  $app = Start-Process $Exe -PassThru
  Wait-Until 'Windows gets a listed name blocked' 60 $blocked
  Wait-Until 'other names open' 10 $opens

  Stop-Process -Id $app.Id -Force
  Wait-Until 'the rule goes when Yeager is killed' 10 { -not (Test-Path $rule) }
  Wait-Until 'DNS works without Yeager' 10 $opens
  Wait-Until 'nothing is blocked without Yeager' 10 $notBlocked
  Wait-Until 'no process is left behind' 10 { -not (Get-Process yeager -ErrorAction SilentlyContinue) }

  $app = Start-Process $Exe -PassThru
  Wait-Until 'a second start blocks again' 60 $blocked
} finally {
  Get-Process yeager -ErrorAction SilentlyContinue | Stop-Process -Force
  Start-Process $Exe -ArgumentList '--cleanup' -Wait
}
Wait-Until 'cleanup puts DNS back' 10 {
  -not (Test-Path $rule) -and -not (Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains '127.0.0.1' }) -and (& $opens)
}
Write-Host 'PASS Windows resolves through Yeager'
