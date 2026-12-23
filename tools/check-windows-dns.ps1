# Runs a built yeager.exe on this PC and checks that Windows itself, not only
# a query sent straight to 127.0.0.1, resolves through Yeager: a listed name is
# blocked, other names open, and DNS works again after Yeager is killed. Then
# the same next to rules like the ones Tailscale and NetBird add for every name.
#
# To ask one server by hand use nslookup: Resolve-DnsName -Server still
# follows Windows' name rules.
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

$rules = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$mesh = Join-Path $rules 'Tailscale-like'
$netbird = Join-Path $rules 'NetBird-Match-0'

function Get-OurRules { @(Get-ChildItem $rules -ErrorAction SilentlyContinue | Where-Object PSChildName -like '{7E1D6C52-0B1B-4C0E-9A55-3E1B0C6A*') }

function Add-Rule([string]$key, [string[]]$names, [string]$server) {
  New-Item $key -Force | Out-Null
  New-ItemProperty $key Version -PropertyType DWord -Value 2 | Out-Null
  New-ItemProperty $key Name -PropertyType MultiString -Value $names | Out-Null
  New-ItemProperty $key GenericDNSServers -PropertyType String -Value $server | Out-Null
  New-ItemProperty $key ConfigOptions -PropertyType DWord -Value 8 | Out-Null
}

function Resolve([string]$name) {
  Clear-DnsClientCache
  @(Resolve-DnsName $name -Type A -DnsOnly -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
}

function Wait-Until([string]$what, [int]$seconds, [scriptblock]$test) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while (-not (& $test)) {
    if ((Get-Date) -gt $deadline) {
      Get-DnsClientServerAddress | Where-Object ServerAddresses | Format-Table InterfaceAlias, ServerAddresses | Out-String | Write-Host
      Get-ChildItem $rules -ErrorAction SilentlyContinue | Select-Object -First 5 | Out-String | Write-Host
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
  Wait-Until 'the rule goes when Yeager is killed' 10 { (Get-OurRules).Count -eq 0 }
  Wait-Until 'DNS works without Yeager' 10 $opens
  Wait-Until 'nothing is blocked without Yeager' 10 $notBlocked
  Wait-Until 'no process is left behind' 10 { -not (Get-Process yeager -ErrorAction SilentlyContinue) }

  $app = Start-Process $Exe -PassThru
  Wait-Until 'a second start blocks again' 60 $blocked

  # Tailscale's own resolver address. Nothing answers there on this PC, so a name opens only by Yeager's rules.
  Add-Rule $mesh @('.') 'fd7a:115c:a1e0::53'
  Wait-Until 'rules for top-level domains join a mesh rule for every name' 60 { (Get-OurRules).Count -gt 1 }
  Wait-Until 'a listed name is blocked next to it' 10 $blocked
  Wait-Until 'other names open next to it' 10 $opens

  # NetBird's network can use any range, so its rule is known by its name. Long enough for Yeager to look again.
  Add-Rule $netbird @('.corp.example', '.') '192.0.2.53'
  Start-Sleep -Seconds 40
  if ((Get-OurRules).Count -le 1) { throw 'FAILED: rules for top-level domains stay next to Tailscale and NetBird' }
  Wait-Until 'a listed name is blocked next to both' 10 $blocked
  Wait-Until 'other names open next to both' 10 $opens
  Remove-Item $mesh, $netbird -Recurse
  Wait-Until 'one rule again once it is gone' 60 { (Get-OurRules).Count -eq 1 }
  Wait-Until 'a listed name is still blocked' 10 $blocked
} finally {
  Remove-Item $mesh, $netbird -Recurse -ErrorAction SilentlyContinue
  Get-Process yeager -ErrorAction SilentlyContinue | Stop-Process -Force
  Start-Process $Exe -ArgumentList '--cleanup' -Wait
}
Wait-Until 'cleanup puts DNS back' 10 {
  (Get-OurRules).Count -eq 0 -and -not (Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains '127.0.0.1' }) -and (& $opens)
}
Write-Host 'PASS Windows resolves through Yeager'
