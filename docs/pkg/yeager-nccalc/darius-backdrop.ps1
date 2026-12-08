param([string]$Color = 'White', [int]$X = 0, [int]$Y = 0, [int]$W = 1400, [int]$H = 1000, [int]$Seconds = 240)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$f = New-Object System.Windows.Forms.Form
$f.FormBorderStyle = 'None'
$f.StartPosition = 'Manual'
$f.ShowInTaskbar = $false
$f.BackColor = [System.Drawing.Color]::FromName($Color)
$f.Location = New-Object System.Drawing.Point($X, $Y)
$f.Size = New-Object System.Drawing.Size($W, $H)
$f.Text = 'darius-backdrop'
$t = New-Object System.Windows.Forms.Timer
$t.Interval = $Seconds * 1000
$t.add_Tick({ $f.Close() })
$t.Start()
[System.Windows.Forms.Application]::Run($f)
