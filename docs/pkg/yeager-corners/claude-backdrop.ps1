# Solid-colour borderless backdrop window so corner pixels have a known contrasting background.
param([string]$Color = 'White', [int]$X = 40, [int]$Y = 40, [int]$W = 1100, [int]$H = 800, [int]$Seconds = 600)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$f = New-Object System.Windows.Forms.Form
$f.FormBorderStyle = 'None'; $f.StartPosition = 'Manual'; $f.ShowInTaskbar = $false
$f.BackColor = [System.Drawing.Color]::FromName($Color)
$f.Location = New-Object System.Drawing.Point($X, $Y); $f.Size = New-Object System.Drawing.Size($W, $H)
$f.Text = 'claude-backdrop'
$t = New-Object System.Windows.Forms.Timer; $t.Interval = $Seconds * 1000; $t.add_Tick({ $f.Close() }); $t.Start()
[System.Windows.Forms.Application]::Run($f)
