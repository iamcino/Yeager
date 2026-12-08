# Unit 1: live style audit of the main HWND + composited corner capture.
param([string]$Tag = 'audit', [string]$Renderer = '')
. "$PSScriptRoot\claude-lib.ps1"
$outDir = "$PSScriptRoot\corners-shots"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$script:LogPath = "$PSScriptRoot\claude-$Tag.log"
"" | Set-Content $script:LogPath
L "start $Tag session=$((Get-Process -Id $PID).SessionId) exe=$((Get-Item $script:Exe).Length)B $((Get-FileHash $script:Exe).Hash.Substring(0,12)) renderer-env='$Renderer'"
if (Get-Process yeager -ErrorAction SilentlyContinue) { L 'ABORT a yeager is already running (not ours, not touched)'; exit 3 }
$backup = if (Test-Path $script:CfgPath) { Get-Content $script:CfgPath -Raw } else { $null }
try {
    foreach ($theme in @('dark', 'light')) {
        $bg = if ($theme -eq 'dark') { 'White' } else { 'Black' }
        Set-Dark ($theme -eq 'dark')
        $bd = Start-Process pwsh -ArgumentList @('-NoProfile', '-File', "$PSScriptRoot\claude-backdrop.ps1", '-Color', $bg, '-Seconds', '120') -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 3
        if ($Renderer) { $env:SLINT_BACKEND = $Renderer } else { Remove-Item Env:SLINT_BACKEND -ErrorAction SilentlyContinue }
        $p = Start-Process -FilePath $script:Exe -PassThru
        $h = Wait-Window $p.Id 30
        if ($h -eq [IntPtr]::Zero) { L "FAIL no window $theme"; continue }
        Audit "$Tag-$theme-firstshow" $h
        [CW.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010) | Out-Null
        [CW.N]::SetForegroundWindow($h) | Out-Null
        Start-Sleep -Seconds 2
        $mods = (Get-Process -Id $p.Id).Modules | Where-Object { $_.ModuleName -match 'opengl|d3d|dxgi|nvoglv|ig.*icd|atiogl|vulkan|skia' } | ForEach-Object ModuleName
        L "MODULES $theme $($mods -join ',')"
        Capture-Corners "$Tag-$theme" $h $outDir | Out-Null
        # minimize + restore via second launch (same show path as the tray left-click)
        [CW.N]::ShowWindow($h, 6) | Out-Null; Start-Sleep -Seconds 1
        $p2 = Start-Process -FilePath $script:Exe -PassThru; Start-Sleep -Seconds 3
        Audit "$Tag-$theme-aftershow" $h
        [CW.N]::SetWindowPos($h, [IntPtr]::Zero, 160, 160, 0, 0, 0x0001 -bor 0x0004 -bor 0x0010) | Out-Null
        Start-Sleep -Seconds 1
        Capture-Corners "$Tag-$theme-aftershow" $h $outDir | Out-Null
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Stop-Process -Id $bd.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
} finally {
    if ($backup) { [IO.File]::WriteAllText($script:CfgPath, $backup, (New-Object Text.UTF8Encoding($false))) }
    L 'done'
}
