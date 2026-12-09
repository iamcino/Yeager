param(
  [Parameter(Mandatory=$true)][string]$ExePath,
  [Parameter(Mandatory=$true)][ValidateSet('dark','light')][string]$Theme,
  [Parameter(Mandatory=$true)][string]$OutDir
)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
if (-not ('Cap4.N' -as [type])) {
Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
namespace Cap4 {
public static class N {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, ref RECT r);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool f);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  public static string Cls(IntPtr h){var s=new StringBuilder(256);GetClassName(h,s,256);return s.ToString();}
  public static string Title(IntPtr h){var s=new StringBuilder(512);GetWindowText(h,s,512);return s.ToString();}
  public static void ForceForeground(IntPtr h){
    ShowWindow(h, 9);
    uint fg = GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero);
    uint me = GetCurrentThreadId();
    AttachThreadInput(me, fg, true);
    BringWindowToTop(h); SetForegroundWindow(h);
    AttachThreadInput(me, fg, false);
  }
}
}
"@
}
function Get-Sha256($p){ $s=[System.Security.Cryptography.SHA256]::Create(); $b=[IO.File]::ReadAllBytes($p); ([BitConverter]::ToString($s.ComputeHash($b))).Replace('-','') }
function Hue([int]$r,[int]$g,[int]$b){
  $max=[Math]::Max($r,[Math]::Max($g,$b)); $min=[Math]::Min($r,[Math]::Min($g,$b)); $d=$max-$min
  if($d -eq 0){ return -1.0 }
  $h=0.0
  if($max -eq $r){ $h=60.0*((($g-$b)/$d) % 6) }
  elseif($max -eq $g){ $h=60.0*((($b-$r)/$d) + 2) }
  else { $h=60.0*((($r-$g)/$d) + 4) }
  if($h -lt 0){ $h+=360.0 }
  return $h
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Get-ChildItem -LiteralPath $OutDir -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

function Find-Main($procId){
  $script:found=[IntPtr]::Zero
  $cb=[Cap4.N+EnumProc]{
    param($h,$l)
    $wp=0; [Cap4.N]::GetWindowThreadProcessId($h,[ref]$wp)|Out-Null
    if($wp -eq $procId){
      $r=New-Object Cap4.N+RECT; [Cap4.N]::GetWindowRect($h,[ref]$r)|Out-Null
      if(($r.Right-$r.Left) -ge 300 -and ($r.Bottom-$r.Top) -ge 250 -and [Cap4.N]::Cls($h) -notmatch 'tray|Tray|muda'){ $script:found=$h; return $false }
    }
    return $true
  }
  [Cap4.N]::EnumWindows($cb,[IntPtr]::Zero)|Out-Null
  $script:found
}
function Wait-Window($procId,$sec){
  for($i=0;$i -lt $sec*4;$i++){ $h=Find-Main $procId; if($h -ne [IntPtr]::Zero){return $h}; Start-Sleep -Milliseconds 250 }
  [IntPtr]::Zero
}
function Assert-Presented($bmp,$h){
  if ($h -eq [IntPtr]::Zero) { throw "window handle zero" }
  if (-not [Cap4.N]::IsWindowVisible($h)) { throw "window not visible" }
  if ([Cap4.N]::IsIconic($h)) { throw "window iconic" }
  $distinct=New-Object 'System.Collections.Generic.HashSet[string]'
  $w=$bmp.Width; $hh=$bmp.Height
  for($y=0;$y -lt $hh;$y+=4){ for($x=0;$x -lt $w;$x+=4){ $c=$bmp.GetPixel($x,$y); [void]$distinct.Add("$($c.R),$($c.G),$($c.B)") } }
  if ($distinct.Count -lt 40) { throw "frame blank/uniform (distinct=$($distinct.Count))" }
  return $distinct.Count
}
function Capture-Window($h,$path){
  $r=New-Object Cap4.N+RECT; [Cap4.N]::GetWindowRect($h,[ref]$r)|Out-Null
  $w=$r.Right-$r.Left; $hh=$r.Bottom-$r.Top
  if ($w -lt 300 -or $hh -lt 250) { throw "bad window size ${w}x${hh}" }
  $bmp=New-Object System.Drawing.Bitmap($w,$hh)
  $g=[System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($r.Left,$r.Top,0,0,(New-Object System.Drawing.Size($w,$hh)))
  $distinct=Assert-Presented $bmp $h
  $side=New-Object System.Drawing.Bitmap([Math]::Min(220,$w),$hh)
  $sg=[System.Drawing.Graphics]::FromImage($side)
  $sg.DrawImage($bmp,(New-Object System.Drawing.Rectangle(0,0,$side.Width,$hh)),(New-Object System.Drawing.Rectangle(0,0,$side.Width,$hh)),[System.Drawing.GraphicsUnit]::Pixel)
  $sg.Dispose()
  $side.Save($path,[System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Save(($path -replace '\.png$','-full.png'),[System.Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $bmp.Dispose()
  return @{ Side=$side; Distinct=$distinct; W=$w; H=$hh }
}

# ---- config theme ----
$cfgPath=Join-Path $env:LOCALAPPDATA 'Yeager\config.json'
$backup=$null
if(Test-Path $cfgPath){$backup=Get-Content $cfgPath -Raw}
$cfg=if($backup){try{$backup|ConvertFrom-Json}catch{[pscustomobject]@{}}}else{[pscustomobject]@{}}
$darkVal = ($Theme -eq 'dark')
if($cfg.PSObject.Properties['dark']){$cfg.dark=$darkVal}else{$cfg|Add-Member -NotePropertyName dark -NotePropertyValue $darkVal}
New-Item -ItemType Directory -Force -Path (Split-Path $cfgPath) | Out-Null
[IO.File]::WriteAllText($cfgPath,($cfg|ConvertTo-Json -Depth 10),(New-Object Text.UTF8Encoding($false)))

$backdropProc=$null
try {
  $backdropProc = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\projects\sona-cinoui-task\rig\darius-backdrop.ps1 -Color White -Seconds 300" -PassThru -WindowStyle Hidden
  Start-Sleep -Seconds 1
  if(Get-Process yeager -ErrorAction SilentlyContinue){ Get-Process yeager | Stop-Process -Force; Start-Sleep -Seconds 1 }
  $stderrPath=Join-Path $OutDir 'stderr.txt'
  $env:SLINT_BACKEND='winit-software'
  $p=Start-Process -FilePath $ExePath -PassThru -RedirectStandardError $stderrPath
  Remove-Item Env:SLINT_BACKEND -ErrorAction SilentlyContinue
  $h=Wait-Window $p.Id 40
  if($h -eq [IntPtr]::Zero){ throw "FAIL no window" }
  Start-Sleep -Seconds 2
  # Keep our window above any other top-level window on the desktop, then move/size
  # and raise it. HWND_TOPMOST = -1; SWP_SHOWWINDOW=0x40, SWP_NOACTIVATE=0x10.
  [Cap4.N]::SetWindowPos($h,[IntPtr]::new(-1),120,100,1100,780,0x0040 -bor 0x0010)|Out-Null
  [Cap4.N]::ForceForeground($h)
  Start-Sleep -Milliseconds 1200
  $fg=[Cap4.N]::GetForegroundWindow()
  if($fg -ne $h){ throw "foreground window is not our window (fg=$fg want=$h title='$([Cap4.N]::Title($h))')" }

  $capPath=Join-Path $OutDir "$Theme-sidebar.png"
  $cap=Capture-Window $h $capPath
  $side=$cap.Side

  # ---- content assertion: five pack icons visible in the sidebar ----
  # Sidebar layout: content top 14, brand 44, spacer 10, then 5 items pitch 40.
  # Icon box: x 24..42 (18px), vertical center at 94 + 40*i.
  $themeHues = if($Theme -eq 'dark'){
    [ordered]@{ settings=188.0; 'pack-shield'=142.0; 'pack-bolt'=43.0; 'pack-globe'=213.0; theme=329.0 }
  } else {
    [ordered]@{ settings=193.0; 'pack-shield'=142.0; 'pack-bolt'=36.0; 'pack-globe'=221.0; theme=335.0 }
  }
  $order = @('settings','pack-shield','pack-bolt','pack-globe','theme')
  $slots=@()
  $allOk=$true
  for($i=0;$i -lt 5;$i++){
    $cx=33; $cy=94 + 40*$i
    $x0=[Math]::Max(0,$cx-16); $x1=[Math]::Min($side.Width-1,$cx+16)
    $y0=[Math]::Max(0,$cy-15); $y1=[Math]::Min($side.Height-1,$cy+15)
    $vivid=0; $hues=New-Object System.Collections.Generic.List[double]
    for($y=$y0;$y -le $y1;$y++){
      for($x=$x0;$x -le $x1;$x++){
        $c=$side.GetPixel($x,$y); $max=[Math]::Max($c.R,[Math]::Max($c.G,$c.B)); $min=[Math]::Min($c.R,[Math]::Min($c.G,$c.B))
        if(($max-$min) -ge 30 -and $max -ge 60){ [void]$hues.Add((Hue $c.R $c.G $c.B)); $vivid++ }
      }
    }
    $target=$themeHues[$order[$i]]
    $matched=0; $sum=0.0
    foreach($hv in $hues){ $d=[Math]::Abs($hv-$target); if($d -gt 180){$d=360-$d}; if($d -le 45){ $matched++; $sum+=$d } }
    $meanDist= if($matched -gt 0){ [Math]::Round($sum/$matched,1) } else { -1 }
    $ok = ($vivid -ge 15) -and ($matched -ge 10)
    if(-not $ok){ $allOk=$false }
    $slots += [pscustomobject]@{ slot=$i; icon=$order[$i]; center="$cx,$cy"; region="$x0,$y0-$x1,$y1"; vivid=$vivid; targetHue=$target; matchedHue=$matched; meanDist=$meanDist; ok=$ok }
  }

  $fullPath=($capPath -replace '\.png$','-full.png')
  $manifest=@()
  $manifest += "SIDEBAR RIG - session-2 composited capture"
  $manifest += "theme: $Theme"
  $manifest += "timestamp: $(Get-Date -Format o)"
  $manifest += "session-id: $((Get-Process -Id $PID).SessionId)"
  $manifest += "method: SLINT_BACKEND=winit-software; Start-Process; window; SetWindowPos; Graphics.CopyFromScreen (composited, interactive console session); no PrintWindow"
  $manifest += "exe: $ExePath"
  $manifest += "exe-sha256: $(Get-Sha256 $ExePath)"
  $manifest += "window: $($cap.W)x$($cap.H) presented-distinct=$($cap.Distinct)"
  $manifest += "window-class: $([Cap4.N]::Cls($h))"
  $manifest += "window-title: $([Cap4.N]::Title($h))"
  $manifest += "foreground-verified: $($fg -eq $h)"
  $manifest += "shot: $([IO.Path]::GetFileName($capPath)) sha256=$(Get-Sha256 $capPath) bytes=$((Get-Item $capPath).Length)"
  $manifest += "shot-full: $([IO.Path]::GetFileName($fullPath)) sha256=$(Get-Sha256 $fullPath) bytes=$((Get-Item $fullPath).Length)"
  $manifest += "content-assertion: five pack icons visible in sidebar (vivid saturated pixels matching expected theme hue; target within 45 deg)"
  foreach($s in $slots){
    $manifest += ("  slot {0} {1}: center={2} region={3} vivid={4} targetHue={5} matched={6} meanDist={7} -> {8}" -f $s.slot,$s.icon,$s.center,$s.region,$s.vivid,$s.targetHue,$s.matchedHue,$s.meanDist,$(if($s.ok){'PASS'}else{'FAIL'}))
  }
  $manifest += "content-assertion: $(if($allOk){'PASS (5/5 pack icons visible)'}else{'FAIL'})"
  $manifestPath=Join-Path $OutDir "$Theme-rig-manifest.txt"
  [IO.File]::WriteAllLines($manifestPath,$manifest,(New-Object Text.UTF8Encoding($false)))
  $manifest | ForEach-Object { Write-Output $_ }

  if(-not $allOk){ throw "content assertion FAILED for theme $Theme" }
  "RIG PASS theme=$Theme"
}
finally {
  try { if($p -and -not $p.HasExited){ Stop-Process -Id $p.Id -Force } } catch {}
  try { if($backdropProc -and -not $backdropProc.HasExited){ Stop-Process -Id $backdropProc.Id -Force } } catch {}
  if($backup){ [IO.File]::WriteAllText($cfgPath,$backup,(New-Object Text.UTF8Encoding($false))) }
  elseif(Test-Path $cfgPath){ Remove-Item -LiteralPath $cfgPath -Force -ErrorAction SilentlyContinue }
}
