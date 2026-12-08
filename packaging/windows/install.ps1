param(
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\CCD-Client'),
  [string]$DesktopDir = ([Environment]::GetFolderPath('Desktop')),
  [string]$StartMenuDir = (Join-Path ([Environment]::GetFolderPath('Programs')) 'Claude Code 远程开发'),
  [switch]$SkipGUI,
  [switch]$SkipOfficialCLI,
  [switch]$SkipPath,
  [switch]$SkipIconCacheRefresh
)

$ErrorActionPreference = 'Stop'
$PkgRoot = $PSScriptRoot

function Read-PackageEnv([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    throw "缺少 package.env：$Path"
  }
  $map = @{}
  foreach ($line in Get-Content -LiteralPath $Path -Encoding UTF8) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    $i = $t.IndexOf('=')
    if ($i -lt 1) { continue }
    $map[$t.Substring(0, $i)] = $t.Substring($i + 1)
  }
  return $map
}

function Read-Manifest([string]$ManifestPath) {
  if (-not (Test-Path -LiteralPath $ManifestPath)) {
    throw "未找到校验清单：$ManifestPath"
  }
  $map = @{}
  foreach ($line in Get-Content -LiteralPath $ManifestPath -Encoding UTF8) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    if ($t -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
      $rel = ($Matches[2].Trim() -replace '/', '\')
      $map[$rel] = $Matches[1].ToLowerInvariant()
    }
  }
  return $map
}

function Assert-VerifiedFile([string]$RelPath, [hashtable]$Manifest, [hashtable]$Pinned) {
  $full = Join-Path $PkgRoot $RelPath
  if (-not (Test-Path -LiteralPath $full)) {
    throw "安装包缺失文件：$full"
  }
  if (-not $Manifest.ContainsKey($RelPath)) {
    throw "SHA256SUMS 未记录文件：$RelPath"
  }
  $actual = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
  $expected = $Manifest[$RelPath]
  if ($actual -ne $expected) {
    throw "SHA256 校验失败：$RelPath (actual=$actual, expected=$expected)"
  }
  if ($Pinned.ContainsKey($RelPath) -and $actual -ne $Pinned[$RelPath]) {
    throw "官方文件哈希与 package.env 中固定的哈希不匹配：$RelPath"
  }
  return $actual
}

function Compare-Version([string]$A, [string]$B) {
  $pa = @($A.Split('.'))
  $pb = @($B.Split('.'))
  if ($pa.Count -ne 3 -or $pb.Count -ne 3) { throw "无法比较版本：$A / $B" }
  for ($i = 0; $i -lt 3; $i++) {
    $x = [int]$pa[$i]
    $y = [int]$pb[$i]
    if ($x -ne $y) { if ($x -lt $y) { return -1 } else { return 1 } }
  }
  return 0
}

function Get-InstalledCcdtVersion {
  $cands = @()
  if ($env:LOCALAPPDATA) {
    $cands += (Join-Path $env:LOCALAPPDATA 'Programs\ccdt\ccdt.cmd')
    $cands += (Join-Path $env:LOCALAPPDATA 'Programs\CC Desk Tunnel\resources\ccdt\ccdt.cmd')
  }
  $onPath = Get-Command ccdt -ErrorAction SilentlyContinue
  if ($onPath) { $cands += $onPath.Source }
  foreach ($c in $cands) {
    if (-not (Test-Path -LiteralPath $c)) { continue }
    try { $out = (& $c --version 2>&1 | Out-String) } catch { continue }
    if ($out -match '(?i)ccdt\s+v?([0-9]+\.[0-9]+\.[0-9]+)') { return $Matches[1] }
  }
  return ''
}

function Set-CCDShortcut {
  param(
    [Parameter(Mandatory)][string]$ShortcutPath,
    [Parameter(Mandatory)][string]$TargetPath,
    [Parameter(Mandatory)][string]$IconLocation,
    [string]$WorkingDirectory = '',
    [string]$Arguments = '',
    [string]$Description = ''
  )
  $parent = Split-Path -Parent $ShortcutPath
  New-Item -ItemType Directory -Force -Path $parent | Out-Null

  # Clean any legacy .url shortcut of same stem so Explorer never falls back to IE icons
  $urlSibling = [IO.Path]::ChangeExtension($ShortcutPath, '.url')
  if (Test-Path -LiteralPath $urlSibling) {
    Remove-Item -LiteralPath $urlSibling -Force -ErrorAction SilentlyContinue
  }

  $shell = New-Object -ComObject WScript.Shell
  $sc = $shell.CreateShortcut($ShortcutPath)
  $sc.TargetPath = $TargetPath
  $sc.Arguments = $Arguments
  if ($WorkingDirectory) { $sc.WorkingDirectory = $WorkingDirectory }
  $sc.IconLocation = $IconLocation
  if ($Description) { $sc.Description = $Description }
  $sc.Save()
}

function Refresh-ShellIcons {
  if ($SkipIconCacheRefresh) { return }
  try {
    $ie4 = Join-Path $env:WINDIR 'System32\ie4uinit.exe'
    if (Test-Path -LiteralPath $ie4) {
      Start-Process -FilePath $ie4 -ArgumentList '-show' -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null
    }
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CCDWinShell {
  [DllImport("shell32.dll")]
  public static extern void SHChangeNotify(int wEventId, uint uFlags, IntPtr dwItem1, IntPtr dwItem2);
}
"@ -ErrorAction SilentlyContinue
    [CCDWinShell]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)
  } catch {
    # best-effort UI refresh
  }
}

$pkg = Read-PackageEnv (Join-Path $PkgRoot 'package.env')
$LauncherVersion = $pkg['LAUNCHER_VERSION']
$OfficialVersion = $pkg['OFFICIAL_VERSION']
$CcdtArchive     = $pkg['CCDT_ARCHIVE']
$GuiSetup        = $pkg['GUI_SETUP']
if (-not $LauncherVersion -or -not $OfficialVersion -or -not $CcdtArchive) {
  throw 'package.env 缺少 LAUNCHER_VERSION / OFFICIAL_VERSION / CCDT_ARCHIVE'
}

$PinnedChecksums = @{}
$PinnedChecksums[("official\" + $CcdtArchive)] = $pkg['CCDT_SHA256']
if ($GuiSetup) { $PinnedChecksums[("official\" + $GuiSetup)] = $pkg['GUI_SETUP_SHA256'] }

Write-Host ("=== CC Desk Tunnel 客户端离线安装器 (Windows x64 / 启动器 v{0} / 官方 ccdt {1}) ===" -f $LauncherVersion, $OfficialVersion)
Write-Host '    本安装器只覆盖启动器自身；已安装的官方 ccdt / 桌面端不会被降级或替换。'
$manifest = Read-Manifest (Join-Path $PkgRoot 'SHA256SUMS')

$required = @(
  'bin\CCD.exe',
  'bin\CCD-GUI.exe',
  'assets\ccd.ico',
  'docs\安装与使用说明.html',
  ('official\' + $CcdtArchive)
)
if (-not $SkipGUI -and $GuiSetup) {
  $required += ('official\' + $GuiSetup)
}

Write-Host '[1/5] 校验离线安装包与官方文件 SHA256 ...'
foreach ($rel in $required) {
  $h = Assert-VerifiedFile $rel $manifest $PinnedChecksums
  Write-Host ("    OK  {0} ({1})" -f $rel, $h.Substring(0, 12))
}

Write-Host "[2/5] 安装 CCD 启动器到 $InstallDir ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'assets') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'docs') | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'official') | Out-Null

Copy-Item -LiteralPath (Join-Path $PkgRoot 'bin\CCD.exe') -Destination (Join-Path $InstallDir 'CCD.exe') -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot 'bin\CCD-GUI.exe') -Destination (Join-Path $InstallDir 'CCD-GUI.exe') -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot 'assets\ccd.ico') -Destination (Join-Path $InstallDir 'assets\ccd.ico') -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot 'docs\安装与使用说明.html') -Destination (Join-Path $InstallDir 'docs\安装与使用说明.html') -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot ('official\' + $CcdtArchive)) -Destination (Join-Path $InstallDir ('official\' + $CcdtArchive)) -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot 'SHA256SUMS') -Destination (Join-Path $InstallDir 'SHA256SUMS') -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot 'uninstall.ps1') -Destination (Join-Path $InstallDir 'uninstall.ps1') -Force
Copy-Item -LiteralPath (Join-Path $PkgRoot 'uninstall.cmd') -Destination (Join-Path $InstallDir 'uninstall.cmd') -Force

if ($SkipOfficialCLI) {
  Write-Host '[3/5] 已按参数跳过官方 ccdt CLI 安装。'
} else {
  $installed = Get-InstalledCcdtVersion
  if ($installed -and (Compare-Version $installed $OfficialVersion) -ge 0) {
    Write-Host ("[3/5] 本机已安装官方 ccdt {0}（不低于随包的 {1}）——保持不变，不降级、不替换。" -f $installed, $OfficialVersion)
  } else {
    if ($installed) {
      Write-Host ("[3/5] 本机官方 ccdt {0} 低于随包的 {1}，执行离线安装 ..." -f $installed, $OfficialVersion)
    } else {
      Write-Host ("[3/5] 离线安装官方 ccdt {0} CLI ..." -f $OfficialVersion)
    }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("ccd-win-install-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
      $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
      if (-not (Test-Path -LiteralPath $tar)) { $tar = 'tar.exe' }
      & $tar -xf (Join-Path $PkgRoot ('official\' + $CcdtArchive)) -C $tmp
      if ($LASTEXITCODE -ne 0) { throw ("解压 {0} 失败 (exit={1})" -f $CcdtArchive, $LASTEXITCODE) }
      $ccdtInstaller = Join-Path $tmp 'ccdt\install.ps1'
      if (-not (Test-Path -LiteralPath $ccdtInstaller)) { throw '离线包缺少 ccdt\install.ps1' }
      & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ccdtInstaller
      if ($LASTEXITCODE -ne 0) { throw "官方 ccdt 安装脚本失败 (exit=$LASTEXITCODE)" }
    } finally {
      Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

if ($SkipGUI -or -not $GuiSetup) {
  Write-Host '[4/5] 已按参数跳过官方桌面 GUI 安装。'
} else {
  $guiExe = Join-Path $env:LOCALAPPDATA 'Programs\CC Desk Tunnel\CC Desk Tunnel.exe'
  if (Test-Path -LiteralPath $guiExe) {
    Write-Host '[4/5] 本机已安装官方桌面端——保持不变（安装器不会替换已安装的官方客户端）。'
    Write-Host '    如需手动重装，请自行运行 official 目录下的官方安装程序。'
  } else {
    Write-Host ("[4/5] 离线安装官方 CC Desk Tunnel {0} 桌面端 (GUI) ..." -f $OfficialVersion)
    $guiSetupPath = Join-Path $PkgRoot ('official\' + $GuiSetup)
    $proc = Start-Process -FilePath $guiSetupPath -ArgumentList '/S' -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
      throw "官方 GUI 安装程序退出码异常：$($proc.ExitCode)"
    }
  }
}

if (-not $SkipPath) {
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $parts = @($userPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
  $already = $false
  foreach ($p in $parts) {
    if ($p.TrimEnd('\').Equals($InstallDir.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
      $already = $true
      break
    }
  }
  if (-not $already) {
    [Environment]::SetEnvironmentVariable('Path', ((@($parts + $InstallDir)) -join ';'), 'User')
    Write-Host "    已将 $InstallDir 加入当前用户 PATH。"
  }
}

Write-Host '[5/5] 创建 CLI / GUI 快捷方式并修复快捷方式图标 ...'
$ccdExe = Join-Path $InstallDir 'CCD.exe'
$ccdGuiExe = Join-Path $InstallDir 'CCD-GUI.exe'
$icoFile = Join-Path $InstallDir 'assets\ccd.ico'
$docsFile = Join-Path $InstallDir 'docs\安装与使用说明.html'

if ($DesktopDir) {
  Set-CCDShortcut `
    -ShortcutPath (Join-Path $DesktopDir 'Claude Code 远程开发.lnk') `
    -TargetPath $ccdExe `
    -WorkingDirectory $InstallDir `
    -IconLocation "$ccdExe,0" `
    -Description 'CCD 远程开发 CLI（自动建/复用受限 SSH 隧道并启动官方 ccdt）'
  if (-not $SkipGUI) {
    Set-CCDShortcut `
      -ShortcutPath (Join-Path $DesktopDir 'Claude Code 远程开发 GUI.lnk') `
      -TargetPath $ccdGuiExe `
      -WorkingDirectory $InstallDir `
      -IconLocation "$ccdGuiExe,0" `
      -Description 'CCD 远程开发 GUI（自动建/复用受限 SSH 隧道并启动官方 CC Desk Tunnel）'
  }
}

if ($StartMenuDir) {
  Set-CCDShortcut `
    -ShortcutPath (Join-Path $StartMenuDir 'Claude Code 远程开发.lnk') `
    -TargetPath $ccdExe `
    -WorkingDirectory $InstallDir `
    -IconLocation "$ccdExe,0" `
    -Description 'CCD 远程开发 CLI'
  if (-not $SkipGUI) {
    Set-CCDShortcut `
      -ShortcutPath (Join-Path $StartMenuDir 'Claude Code 远程开发 GUI.lnk') `
      -TargetPath $ccdGuiExe `
      -WorkingDirectory $InstallDir `
      -IconLocation "$ccdGuiExe,0" `
      -Description 'CCD 远程开发 GUI'
  }
  Set-CCDShortcut `
    -ShortcutPath (Join-Path $StartMenuDir '安装与使用说明.lnk') `
    -TargetPath $docsFile `
    -WorkingDirectory (Join-Path $InstallDir 'docs') `
    -IconLocation "$icoFile,0" `
    -Description '打开中文安装、接入、更新与卸载说明书'
}

Refresh-ShellIcons

Write-Host ''
Write-Host '[+] Windows 客户端离线安装完成！' -ForegroundColor Green
Write-Host "    说明文档：$docsFile"
Write-Host '    未改动：%USERPROFILE%\.ccd 配置、%USERPROFILE%\.ssh 密钥、%APPDATA%\ccdt 官方登录状态。'
Write-Host '    首次接入新设备步骤：'
Write-Host '      1) 双击桌面「Claude Code 远程开发」→ 自动生成本机独立 SSH 密钥'
Write-Host '      2) 在管理电脑运行 CCD-Admin.exe → 2) 添加设备授权 → 粘贴公钥'
Write-Host '      3) 返回向导验证隧道并按提示运行 ccdt login 粘贴服务凭据'
