param(
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\CCD-Client'),
  [string]$DesktopDir = ([Environment]::GetFolderPath('Desktop')),
  [string]$StartMenuDir = (Join-Path ([Environment]::GetFolderPath('Programs')) 'Claude Code 远程开发'),
  [switch]$RemoveOfficial,
  [switch]$PurgeConfig,
  [switch]$SkipPath,
  [switch]$SkipIconCacheRefresh
)

$ErrorActionPreference = 'Stop'
Set-Location $env:TEMP

Write-Host '=== CC Desk Tunnel 客户端卸载程序 (Windows x64) ==='
Write-Host '    安全保障：绝不删除 %USERPROFILE%\.ssh 下的密钥、ssh config 或无关主机记录。'

# 1. Remove shortcuts created by CCD-Client only
if ($DesktopDir) {
  foreach ($name in @('Claude Code 远程开发.lnk', 'Claude Code 远程开发 GUI.lnk')) {
    $p = Join-Path $DesktopDir $name
    if (Test-Path -LiteralPath $p) {
      Remove-Item -LiteralPath $p -Force
      Write-Host "[-] 已删除桌面快捷方式：$p"
    }
  }
}

if ($StartMenuDir -and (Test-Path -LiteralPath $StartMenuDir)) {
  Remove-Item -LiteralPath $StartMenuDir -Recurse -Force
  Write-Host "[-] 已删除开始菜单目录：$StartMenuDir"
}

# 2. Remove User PATH entry matching $InstallDir (preserving everything else)
if (-not $SkipPath) {
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if ($userPath) {
    $normInstall = $InstallDir.TrimEnd('\')
    $kept = @($userPath -split ';' | Where-Object {
      $item = $_.Trim()
      $item -ne '' -and (-not $item.TrimEnd('\').Equals($normInstall, [System.StringComparison]::OrdinalIgnoreCase))
    })
    $newPath = $kept -join ';'
    if ($newPath -ne $userPath) {
      [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
      Write-Host "[-] 已从用户 PATH 移除：$InstallDir"
    }
  }
}

# 3. Remove CCD-Client install dir
if (Test-Path -LiteralPath $InstallDir) {
  Remove-Item -LiteralPath $InstallDir -Recurse -Force
  Write-Host "[-] 已删除启动器目录：$InstallDir"
}

# 4. Optional: uninstall official GUI and standalone ccdt
if ($RemoveOfficial) {
  $guiUninst = Join-Path $env:LOCALAPPDATA 'Programs\CC Desk Tunnel\Uninstall CC Desk Tunnel.exe'
  if (Test-Path -LiteralPath $guiUninst) {
    Write-Host '[*] 正在卸载官方 CC Desk Tunnel GUI ...'
    $p = Start-Process -FilePath $guiUninst -ArgumentList '/S' -Wait -PassThru
    Write-Host "    官方 GUI 卸载退出码：$($p.ExitCode)"
  }
  $ccdtDir = Join-Path $env:LOCALAPPDATA 'Programs\ccdt'
  if (Test-Path -LiteralPath $ccdtDir) {
    Remove-Item -LiteralPath $ccdtDir -Recurse -Force
    Write-Host "[-] 已删除官方 ccdt 目录：$ccdtDir"
  }
  if (-not $SkipPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($userPath) {
      $normCcdt = $ccdtDir.TrimEnd('\')
      $kept = @($userPath -split ';' | Where-Object {
        $item = $_.Trim()
        $item -ne '' -and (-not $item.TrimEnd('\').Equals($normCcdt, [System.StringComparison]::OrdinalIgnoreCase))
      })
      [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
    }
  }
}

# 5. Optional: purge ~/.ccd launcher config only (never touches ~/.ssh)
if ($PurgeConfig) {
  $ccdCfgDir = Join-Path $env:USERPROFILE '.ccd'
  if (Test-Path -LiteralPath $ccdCfgDir) {
    Remove-Item -LiteralPath $ccdCfgDir -Recurse -Force
    Write-Host "[-] 已清理启动器配置目录：$ccdCfgDir"
  }
}

if (-not $SkipIconCacheRefresh) {
  try {
    $ie4 = Join-Path $env:WINDIR 'System32\ie4uinit.exe'
    if (Test-Path -LiteralPath $ie4) {
      Start-Process -FilePath $ie4 -ArgumentList '-show' -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null
    }
  } catch {}
}

Write-Host '[+] 卸载完成。既有 SSH 配置、私钥与其他软件未受影响。' -ForegroundColor Green
