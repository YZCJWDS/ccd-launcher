param(
  [Parameter(Mandatory)][string]$NewPackageZip,
  [Parameter(Mandatory)][string]$OldPackageZip,
  [string]$ExpectedNewVersion = '',
  [string]$ExpectedOldVersion = '1.4.0',
  [string]$ExpectedOfficialVersion = '',
  [string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) ('ccd-verify-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)))
)

# Isolated verification of the packaging flow: install, overwrite-upgrade and
# rollback, with every path redirected into $WorkDir so nothing on the real
# machine is touched. The official client is never installed: the "already
# installed, newer official client" branch is exercised with a stub ccdt.

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$failures = @()

function Check([string]$What, [bool]$Ok, [string]$Detail = '') {
  if ($Ok) {
    Write-Host ("  PASS  {0}" -f $What)
  } else {
    Write-Host ("  FAIL  {0} {1}" -f $What, $Detail)
    $script:failures += $What
  }
}

function Invoke-Ps([string]$Script, [string[]]$Extra) {
  $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Script) + $Extra
  & powershell.exe @a
}

function LauncherVersion([string]$Exe) {
  if (-not (Test-Path -LiteralPath $Exe)) { return '' }
  $out = (& $Exe -version 2>&1 | Out-String)
  if ($out -match '([0-9]+\.[0-9]+\.[0-9]+)') { return $Matches[1] }
  return ''
}

$userProfile = Join-Path $WorkDir 'user'
$appData = Join-Path $WorkDir 'appdata'
$localApp = Join-Path $WorkDir 'localappdata'
$desktop = Join-Path $WorkDir 'desktop'
$startMenu = Join-Path $WorkDir 'startmenu'
$installDir = Join-Path $WorkDir 'install'
$newRoot = Join-Path $WorkDir 'new'
$oldRoot = Join-Path $WorkDir 'old'

foreach ($d in @($userProfile, $appData, $localApp, $desktop, $startMenu, $newRoot, $oldRoot)) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
}

# pre-existing user state that must survive install, upgrade and rollback
$ccdCfg = Join-Path $userProfile '.ccd\config.json'
$sshKey = Join-Path $userProfile '.ssh\ccd_tunnel_ed25519'
$ccdtCfg = Join-Path $appData 'ccdt\config.json'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ccdCfg) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $sshKey) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ccdtCfg) | Out-Null
Set-Content -LiteralPath $ccdCfg -Value '{"marker":"user-config"}' -Encoding UTF8
Set-Content -LiteralPath $sshKey -Value 'marker-private-key' -Encoding UTF8
Set-Content -LiteralPath $ccdtCfg -Value '{"marker":"official-login-state"}' -Encoding UTF8

# a stub official client that claims to be newer than the bundled one
$stubDir = Join-Path $localApp 'Programs\ccdt'
New-Item -ItemType Directory -Force -Path $stubDir | Out-Null
Set-Content -LiteralPath (Join-Path $stubDir 'ccdt.cmd') -Value "@echo off`r`necho ccdt v9.9.9" -Encoding ASCII

$env:USERPROFILE = $userProfile
$env:APPDATA = $appData
$env:LOCALAPPDATA = $localApp
$savedUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')

Write-Host "=== isolated work dir: $WorkDir ==="

try {
  Expand-Archive -LiteralPath $NewPackageZip -DestinationPath $newRoot -Force
  Expand-Archive -LiteralPath $OldPackageZip -DestinationPath $oldRoot -Force
  $newPkg = (Get-ChildItem -LiteralPath $newRoot -Directory | Select-Object -First 1).FullName
  $oldPkg = (Get-ChildItem -LiteralPath $oldRoot -Directory | Select-Object -First 1).FullName

  # Derive the expected versions from the package itself: a hardcoded literal
  # here silently turns a real upgrade into a false FAIL the next release.
  $newEnv = Get-Content -LiteralPath (Join-Path $newPkg 'package.env') -Raw
  if (-not $ExpectedNewVersion -and $newEnv -match 'LAUNCHER_VERSION=([^\r\n]+)') {
    $ExpectedNewVersion = $Matches[1].Trim()
  }
  if (-not $ExpectedOfficialVersion -and $newEnv -match 'OFFICIAL_VERSION=([^\r\n]+)') {
    $ExpectedOfficialVersion = $Matches[1].Trim()
  }
  if (-not $ExpectedNewVersion -or -not $ExpectedOfficialVersion) {
    throw "cannot read LAUNCHER_VERSION / OFFICIAL_VERSION from $newPkg\package.env"
  }
  Write-Host "=== expecting launcher $ExpectedNewVersion, official ccdt $ExpectedOfficialVersion ==="

  $common = @(
    '-InstallDir', $installDir,
    '-DesktopDir', $desktop,
    '-StartMenuDir', $startMenu,
    '-SkipGUI', '-SkipPath', '-SkipIconCacheRefresh'
  )

  Write-Host '[1] fresh install (old package)'
  Invoke-Ps (Join-Path $oldPkg 'install.ps1') ($common + '-SkipOfficialCLI') | Out-Null
  Check 'old launcher installed' ((LauncherVersion (Join-Path $installDir 'CCD.exe')) -eq $ExpectedOldVersion)
  Check 'GUI wrapper installed' (Test-Path -LiteralPath (Join-Path $installDir 'CCD-GUI.exe'))

  Write-Host '[2] overwrite upgrade (new package over old)'
  $out = (Invoke-Ps (Join-Path $newPkg 'install.ps1') $common 2>&1 | Out-String)
  Check 'new launcher overwrote the old one' ((LauncherVersion (Join-Path $installDir 'CCD.exe')) -eq $ExpectedNewVersion) $out
  # the child's console encoding is not UTF-8, so match the ASCII version numbers
  Check 'newer installed official client detected and kept' (($out -match '9\.9\.9') -and ($out -match [regex]::Escape($ExpectedOfficialVersion))) $out
  Check 'official ccdt directory untouched' ((Get-ChildItem -LiteralPath $stubDir | Measure-Object).Count -eq 1)

  Write-Host '[3] rollback (uninstall new, reinstall old)'
  Invoke-Ps (Join-Path $installDir 'uninstall.ps1') @(
    '-InstallDir', $installDir,
    '-DesktopDir', $desktop,
    '-StartMenuDir', $startMenu,
    '-SkipPath', '-SkipIconCacheRefresh'
  ) | Out-Null
  Check 'launcher directory removed by uninstall' (-not (Test-Path -LiteralPath $installDir))
  Invoke-Ps (Join-Path $oldPkg 'install.ps1') ($common + '-SkipOfficialCLI') | Out-Null
  Check 'version back to the old one' ((LauncherVersion (Join-Path $installDir 'CCD.exe')) -eq $ExpectedOldVersion)

  Write-Host '[4] user config and official login state'
  Check 'launcher config preserved' ((Get-Content -LiteralPath $ccdCfg -Raw) -match 'user-config')
  Check 'SSH private key preserved' ((Get-Content -LiteralPath $sshKey -Raw) -match 'marker-private-key')
  Check 'official ccdt login state preserved' ((Get-Content -LiteralPath $ccdtCfg -Raw) -match 'official-login-state')
  Check 'user PATH unchanged' ([Environment]::GetEnvironmentVariable('Path', 'User') -eq $savedUserPath)
} finally {
  [Environment]::SetEnvironmentVariable('Path', $savedUserPath, 'User')
}

if ($failures.Count -gt 0) {
  Write-Host ''
  Write-Host ("[!] {0} check(s) failed: {1}" -f $failures.Count, ($failures -join '; '))
  exit 1
}
Write-Host ''
Write-Host '[+] install / overwrite-upgrade / rollback all passed'
exit 0
