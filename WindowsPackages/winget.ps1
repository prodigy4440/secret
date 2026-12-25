# Writes the three files that winget wants about a version, from its finished installers. Publishes nothing.
# Site is where the installers can be downloaded.
param([string]$Packages, [string]$Output, [string]$Site)
$ErrorActionPreference = 'Stop'
$files = @(Get-ChildItem "$Packages\secret-*-windows-*.msi" | Sort-Object Name)
if ("$($files.Name)" -match '^secret-(\d+\.\d+\.\d+)-windows-arm64\.msi secret-\1-windows-x64\.msi$') { $version = $Matches[1] }
else { throw "One installer for ARM and one for Intel, of the same version, not: $($files.Name)" }
if (-not $Site) { $Site = "https://github.com/prodigy4440/secret/releases/download/v$version" }

# What an installer says about itself. Windows recognises an installed version by it.
function Read-Property([string]$file, [string]$name) {
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($file, 0))
  $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$name'"))
  $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
  $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
  if (-not $record) { throw "$file has no $name" }
  $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @(1))
}

$same = "PackageIdentifier: prodigy4440.secret`nPackageVersion: $version`n"
$installers = foreach ($file in $files) {
  if ((Read-Property $file.FullName 'ProductVersion') -ne $version) { throw "$($file.Name) has another version inside" }
  $kind = $file.BaseName.Split('-')[-1]
  @"
- Architecture: $kind
  InstallerUrl: $Site/$($file.Name)
  InstallerSha256: $((Get-FileHash $file.FullName).Hash)
  ProductCode: '$(Read-Property $file.FullName 'ProductCode')'
  Dependencies:
    PackageDependencies:
    - PackageIdentifier: Microsoft.VCRedist.2015+.$kind
      MinimumVersion: 14.44.0.0
  AppsAndFeaturesEntries:
  - UpgradeCode: '$(Read-Property $file.FullName 'UpgradeCode')'
"@
}
$contents = @{
  '' = "${same}DefaultLocale: en-US`nManifestType: version`n"
  '.installer' = "${same}InstallerType: msi`nScope: machine`nUpgradeBehavior: install`nInstallers:`n$($installers -join "`n")`nManifestType: installer`n"
  '.locale.en-US' = "${same}PackageLocale: en-US`nPublisher: prodigy4440`nPackageName: secret`n" +
    "PackageUrl: https://github.com/prodigy4440/secret`nLicense: MIT`nLicenseUrl: https://github.com/prodigy4440/secret/blob/v$version/LICENSE`n" +
    "ShortDescription: Gives credentials to commands and AI agents without showing them`nManifestType: defaultLocale`n"
}
$null = New-Item -ItemType Directory -Force $Output
foreach ($one in $contents.Keys) {
  # winget wants to be told which rules a file follows.
  $kind = if ($contents[$one] -match 'ManifestType: (\w+)') { $Matches[1] }
  $text = "# yaml-language-server: `$schema=https://aka.ms/winget-manifest.$kind.1.10.0.schema.json`n`n" +
    $contents[$one].Replace("`r", '') + "ManifestVersion: 1.10.0`n"
  # Without a mark at the beginning, which PowerShell would write.
  [IO.File]::WriteAllText("$((Resolve-Path $Output).Path)\prodigy4440.secret$one.yaml", $text)
}
