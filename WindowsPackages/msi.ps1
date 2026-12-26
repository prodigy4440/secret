# Makes an installer for Windows with nothing but what Windows itself brings: its own interface for these files,
# and makecab. The installer places the files of one folder in C:\Program Files\NAME\package, and lets one of
# them do the rest: `After` them, `Before` they are removed, and to `Undo` an installation that fails.
param(
  [string]$Folder, [string]$Name, [string]$Version, [ValidateSet('x64', 'Arm64')][string]$Architecture,
  # The same for every version, so that Windows recognises an update.
  [string]$Family,
  [string]$Program, [string]$After, [string]$Before, [string]$Undo, [string]$Output,
  # What the one for x64 says on a computer with ARM. Windows itself would let it in there.
  [string]$OnArm = 'This installer is not for ARM.',
  # Files that have to be in Windows' own folder already, in a version above `Above`, and what to say otherwise.
  [string[]]$Needs = @(), [string]$Above, [string]$Missing = 'Something is missing on this computer.')
$ErrorActionPreference = 'Stop'
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw 'Windows compares only versions such as 1.2.3' }
$files = @(Get-ChildItem $Folder -Force | Sort-Object Name)
if ($files | Where-Object PSIsContainer) { throw 'Only files, no folders' }

# PowerShell wraps some values, and the interface does not take those.
function Plain($values) {
  $all = New-Object object[] @($values).Count
  for ($i = 0; $i -lt $all.Count; $i++) { $all[$i] = @($values)[$i].PSObject.BaseObject }
  , $all
}
function Call($object, [string]$name, $values = @()) { $object.GetType().InvokeMember($name, 'InvokeMethod', $null, $object, (Plain $values)) }
function Put($object, [string]$name, $values) { $null = $object.GetType().InvokeMember($name, 'SetProperty', $null, $object, (Plain $values)) }
# The same words always give the same number, because Windows recognises files and versions by it.
function Number([string]$words) {
  $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("$Family/$words"))
  ([guid][byte[]]$hash[0..15]).ToString('B').ToUpper()
}

$work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
$null = New-Item -ItemType Directory $work
if (Test-Path $Output) { Remove-Item $Output }
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = Call $installer 'OpenDatabase' @($Output, 3)  # 3 makes a new one.

function Execute([string]$command, $values) {
  $view = Call $database 'OpenView' @($command)
  $record = Call $installer 'CreateRecord' @([Math]::Max(1, @($values).Count))
  $at = 0
  foreach ($value in $values) {
    $at++
    if ($value -is [IO.FileInfo]) { $null = Call $record 'SetStream' @($at, $value.FullName) }
    elseif ($value -is [int]) { Put $record 'IntegerData' @($at, $value) }
    elseif ($value) { Put $record 'StringData' @($at, $value) }
  }
  $null = Call $view 'Execute' @($record)
  $null = Call $view 'Close'
}
# The first `$keys` columns name a row. Each column is a name, a type, and ! if it is always filled.
function Table([string]$name, [int]$keys, [string]$columns, $rows) {
  $types = @{ text = 'CHAR(255)'; long = 'LONGCHAR'; int = 'SHORT'; big = 'LONG' }
  $all = $columns -split ', ' | ForEach-Object {
    $column, $type = $_.TrimEnd('!') -split ' '
    [pscustomobject]@{ Name = "``$column``"; Type = $types[$type] + $(if ($_.EndsWith('!')) { ' NOT NULL' }) }
  }
  Execute ("CREATE TABLE ``$name`` (" + (($all | ForEach-Object { "$($_.Name) $($_.Type)" }) -join ', ') + ' PRIMARY KEY ' + (@($all.Name)[0..($keys - 1)] -join ', ') + ')')
  foreach ($row in $rows) {
    Execute ("INSERT INTO ``$name`` (" + ($all.Name -join ', ') + ') VALUES (' + ((@('?') * @($all).Count) -join ', ') + ')') $row
  }
}

# The files, packed in the order of their numbers.
$count = 0
$packed = @(foreach ($file in $files) {
  $count++
  # Empty for a file without a version.
  [pscustomobject]@{ Key = "f$count"; Number = $count; File = $file
    Version = [string](Call $installer 'FileVersion' @($file.FullName, $false))
    Language = [string](Call $installer 'FileVersion' @($file.FullName, $true)) }
})
$tool = ($packed | Where-Object { $_.File.Name -eq $Program }).Key
if (-not $tool) { throw "$Program is not in the folder" }
Set-Content -Encoding ASCII "$work\list" (@('.OPTION EXPLICIT', '.Set CabinetNameTemplate=files.cab', ".Set DiskDirectoryTemplate=`"$work`"",
    '.Set MaxDiskSize=0', '.Set Cabinet=on', '.Set Compress=on', '.Set CompressionType=LZX', '.Set CompressionMemory=21',
    ".Set InfFileName=`"$work\inf`"", ".Set RptFileName=`"$work\rpt`"") + ($packed | ForEach-Object { "`"$($_.File.FullName)`" $($_.Key)" }))
& makecab.exe /F "$work\list" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'makecab failed' }
Execute 'INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)' @('files.cab', (Get-Item "$work\files.cab"))

Table 'Property' 1 'Property text!, Value long!' @(
  @('ProductCode', (Number "$Architecture/$Version")), @('ProductName', $Name), @('ProductVersion', $Version),
  @('ProductLanguage', '1033'), @('Manufacturer', $Name), @('UpgradeCode', $Family),
  # For everybody on this computer.
  @('ALLUSERS', '1'),
  # Otherwise Windows leaves out a file that is older than the one of the version that it then removes.
  @('REINSTALLMODE', 'amus'),
  @('ARPNOMODIFY', '1'), @('SecureCustomProperties', 'EARLIER;LATER'))
Table 'Directory' 1 'Directory text!, Directory_Parent text, DefaultDir text!' @(
  @('TARGETDIR', '', 'SourceDir'), @('ProgramFiles64Folder', 'TARGETDIR', '.'),
  @('PLACE', 'ProgramFiles64Folder', $Name), @('PACKAGE', 'PLACE', 'package'))
# Each file by itself, as Windows wants it. 256 is for 64 bits.
Table 'Component' 1 'Component text!, ComponentId text, Directory_ text!, Attributes int!, Condition text, KeyPath text' @(
  $packed | ForEach-Object { , @($_.Key, (Number "$Architecture/$($_.File.Name.ToLower())"), 'PACKAGE', 256, '', $_.Key) })
# 512: without this file, the installation fails.
Table 'File' 1 'File text!, Component_ text!, FileName text!, FileSize big!, Version text, Language text, Attributes int, Sequence int!' @(
  $packed | ForEach-Object { , @($_.Key, $_.Key, "$($_.Key)|$($_.File.Name)", [int]$_.File.Length, $_.Version, $_.Language, 512, $_.Number) })
Table 'Media' 1 'DiskId int!, LastSequence int!, DiskPrompt text, Cabinet text, VolumeLabel text, Source text' @(, @(1, $count, '', '#files.cab', '', ''))
Table 'Feature' 1 'Feature text!, Feature_Parent text, Title text, Description text, Display int, Level int!, Directory_ text, Attributes int!' @(, @('All', '', $Name, '', 1, 1, '', 0))
Table 'FeatureComponents' 2 'Feature_ text!, Component_ text!' @($packed | ForEach-Object { , @('All', $_.Key) })
# 1 is for features, 2 only looks, 256 counts the lowest version as well.
Table 'Upgrade' 5 'UpgradeCode text!, VersionMin text, VersionMax text, Language text, Attributes int!, Remove text, ActionProperty text!' @(
  @($Family, '0.0.0', $Version, '', 257, '', 'EARLIER'), @($Family, $Version, '', '', 2, '', 'LATER'))
# Another program, such as one against viruses, can have a file open for a moment. Windows would then finish the change
# only at its next start, and the earlier program would run until then. So this waits up to 10 seconds, and otherwise the
# change fails and the earlier version stays. A file that can be moved to its own name can also be replaced.
$wait = "`$end = (Get-Date).AddSeconds(10); foreach (`$file in Get-ChildItem -Force '[PACKAGE]' -ErrorAction SilentlyContinue) { while (`$true) { " +
  "try { [IO.File]::Move(`$file.FullName, `$file.FullName); break } " +
  "catch [IO.IOException] { if ((Get-Date) -gt `$end) { exit 1 }; Start-Sleep -Milliseconds 50 } catch { break } } }; exit 0"
# These signs mean something to Windows' installer, except around the name of the folder.
$wait = [regex]::Replace($wait, '[\[\]{}]', '[\$0]').Replace('[\[]PACKAGE[\]]', '[PACKAGE]')
# 34 runs a command, 18 a file that is installed, 19 ends with a message. 1024 is for its turn during the change,
# 256 only if that fails, and 2048 with the rights of the system.
Table 'CustomAction' 1 'Action text!, Type int!, Source text, Target long, ExtendedType big' @(
  @('Newer', 19, '', "A newer version of $Name is installed.", ''),
  @('Arm', 19, '', $OnArm, ''),
  @('Wait', (34 + 1024 + 2048), 'ProgramFiles64Folder', "`"[System64Folder]WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -NonInteractive -Command `"$wait`"", ''),
  @('Before', (18 + 1024 + 2048), $tool, $Before, ''),
  @('Undo', (18 + 256 + 1024 + 2048), $tool, $Undo, ''),
  @('After', (18 + 1024 + 2048), $tool, $After, ''))
# The numbers are those that Microsoft suggests.
$wrong = if ($Architecture -eq 'x64') { '%PROCESSOR_ARCHITECTURE="ARM64" AND NOT Installed' } else { '0' }
Table 'InstallExecuteSequence' 1 'Action text!, Condition text, Sequence int' @(
  @('Arm', $wrong, 20), @('FindRelatedProducts', '', 25), @('Newer', 'LATER', 26), @('CostInitialize', '', 800), @('FileCost', '', 900),
  @('CostFinalize', '', 1000), @('InstallValidate', '', 1400), @('InstallInitialize', '', 1500),
  @('ProcessComponents', '', 1600), @('UnpublishFeatures', '', 1800),
  # Not when a newer version only takes its place.
  @('Before', 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', 3400),
  @('RemoveFiles', '', 3500), @('Wait', 'NOT REMOVE AND (EARLIER OR Installed)', 3900), @('InstallFiles', '', 4000),
  # Now the earlier version goes, but not the files that this one has too. If it went first, another program that has
  # one of them open would make Windows delete the file at the next start, and that would be the new one by then.
  # It is still part of the change, so that the earlier version comes back if this one fails.
  @('InstallExecute', '', 4010), @('RemoveExistingProducts', '', 4020),
  @('RegisterUser', '', 6000), @('RegisterProduct', '', 6100),
  @('PublishFeatures', '', 6300), @('PublishProduct', '', 6400),
  # The last ones, so that little can fail afterwards.
  @('Undo', 'NOT REMOVE', 6450), @('After', 'NOT REMOVE', 6500), @('InstallFinalize', '', 6600))
Table 'InstallUISequence' 1 'Action text!, Condition text, Sequence int' @(
  @('Arm', $wrong, 20), @('FindRelatedProducts', '', 25), @('Newer', 'LATER', 26), @('CostInitialize', '', 800), @('FileCost', '', 900),
  @('CostFinalize', '', 1000), @('ExecuteAction', '', 1300))

if ($Needs) {
  $number = 0
  # In capitals, so that what the window finds also reaches the part that makes the changes.
  $wanted = @($Needs | ForEach-Object { $number++; [pscustomobject]@{ Property = "HAS$number"; Key = "needs$number"; File = $_ } })
  Table 'Signature' 1 'Signature text!, FileName text!, MinVersion text, MaxVersion text, MinSize big, MaxSize big, MinDate big, MaxDate big, Languages text' @(
    $wanted | ForEach-Object { , @($_.Key, $_.File, $Above, '', '', '', '', '', '') })
  Table 'DrLocator' 3 'Signature_ text!, Parent text, Path text, Depth int' @($wanted | ForEach-Object { , @($_.Key, '', '[System64Folder]', 0) })
  Table 'AppSearch' 2 'Property text!, Signature_ text!' @($wanted | ForEach-Object { , @($_.Property, $_.Key) })
  Execute 'INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES (?, ?, ?)' @('Missing', 19, $Missing)
  Execute "UPDATE ``Property`` SET ``Value`` = 'EARLIER;LATER;$($wanted.Property -join ';')' WHERE ``Property`` = 'SecureCustomProperties'"
  foreach ($sequence in 'InstallExecuteSequence', 'InstallUISequence') {
    Execute "INSERT INTO ``$sequence`` (``Action``, ``Sequence``) VALUES ('AppSearch', 50)"
    # Before anything changes. Removing works without them.
    Execute "INSERT INTO ``$sequence`` (``Action``, ``Condition``, ``Sequence``) VALUES (?, ?, ?)" @('Missing', "NOT Installed AND NOT ($($wanted.Property -join ' AND '))", 51)
  }
}

$summary = $database.GetType().InvokeMember('SummaryInformation', 'GetProperty', $null, $database, @(20))
# In this order: code page, title, subject, author, kind of computer, number of this file, the version of
# Windows' installer that it needs, short of a few flags: packed and with long names, made by, read only.
foreach ($one in @(1, 1252), @(2, 'Installation Database'), @(3, $Name), @(4, $Name), @(7, "$Architecture;1033"),
  @(9, [guid]::NewGuid().ToString('B').ToUpper()), @(14, 500), @(15, 2), @(18, 'msi.ps1'), @(19, 2)) { Put $summary 'Property' $one }
$null = Call $summary 'Persist'
$null = Call $database 'Commit'
foreach ($one in $summary, $database, $installer) { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($one) }
# Windows closes the file only when nothing refers to it any more.
[GC]::Collect(); [GC]::WaitForPendingFinalizers()
Remove-Item -Recurse -Force $work
