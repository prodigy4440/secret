# Installs secret on a disposable Windows computer as its installer will, uses it as a person would, and then
# interrupts, repairs and removes it. Nothing here stands in for a part of secret. All entries are made up.
# Program is the folder with what was built, Packages has the installers of two versions, and Person the program that answers on the separate screen.
param([string]$Program, [string]$Packages, [string]$Person)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\windows-tools.ps1"
if (-not $env:CI) { throw 'This changes the computer. Run it only on a disposable one' }
$place = "$env:ProgramFiles\secret"
$secret = "$place\bin\secret.exe"
$services = 'SecretScreen', 'SecretWeb', 'SecretVault'
$use = 109; $confirm = 110; $cancel = 2
# Not `$words`, which Start-Site uses for something else.
$passphrase = 'made-up words for tests'
$environment = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

# What a command says, with its errors. `$answer` is what somebody types.
function Run([string]$file, [string]$arguments, [string]$answer = '') {
  $ErrorActionPreference = 'Continue'
  $reply = ($answer | & $file ($arguments -split ' ') 2>&1 | ForEach-Object { "$_" }) -join "`n"
  $script:code = $LASTEXITCODE
  $reply
}
function Installer([string]$arguments, [string]$answer = '') { Run "$place\package\secret.exe" "service $arguments" $answer }
$msi, $newer = @(Get-ChildItem "$Packages\*.msi" | Sort-Object Name).FullName
# Not `$new`, for the same reason as above.
$first = (Split-Path -Leaf $msi).Split('-')[1]
$later = (Split-Path -Leaf $newer).Split('-')[1]
# What Windows' installer says. It shows nothing of what the commands of secret say.
function Msi([string]$arguments) {
  $one = Start-Process msiexec.exe "$arguments /qn /norestart /l*v $env:TEMP\msi.txt" -PassThru -Wait
  $script:code = $one.ExitCode
  "exit $($script:code)"
}
# The one that an administrator finds in Windows' log.
function Reason {
  $one = Get-WinEvent -LogName Application -MaxEvents 100 | Where-Object ProviderName -eq 'SecretVault' | Select-Object -First 1
  if ($one) { $one.Properties[0].Value }
}
function Shown { @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object DisplayName -eq 'secret' | ForEach-Object { $_.DisplayVersion }) -join ', ' }
# Nothing at all of an installation, except the credentials.
function Gone {
  -not (Get-Service $services -ErrorAction SilentlyContinue) -and -not (Test-Path $place) -and -not (Shown) -and (Saved-Path).TrimEnd(';') -eq $path.TrimEnd(';')
}
function In-Use { if ((Run $secret 'service status') -match 'running, version (\S+)\.') { $Matches[1] } }
# The same installer, which fails at the very end, when the new version is in use already.
function Fails-Late([string]$from) {
  $to = $from -replace '\.msi$', '-late.msi'
  Copy-Item $from $to
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($to, 1))
  foreach ($line in "INSERT INTO ``CustomAction`` (``Action``, ``Type``, ``Source``, ``Target``) VALUES ('Late', 3106, 'PACKAGE', 'cmd.exe /c exit 3')",
    "INSERT INTO ``InstallExecuteSequence`` (``Action``, ``Condition``, ``Sequence``) VALUES ('Late', 'NOT REMOVE', 6550)") {
    $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @($line))
    $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
    $null = $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
    $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($view)
  }
  $null = $database.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $database, $null)
  foreach ($one in $database, $installer) { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($one) }
  [GC]::Collect(); [GC]::WaitForPendingFinalizers()
  $to
}
function Running { @($services | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -eq 'Running' }).Count }
function Saved-Path { (Get-Item $environment).GetValue('Path', '', 'DoNotExpandEnvironmentNames') }
# A command that asks on the separate screen, where the person does something.
function Ask([string]$name, [string]$expected, [string]$arguments, [scriptblock]$person) {
  $one = Start-One $secret $arguments
  $script:seen = (& $person) -join "`n"
  $reply = Finish $one 120
  if ($reply -eq 'did not end') { try { $reply += ', and the screen shows: ' + (Person 'question 2' 10) } catch { $reply += ', without a question' } }
  $reply += "`n" + ((Get-Content ($one.Output -replace '\.txt$', '-errors.txt')) -join "`n")
  # The value itself stays out of the log.
  Result $name ($reply -match $expected) ($reply -replace '(?m)^\S{32}$', '(a value)').Trim()
}
# Another program that looks at secret.exe as soon as it runs, such as an antivirus program. It lets nobody move
# or delete the file meanwhile. One that has it open before would be ended by Windows' installer.
function Look-At-Its-Start([string]$file, [int]$seconds) {
  $looking = "$env:TEMP\looking.txt"
  Set-Content $looking ''
  $words = "Set-Content '$looking' waits; while (-not [Diagnostics.Process]::GetProcessesByName('secret')) {}; " +
    "`$f = [IO.File]::Open('$file', 'Open', 'Read', 'ReadWrite'); Set-Content '$looking' looks; Start-Sleep $seconds; `$f.Close()"
  $one = Start-Process powershell.exe "-NoProfile -Command `"$words`"" -PassThru -WindowStyle Hidden
  Until { (Get-Content $looking) -eq 'waits' }
  Start-Sleep 1
  $one
}
function Types { Person 'question'; $null = Person "type $passphrase"; $null = Person 'press 13' }

Write-Output "--- Before (input: $([Console]::InputEncoding.WebName), $([Console]::InputEncoding.GetPreamble().Count) bytes before it)"
Install-Person $Person
# TEMPORARY: who uses the files of secret, and why does a removal sometimes want a restart?
$watched = "$env:TEMP\watched.txt"
$watch = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$PSScriptRoot\windows-watch.ps1`" -Output `"$watched`"" -PassThru -WindowStyle Hidden
Until { Test-Path $watched }
try { "antivirus: $(Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, BehaviorMonitorEnabled, OnAccessProtectionEnabled)" } catch { "antivirus: $_" }
function Show-Msi { Select-String -Path "$env:TEMP\msi.txt" -Pattern 'in use|reboot|Info 1|Error 1|1903|1904|3010|RemoveFiles|RestartManager|FileRemove|CustomActionSchedule' | Select-Object -Last 60 | ForEach-Object { "    msi $($_.Line)" } }
function Pending { "    pending: $(@((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations | Where-Object { $_ -match 'secret|Config.Msi' }) -join ' | ')" }
"--- Somebody never lets go"
$a = Msi "/i $msi"; $null = Installer 'uninstall --delete-credentials' 'delete 0 credentials'
$one = Look-At-Its-Start "$place\package\secret.exe" 600
$c = Msi "/x $msi"
"forced: $a, $c, left $((Get-ChildItem $place -Recurse -ErrorAction SilentlyContinue | ForEach-Object FullName) -join ' ')"; Pending; Show-Msi
"holder: $(Get-Content "$env:TEMP\looking.txt"), ended by itself: $($one.HasExited)"
if (-not $one.HasExited) { $one.Kill(); $one.WaitForExit() }
$a = Msi "/i $msi"
"installed again without a restart: $a, $(In-Use), package: $((Get-ChildItem "$place\package").Name -join ' ')"; Pending; Show-Msi
$null = Installer 'uninstall --delete-credentials' 'delete 0 credentials'; $c = Msi "/x $msi"
"removed again: $c, $(Test-Path $place)"; Pending
$until = (Get-Date).AddMinutes(7); $round = 0
while ((Get-Date) -lt $until) {
  $round++
  $a = Msi "/i $msi"
  $b = Installer 'uninstall --delete-credentials' 'delete 0 credentials'
  $at = Get-Date -Format 'HH:mm:ss.fff'
  $c = Msi "/x $msi"
  $good = $a -eq 'exit 0' -and $c -eq 'exit 0' -and -not (Test-Path $place)
  "round $round ${at}: $a, $(($b -split "`n")[-2]), $c $(if (-not $good) { 'DIFFERENT' })"
  if (-not $good) {
    "    left: $(if (Test-Path $place) { (Get-ChildItem $place -Recurse | ForEach-Object FullName) -join ' ' })"
    Show-Msi
    "    pending: $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations -join ' | ')"
    "    reason: $(Reason)"
    Get-Content $watched | Select-Object -Last 40 | ForEach-Object { "    watch $_" }
    $null = Msi "/i $msi"; $null = Installer 'uninstall --delete-credentials' 'delete 0 credentials'; Start-Sleep 5; $null = Msi "/x $msi"
  }
}
if (Test-Path $data) { Remove-Item -Recurse -Force $data }
"--- The last round in full"
Get-Content $watched | Select-Object -Last 60 | ForEach-Object { "    watch $_" }
# An instruction that something else still has open must not get lost, because secret would be blamed for it.
$script:number++
$held = [IO.File]::Open("$folder\$($script:number).do", 'CreateNew', 'Write', 'None')
$held.Write([Text.Encoding]::ASCII.GetBytes('shown'), 0, 5)
$held.Flush()
Start-Sleep 1
$held.Close()
Until { Test-Path "$folder\$($script:number).done" }
$reply = [IO.File]::ReadAllText("$folder\$($script:number).done").Trim()
Result 'the stand-in for the person waits for its instructions' ($reply -eq 'Default' -and (Test-Path "$folder\late.txt")) $reply
$user = 'secret-other'
$credential = New-User $user
$log1 = "$env:PUBLIC\secret-other.txt"
function As-User([string]$command) {
  $one = Start-Process cmd.exe "/s /c `"$command > $log1 2>&1`"" -Credential $credential -WorkingDirectory $env:PUBLIC -PassThru
  $null = $one.Handle
  if (-not $one.WaitForExit(60000)) { $one.Kill(); return 'did not end' }
  (Get-Content $log1) -join "`n"
}
$path = Saved-Path

$reply = Run "$Program\secret.exe" 'service install'
Result 'it does not install from any other folder' ($code -eq 1 -and $reply -match 'open the installer') $reply
$null = As-User "mkdir $data&(echo made-up>$data\theirs.txt)&ver"
Result 'somebody made the folder of the vault first' (Test-Path $data) ''
$reply = Msi "/i $msi"
Result 'then it does not install' ($code -eq 1603 -and (Reason) -match 'is there already, and others can use it.*was not installed') "$reply, $(Reason)"
Result 'and leaves nothing' (Gone) "$((Get-ChildItem $place -ErrorAction SilentlyContinue).Name -join ' ')"
# The system must not delete what a user has made, because that can lead to other files.
Result 'nor does it touch that folder' ((Get-Content "$data\theirs.txt" -ErrorAction SilentlyContinue) -eq 'made-up') ''
if (Test-Path $data) { Remove-Item -Recurse -Force $data }
$reply = Msi "/i $(Fails-Late $msi)"
Result 'nor does it stay when Windows fails after it' ($code -eq 1603 -and (Gone) -and -not (Test-Path $data)) "$reply, $((Get-ChildItem $place -ErrorAction SilentlyContinue).Name -join ' '), $(if (-not (Gone)) { Reason })"

Write-Output '--- Install'
$reply = Msi "/i $msi"
Result 'it installs' ($code -eq 0 -and (Shown) -eq $first -and (In-Use) -eq $first) "$reply, shown $(Shown), in use $(In-Use), $(if ($code) { Reason })"
Result 'the services run' ((Running) -eq 3) "$(Running)"
$reply = As-User "`"$place\package\secret.exe`" service install"
Result 'a normal user cannot do the same' ($reply -match 'Only an administrator') $reply
foreach ($one in Get-CimInstance Win32_Service | Where-Object Name -in $services) {
  $account = if ($one.Name -eq 'SecretScreen') { 'LocalSystem' } else { "NT SERVICE\$($one.Name)" }
  Result "$($one.Name) starts with Windows, as $account" ($one.StartMode -eq 'Auto' -and $one.StartName -eq $account -and $one.PathName -like "`"$place\bin\*.exe`" service*") "$($one.StartName), $($one.PathName)"
}
Result 'every console finds it' ((Saved-Path) -eq "$($path.TrimEnd(';'));$place\bin") ''
$reply = Run $secret 'service status'
Result 'nobody is set up yet' ($code -eq 0 -and $reply -match 'The service is running' -and $reply -match 'not set up for you yet') $reply
$reply = As-User "`"$secret`" service status"
Result 'a normal user reaches it' ($reply -match 'The service is running') $reply
foreach ($command in "sc.exe stop SecretVault", "sc.exe stop SecretScreen", "sc.exe config SecretVault start= disabled",
  "copy /y nul `"$secret`"", "copy /y nul `"$place\bin\new.dll`"", "mkdir $data\more", "`"$secret`" service enroll $user") {
  $reply = As-User $command
  Result "a normal user cannot: $command" ($reply -match 'denied|FAILED 5|Only an administrator') $reply
}

Write-Output '--- Set up and use'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$reply = Run $secret 'service enroll nobody-is-called-this'
Result 'nobody is set up who is not there' ($reply -match 'no such user') $reply
$check = "$Program\windows-check.exe"
foreach ($change in 'security-key', 'windows-hello') {
  $reply = Run $check "setup $([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) $change"
  Result "$change is not offered" ($reply -match 'only a passphrase can approve') $reply
}
Ask 'a user is set up' 'secret is ready for' "service enroll $me" {
  Person 'question'
  $null = Person "type $passphrase"; $null = Person 'press 9'; $null = Person "type $passphrase"; $null = Person 'press 13'
  Person 'question'
  $null = Person "click $confirm"
}
Result 'the screen said for whom' ($seen -match [regex]::Escape($me) -and $seen -match 'is an administrator') $seen
Result 'without a security chip, so the passphrase is all that opens the vault' ($seen -match 'has no security chip') ''
Ask 'the first use opens the vault' 'Saved|made-up/one' 'generate made-up/one' { Types }
Result 'and the screen says why' ($seen -match 'vault is locked') $seen
$reply = Run $secret 'generate made-up/wrong'
Result 'then a credential is saved without a question' ($code -eq 0) $reply
# The only value that the website of these checks accepts.
$token = 'made-up-token'
Set-Content -Encoding ASCII "$env:TEMP\made-up.env" "site=$token"
$reply = Run $secret "import $env:TEMP\made-up.env made-up --apply"
Result 'also from a file' ($code -eq 0 -and $reply -notmatch $token) $reply
$reply = Run $secret 'doctor'
Result 'only the passphrase can approve' ($reply -match 'Approving with: passphrase\s*(\n|$)') $reply
Ask 'its value needs an approval' '(?m)^\S{32}$' 'get made-up/one' { Types }
Result 'the screen showed what for' ($seen -match 'made-up/one' -and $seen -notmatch 'weaker') $seen
Ask 'the check of approvals' 'Approving works' 'service check' { Types }
Ask 'a program gets it' 'length 32' "run --env MADE_UP=made-up/one -- powershell -NoProfile -Command `"'length ' + `$env:MADE_UP.Length`"" { Types }
Ask 'also with only a few variables' '(?i)length 32, \w:\\Windows' "run --clean-env --env MADE_UP=made-up/one -- powershell -NoProfile -Command `"'length ' + `$env:MADE_UP.Length + ', ' + `$env:SystemRoot`"" { Types }
$env:NOT_FOR_IT = 'made-up'
Ask 'and not with the others' '(?m)^nothing else$' "run --clean-env --env MADE_UP=made-up/one -- powershell -NoProfile -Command `"if (`$env:NOT_FOR_IT) { 'more' } else { 'nothing else' }`"" { Types }
$reply = Run $secret 'edit made-up/one --program ping'
Result 'a credential can be limited to a program' ($code -eq 0 -and $reply -match '(?i)ping\.exe') $reply
$reply = Run $secret 'run --env MADE_UP=made-up/one -- whoami'
Result 'another program does not get it' ($code -eq 1 -and $reply -match 'can be used only by') $reply
Ask 'that one does' '127.0.0.1' 'run --env MADE_UP=made-up/one -- ping -n 1 127.0.0.1' { Types }
. Start-Site
$null = Ask 'a website is registered' '' "protect made-up/site $url/" { Types }
$reply = Run $secret 'info made-up/site'
Result 'a website is registered' ($reply -match [regex]::Escape("CLI policy $url/")) $reply
function Asked([string]$what) { @(Get-Content "$site\site-log" | Where-Object { $_ -eq $what }).Count }
Ask 'the service asks the website' '"GET"' 'broker made-up/site' { Types }
Result 'which was asked once' ((Asked 'GET /') -eq 1) "$(Asked 'GET /')"
$null = Ask 'another one is registered' '' "protect made-up/wrong $url/" { Types }
Ask 'a wrong value is of no use' 'its response was rejected' 'broker made-up/wrong' { Types }
Result 'because the website said so' ((Asked 'GET /') -eq 2) "$(Asked 'GET /')"
$reply = Run $secret 'get made-up/site'
Result 'nobody gets the value for a website' ($code -eq 1 -and $reply -match 'Broker-only entry') $reply

Write-Output '--- An agent'
# Its server is a program below one with the name of an agent. That is all that can be told on Windows.
$project = "$env:PUBLIC\made-up project"
New-Item -ItemType Directory $project | Out-Null
Copy-Item "$env:SystemRoot\System32\cmd.exe" "$project\claude.exe"
Copy-Item "$env:SystemRoot\System32\cmd.exe" "$project\other.exe"
function Start-Agent([string]$name) {
  $start = New-Object Diagnostics.ProcessStartInfo "$project\$name.exe", "/d /s /c `"`"$secret`" mcp`""
  $start.UseShellExecute = $false
  $start.RedirectStandardInput = $start.RedirectStandardOutput = $true
  $start.WorkingDirectory = $project
  $one = [Diagnostics.Process]::Start($start)
  Say $one '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}'
  $null = Hears $one
  Say $one '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  $one
}
function Say($agent, [string]$line) { $agent.StandardInput.WriteLine($line); $agent.StandardInput.Flush() }
function Hears($agent) {
  $line = $agent.StandardOutput.ReadLineAsync()
  if (-not $line.Wait(120000)) { throw 'The server did not answer' }
  $script:heard += "$($line.Result)`n"
  $line.Result
}
function Calls($agent, [string]$tool, [string]$name = '', [string]$more = '') {
  $words = if ($name) { "{`"name`":`"$name`"$more}" } else { '{}' }
  Say $agent "{`"jsonrpc`":`"2.0`",`"id`":2,`"method`":`"tools/call`",`"params`":{`"name`":`"$tool`",`"arguments`":$words}}"
}
Push-Location $project
$reply = Run $secret 'access allow claude made-up/site --broker --minutes 5'
Result 'an agent gets nothing for a while' ($code -eq 1 -and $reply -match 'every use by an agent') $reply
Ask 'an agent may check one credential' 'Allowed' 'access allow claude made-up/site --broker' { Types }
Result 'the screen said who, and that nobody checked it' ($seen -match 'claude \(agent not verified\)' -and $seen -match 'made-up/site') $seen
Set-Content -Encoding ASCII change.json "{`"name`":`"restart`",`"method`":`"POST`",`"url`":`"$url/restart`",`"body`":{`"made`":`"up`"}}"
Ask 'a change can be refused' 'Cancelled' 'access allow claude made-up/site --action change.json' { Person 'question'; $null = Person "click $cancel" }
Result 'after all of it was shown' ($seen -match 'Action: restart' -and $seen -match '"made"') $seen
$agent = Start-Agent 'claude'
Calls $agent 'secret_list'
$reply = Hears $agent
Result 'it sees the name' ($reply -match 'made-up[\\/]+site' -and $reply -notmatch 'made-up[\\/]+(one|wrong)') $reply
Calls $agent 'secret_check' 'made-up/site'
$seen = Person 'question'
$null = Types
$reply = Hears $agent
Result 'a use is approved on the separate screen' ($reply -match 'HTTP 2xx' -and (Asked 'GET /') -eq 3) $reply
Result 'which says what for' ($seen -match 'An agent asks' -and $seen -match 'claude \(agent not verified\)' -and $seen -match 'made-up/site' -and $seen -match 'made-up project') $seen
Calls $agent 'secret_check' 'made-up/one'
$reply = Hears $agent
Result 'nothing else is for it' ($reply -match 'access_denied' -and (Person 'shown') -eq 'Default') $reply
$other = Start-Agent 'other'
Calls $other 'secret_check' 'made-up/site'
$reply = Hears $other
Result 'nor for a program with another name' ($reply -match 'access_denied' -and (Person 'shown') -eq 'Default') $reply
Calls $agent 'secret_check' 'made-up/site'
$seen = Person 'question'
Say $agent '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}'
Until { (Person 'shown') -eq 'Default' } 20
Result 'the question goes when the agent gives up' ($seen -match 'An agent asks') $seen
Calls $agent 'secret_check' 'made-up/site'
$null = Person 'question'
$null = Person "click $cancel"
$reply = Hears $agent
Result 'a refusal' ($reply -match 'access_denied.*separate screen') $reply
Ask 'an agent may make one change' 'Allowed' 'access allow claude made-up/site --action change.json' { Types }
Calls $agent 'secret_act' 'made-up/site' ',"action":"restart"'
$seen = Person 'question'
$before = Asked 'POST /restart'
$null = Types
$reply = Hears $agent
Result 'a change is approved on the separate screen' ($reply -match 'succeeded' -and $before -eq 0 -and (Asked 'POST /restart') -eq 1) $reply
Result 'after it was shown' ($seen -match 'An agent asks' -and $seen -match 'Run restart: POST localhost:\d+/restart using made-up/site for claude \(agent not verified\)') $seen
Result 'no question that was cancelled or refused reached the website' ((Asked 'GET /') -eq 3) "$(Asked 'GET /')"
# The website accepted the value above, so this looks for the right one.
Result 'no agent ever got the value' ($heard -match 'HTTP 2xx' -and -not $heard.Contains($token)) ''
foreach ($one in $agent, $other) { $one.StandardInput.Close(); if (-not $one.WaitForExit(20000)) { Result 'its server ends' $false '' } }
$reply = Run $secret 'agents install claude'
Result 'the guide for agents' ($code -eq 0 -and (Test-Path "$HOME\.claude\skills\secret\SKILL.md")) $reply
Pop-Location
Stop-Site
Ask 'a refusal' 'Cancelled' 'broker made-up/site' { $null = Person 'question'; Person "click $cancel" }
Start-Sleep 61

Write-Output '--- Update, repair and go back'
$reply = Run $secret 'service update'
Result 'an update needs the installer' ($code -eq 1 -and $reply -match 'open the installer') $reply
Remove-Item "$place\bin\record.json", "$place\package\SKILL.md"
$reply = Msi "/fa $msi"
Result 'a repair in the settings of Windows' ($code -eq 0 -and (Running) -eq 3 -and (Test-Path "$place\bin\record.json") -and (Test-Path "$place\package\SKILL.md")) "$reply, $(if ($code) { Reason })"
$reply = Run $secret 'service downgrade'
Result 'there is nothing to go back to' ($code -eq 1 -and $reply -match 'no earlier version') $reply
# The same program, with a record that says something else. So another version answers than expected.
Copy-Item -Recurse "$place\bin" "$place\previous"
Set-Content -Encoding ASCII "$place\previous\record.json" '{"version":"0.0.1"}'
$reply = Run $secret 'service downgrade' 'yes'
Result 'a version that does not work is taken back' ($code -eq 1 -and $reply -match 'Another version answered.*is running again' -and (Running) -eq 3) $reply
$interrupted = 0
foreach ($wait in 0, 50, 150, 400, 800, 1500) {
  $one = Start-Process "$place\package\secret.exe" 'service install' -PassThru -WindowStyle Hidden
  while (-not (Test-Path "$place\changing") -and -not $one.HasExited) { Start-Sleep -Milliseconds 5 }
  Start-Sleep -Milliseconds $wait
  if (-not $one.HasExited) { $one.Kill(); $one.WaitForExit() }
  if (Test-Path "$place\changing") { $interrupted++ }
  $reply = Msi "/fa $msi"
  if ($code -ne 0 -or (Running) -ne 3 -or (Test-Path "$place\changing")) { Result "repaired after $wait ms" $false "$reply, $(Reason)" }
}
Result 'a killed change is repaired by the installer' ($interrupted -gt 2) "$interrupted of 6 in the middle of a change"
$reply = Msi "/i $(Fails-Late $newer)"
Result 'an update that Windows cannot finish is taken back' ($code -eq 1603 -and (Shown) -eq $first -and (In-Use) -eq $first -and (Running) -eq 3) "$reply, shown $(Shown), in use $(In-Use)"
$reply = Run "$place\package\secret.exe" '--version'
Result 'with its files' ($reply -eq "secret $first") $reply
$reply = Msi "/i $newer"
Result 'an update' ($code -eq 0 -and (Shown) -eq $later -and (In-Use) -eq $later -and (Running) -eq 3) "$reply, shown $(Shown), in use $(In-Use), $(if ($code) { Reason })"
$reply = Msi "/i $msi"
Result 'the installer of the earlier version is refused' ($code -eq 1603 -and (In-Use) -eq $later) "$reply, in use $(In-Use)"
Ask 'it finds the credentials' 'made-up/one' 'list' { Types }
$reply = Run $secret 'service downgrade' 'yes'
Result 'going back' ($code -eq 0 -and (In-Use) -eq $first) "$reply, in use $(In-Use)"
Ask 'that one does too' 'made-up/one' 'list' { Types }
$reply = Run $secret 'service downgrade' 'yes'
Result 'and forward again' ($code -eq 0 -and (In-Use) -eq $later) "$reply, in use $(In-Use)"
# The vault is locked now. Whoever presses Tab does not want a question.
$reply = Run $secret '__complete get made-up/'
Result 'completion asks nothing' ($reply -notmatch 'made-up' -and (Person 'shown') -eq 'Default') $reply
Ask 'the credential is still there' 'made-up/one' 'list' { Types }

Write-Output '--- Remove'
$reply = Run $secret 'service uninstall' '2'
Result 'a user is told what to do' ($code -eq 0 -and $reply -match 'You have 3 credentials' -and $reply -match 'Installed apps') $reply
$reply = Msi "/x $newer"
Result 'it is removed, and nothing else stays' ($code -eq 0 -and (Gone)) "$reply, $((Get-ChildItem $place -ErrorAction SilentlyContinue).Name -join ' ') $(if ($code) { Reason })"
Result 'the credentials do' (@(Get-ChildItem "$data\users" -Directory).Count -eq 1) "$((Get-ChildItem "$data\users").Name -join ', ')"
$reply = Msi "/i $newer"
Result 'a new installation' ($code -eq 0) $reply
Ask 'finds them' 'made-up/one' 'list' { Types }
$reply = Installer 'uninstall --delete-credentials' 'no'
Result 'nothing is deleted by mistake' ($code -eq 1 -and $reply -match 'Nothing was changed' -and (Running) -eq 3) $reply
$reply = Installer 'uninstall --delete-credentials' 'delete 3 credentials'
Result 'on request, all is deleted' ($code -eq 0 -and $reply -match 'All credentials were deleted' -and $reply -notmatch 'still in the security chip') $reply
Result 'for ever' (-not (Test-Path $data) -and (Running) -eq 0 -and -not (Test-Path "$place\bin")) "$(Running) services"
$null = Look-At-Its-Start "$place\package\secret.exe" 3
$reply = Msi "/x $newer"
Result 'another program looked at it meanwhile' ((Get-Content "$env:TEMP\looking.txt") -eq 'looks') ''
Result 'then Windows can still remove the rest, also while another program looks at it' ($code -eq 0 -and (Gone)) "$reply, $((Get-ChildItem $place -ErrorAction SilentlyContinue).Name -join ' ')"
"--- Everybody who used a file"
Get-Content $watched | ForEach-Object { $p = $_ -split ' ', 3; foreach ($u in $p[2] -split ',') { "$($p[1]) $($u -replace ':.*')" } } | Group-Object | Sort-Object Count -Descending | ForEach-Object { "    $($_.Count) $($_.Name)" }
"--- Did they keep others from deleting it?"
Get-Content $watched | Select-String 'PROBE' | Select-Object -First 80 | ForEach-Object { "    watch $_" }
"--- Who had package\secret.exe right before it was deleted"
$before = ''; Get-Content $watched | Where-Object { $_ -match ' package.secret\.exe ' } | ForEach-Object { if ($_ -match ' -$') { ($before -split ' ', 3)[2] -replace '\d+' }; $before = $_ } | Group-Object | ForEach-Object { "    $($_.Count) $($_.Name)" }
"--- Anybody unexpected"
Get-Content $watched | Where-Object { ($_ -split ' ', 3)[2] -replace '(secret|secret-screen|msiexec|powershell|cmd|person|nobody|gone)(:\d+)?|[-, ]' } | Select-Object -First 150 | ForEach-Object { "    watch $_" }
$watch.Kill()
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output 'All checks passed.'
