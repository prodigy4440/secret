# Installs both services on a disposable Windows computer, answers their questions on the separate screen as
# the person would, and attacks it as another program of that person. A stand-in takes the place of the
# security key. Programs is the folder with the C programs of Integration/windows-screen.
param([string]$Program, [string]$Screen, [string]$Programs, [string]$Pictures)
$ErrorActionPreference = 'Stop'
$script:unproven = @()
. "$PSScriptRoot\windows-tools.ps1"
if (-not $env:CI) { throw 'This changes the computer. Run it only on a disposable one' }
$small = 'SecretScreen'
$check = "$installed\windows-check.exe"
$key = 108; $hello = 107; $use = 109; $confirm = 110; $cancel = 2
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Request([string]$words = 'read') { Start-One $check $words }
function Setup([string]$change, [string]$user = $me) { Request "setup $user $change" }
# Asks, lets the person do something, and compares the answer.
function Ask([string]$name, [string]$expected, [scriptblock]$person, [string]$words = 'read') {
  $one = Request $words
  $seen = (& $person) -join "`n"
  $reply = Finish $one
  Result $name ($reply -match $expected) $reply
  $script:seen = $seen
}
function Screens { @(Get-Process secret-screen -ErrorAction SilentlyContinue).Count }

Write-Output '--- Install'
Install-Files $Program "$Programs\attack.exe" "$Programs\secret-stand-in.dll"
Copy-Item "$Programs\secret-screen-test.exe" "$installed\secret-screen.exe"
Install-Service 'service software nobody'
& sc.exe create $small binPath= "\`"$installed\secret-screen.exe\`" service" obj= LocalSystem | Write-Output
$rights = 'SeTcbPrivilege/SeAssignPrimaryTokenPrivilege/SeChangeNotifyPrivilege'
& sc.exe privs $small $rights | Write-Output
Install-Person "$Programs\person.exe"
$user = 'secret-other'
$credential = New-User $user
$other = (New-Object Security.Principal.NTAccount($user)).Translate([Security.Principal.SecurityIdentifier]).Value
Key-Does 'works'
Result 'the service starts' (Service-Starts) (Why-Not)
Result 'the person sees the normal desktop' ((Person 'shown') -eq 'Default')

Write-Output '--- The small service'
function Small-Starts {
  & sc.exe start $small | Out-Null
  Until { (Get-Service $small).Status -in 'Running', 'Stopped' } 60
  (Get-Service $small).Status -eq 'Running'
}
function Small-Code { (Get-CimInstance Win32_Service -Filter "Name='$small'").ExitCode }
function Small-Stops {
  & sc.exe stop $small | Out-Null
  Until { (Get-Service $small).Status -eq 'Stopped' } 60
  Until { (Screens) -eq 0 } 20
}
$reply = Finish (Setup 'security-key')
Result 'without it nobody can approve' ($reply -match 'cannot show the question') $reply
$false1 = New-Object IO.Pipes.NamedPipeServerStream($small, 'InOut', 5, 'Byte', 'Asynchronous')
$waiting = $false1.WaitForConnectionAsync()
$reply = Finish (Setup 'security-key')
Result 'the service notices a false one' ($reply -match 'cannot show the question') $reply
$count = 0
try { $count = $false1.ReadAsync((New-Object byte[] 100), 0, 100).Result } catch {}
Result 'and sends nothing to it' ($count -eq 0) "$count bytes"
Result 'it does not start beside a false one' (-not (Small-Starts) -and (Small-Code) -eq 231) "error $(Small-Code)"
$false1.Dispose()
foreach ($wrong in "$rights/SeDebugPrivilege", 'SeTcbPrivilege/SeChangeNotifyPrivilege') {
  & sc.exe privs $small $wrong | Out-Null
  Result "it does not start with $wrong" (-not (Small-Starts) -and (Small-Code) -eq 5) "error $(Small-Code)"
}
& sc.exe privs $small $rights | Out-Null
Result 'it starts' (Small-Starts) "error $(Small-Code)"
Refused 'an administrator cannot talk to it' 'UnauthorizedAccess' {
  $pipe = New-Object IO.Pipes.NamedPipeClientStream('.', $small, [IO.Pipes.PipeAccessRights]0x120083, 'None', 'Identification', 'None')
  $pipe.Connect(3000)
}
Stop-It
Set-Service-Words 'attack-screen'
& sc.exe start $service | Out-Null
try { Until { (Get-Content "$data\log.txt" -Raw -ErrorAction SilentlyContinue) -match 'screen attacked' } 200 } catch {}
$lines = @(Get-Content "$data\log.txt" | Where-Object { $_ -match '^screen .*:' })
$lines | ForEach-Object { "        $_" }
# Only what looks like a user's number is looked for at all.
$right = @($lines | Where-Object { $_ -match $(if ($_ -match '^screen (a group|nobody|nobody is here):') { ': 30$' } else { ': closed$' }) })
Result "it starts nothing for a wrong message" ($lines.Count -eq 12 -and $right.Count -eq 12) "$($right.Count) of $($lines.Count) messages"
Result 'it still runs, alone' ((Get-Service $small).Status -eq 'Running' -and (Screens) -eq 1) "$(Screens) programs"
Until { (Get-Service $service).Status -eq 'Stopped' } 60
$reply = As-Service "present $me"
Result 'it says that the person is here, also while it shows a screen, and shows one at a time' ($reply -eq 'present: true, true, 2 programs') $reply
$reply = As-Service "present $other"
Result 'and that another user is not' ($reply -eq 'present: false, false, 1 programs') $reply
Until { (Screens) -eq 1 } 20
Set-Service-Words 'service software nobody'
Result 'the vault service starts again' (Service-Starts) (Why-Not)

Write-Output '--- Setup'
$reply = Finish (Start-One "$installed\attack.exe" "limited run `"$check`" setup $me security-key")
Result 'a normal program of the same user cannot set anything up' ($reply -match 'Only an administrator') $reply
$reply = Finish (Start-One "$installed\attack.exe" "limited run `"$check`" propose")
Result 'nor propose it in the usual way' ($reply -match 'Only an administrator') $reply
$reply = Finish (Request 'warning')
Result 'this account is an administrator, and is told so' ($reply -match 'is an administrator') $reply
foreach ($mode in @{ synced = 'copied to other devices'; rs256 = 'ES256.*RS256'; cancelled = 'Nobody approved' }.GetEnumerator()) {
  Key-Does $mode.Key
  Ask "a key that is $($mode.Key) is refused" $mode.Value { Person 'question'; Person "click $key" } "setup $me security-key"
}
Key-Does 'works'
Remove-Item "$folder\key-log.txt"
$one = Setup 'security-key'
$first = Person 'question'
Picture 'setup'
$name = [regex]::Escape([Security.Principal.WindowsIdentity]::GetCurrent().Name)
Result 'setup says for whom, and warns' ($first -match "Setup of secret for $name" -and $first -match 'is an administrator' -and $first -match 'weaker than on a Mac') "$first; $name"
$reply = Person 'helper'
Result 'the screen has almost no rights' ($reply -eq 'helper: 1 privileges, administrator 0, job 1') $reply
$reply = Finish (Setup 'passphrase')
Result 'a second setup cannot get between' ($reply -match 'Another setup is still open') $reply
$null = Person "click $key"
$second = Person 'question'
$null = Person "click $key"
$third = Person 'question'
Result 'the new key signs once, and the change is confirmed' ($third -match 'a new security key will approve requests' -and $third -match 'confirm: ') $third
$null = Person "click $confirm"
$reply = Finish $one
Result 'the key is set up' ($reply -eq 'done') $reply
$log1 = Key-Log
Result 'Windows was asked from the normal desktop, for the right name' (
  $log1 -match '^make for local\.secret on Default, verification 3, own window 1, .*sign for local\.secret on Default') $log1
Result 'the person is back at the normal desktop' ((Person 'shown') -eq 'Default')

Write-Output '--- Requests'
$reply = Finish (Request 'add')
Result 'add an entry' ($reply -eq 'done') $reply
Ask 'a request is approved with the key' '^values\(\["made-up"\]\)$' { Person 'question'; Picture 'request'; Person "click $key" }
Result 'the screen showed what is asked for' ($seen -match 'made-up/entry') $seen
Key-Does 'foreign'
Ask 'what the key signed for another program is refused' 'could not be verified' { $null = Person 'question'; Person "click $key" }
Key-Does 'cancelled'
Ask 'a refusal at the key' 'Nobody approved' { $null = Person 'question'; Person "click $key" }
Start-Sleep 61
Key-Does 'works'
Remove-Item "$folder\key-log.txt"
Ask 'a click before anybody can have read it does nothing' 'Cancelled' { Person "early $key"; $null = Person 'question'; Person "click $cancel" }
Result 'and nothing was signed' ($seen -match 'enabled 0' -and -not (Key-Log)) "$seen, $(Key-Log)"
Ask 'Escape cancels' 'Cancelled' { $null = Person 'question'; Person 'press 27' }
Start-Sleep 61
Ask 'whoever switches away cancels it' 'showed another screen' { $null = Person 'question'; Person 'away' }
Key-Does 'waiting'
$one = Request
$null = Person 'question'
$null = Person "click $key"
Until { (Key-Log) -match 'sign' } 20
$one.Kill()
try { Until { (Key-Log) -match 'cancelled 1' } 20 } catch {}
Result "a program that ends takes Windows' own question with it" ((Key-Log) -match 'cancelled 1') (Key-Log)
Until { (Screens) -eq 1 } 20
Key-Does 'works'
Start-Sleep 61
$begun = Get-Date
Ask 'a question ends by itself' 'Nobody answered in time' { $null = Person 'question' }
$time = [int]((Get-Date) - $begun).TotalSeconds
Result 'after a minute' ($time -gt 50 -and $time -lt 80) "$time s"

Write-Output '--- The passphrase'
# Not `$words`, which is something else inside Ask.
$passphrase = 'made-up words for tests'
$one = Setup 'passphrase'
$seen = Person 'question'
Result 'setup asks for a new passphrase' ($seen -match 'Choose a passphrase') $seen
Picture 'passphrase'
Set-Clipboard 'from the clipboard'
$null = Person 'paste 102'
$null = Person 'control-press 86'
$null = Person 'press 45'
$count = Person 'count 102'
Result 'nothing comes from the clipboard' ($count -eq '0') "$count characters"
$null = Person "type $passphrase"
$count = Person 'count 102'
Result 'but from the keyboard' ($count -eq "$($passphrase.Length)") "$count characters"
$null = Person 'press 9'
$null = Person 'type something else'
$null = Person "click $use"
Start-Sleep 1
$seen = Person 'question'
Result 'two different ones are noticed' ($seen -match 'note: They were different') $seen
$null = Person "type $passphrase"
$null = Person 'press 9'
$null = Person "type $passphrase"
$null = Person 'press 13'
$seen = Person 'question'
Result 'the change is confirmed' ($seen -match 'a new passphrase will approve requests') $seen
$null = Person "click $confirm"
$reply = Finish $one
Result 'the passphrase is set up' ($reply -eq 'done') $reply
Ask 'the key is removed' '^done$' { Person 'question'; $null = Person "click $confirm" } "setup $me remove-key"
Ask 'a wrong passphrase is asked for again, and the right one approves' '^values' {
  Person 'question'
  $null = Person 'type something else again'
  $null = Person "click $use"
  Start-Sleep 2
  Person 'question'
  $null = Person "type $passphrase"
  $null = Person 'press 13'
}
Result 'the screen said so' ($seen -match 'note: ') $seen
Ask 'the last way stays' 'only way' { 'nobody is asked' } "setup $me remove-passphrase"

Write-Output '--- Windows Hello'
Ask 'not for another account' 'Another account does this setup' { 'nobody is asked' } "setup $other windows-hello"
Ask 'another user is not here' 'where you are not signed in' { 'nobody is asked' } "setup $other security-key"
Remove-Item "$folder\key-log.txt"
Ask 'for the own one' '^done$' {
  Person 'question'; $null = Person "click $hello"; $null = Person 'question'; $null = Person "click $hello"
  $null = Person 'question'; $null = Person "click $confirm"
} "setup $me windows-hello"
$log1 = Key-Log
Result 'it has to see a face, a finger or the PIN' ($log1 -match 'make for .*verification 1.*sign for .*verification 1') $log1
Ask 'it approves' '^values' { Person 'question'; $null = Person "click $hello" }

Write-Output "--- Windows' own window"
Ask 'back to the key' '^done$' {
  $null = Person 'question'; $null = Person "click $key"; $null = Person 'question'; $null = Person "click $key"
  $null = Person 'question'; $null = Person "click $confirm"
} "setup $me security-key"
Small-Stops
Copy-Item -Force $Screen "$installed\secret-screen.exe"
Result 'the real program starts' (Small-Starts) "error $(Small-Code)"
$one = Request
$null = Person 'question'
$null = Person "click $key"
Start-Sleep 5
$seen = Person 'windows'
$names = $seen -split "`n" | ForEach-Object { if ($_ -match 'window (.*) of process (\d+)') { "$($Matches[1]) of $((Get-Process -Id $Matches[2]).ProcessName)" } }
"        $(($names | Sort-Object -Unique) -join '; ')"
Picture 'windows'
Result 'what is signed is known to the test' ((Person 'signed') -eq 'signed 1') ''
$holding = Start-One "$installed\attack.exe" 'limited hold'
Until { (Get-Content $holding.Output -Raw) -match 'holding' }
$reply = Finish (Start-One "$installed\attack.exe" 'limited search') 120
$reply
Result 'the search finds what a normal program holds' ($reply -match 'found hash in attack.exe') ''
Result 'a program below the level of Windows'' own window finds nothing' ($reply -match 'searched \d+ programs, found 1$') ''
# Here the user is an administrator without UAC, so Windows' own window is above the attacker of the other
# checks. Elsewhere both are at the same level, and this search says what is true there.
#
# This is weaker than on a Mac, and the README, the design and setup say so. The check compares Windows with
# what they say. If it fails, Windows has changed, and the texts must change too.
$reply = Finish (Start-One "$installed\attack.exe" 'search same-level') 400
$reply
$window = 'CredentialUIBroker.exe'
$level = if ($reply -match 'the attacker is the user of this session, administrator \d, integrity (\w+)') { $Matches[1] }
Result 'as documented: Windows'' own window runs as the user, at the level of the user''s programs' (
  $level -and $reply -match "${window}: the user's own, integrity $level(\s|$)") "integrity $level"
Result 'as documented: they can read the hash that is signed there' (
  $reply -match "${window}: can be read" -and $reply -match "found hash in $window") ''
# Windows 11 also has the challenge there in the clear, which Windows Server 2022 does not. So a program of the user
# can see what is being approved, not only its hash. This is a known weakness of Windows' own window, and one more
# reason why Windows Hello and security keys are switched off in secret. It does not concern the passphrase, which
# is typed in our own window on the separate screen. It is required here instead of ignored: if a Windows no longer
# does this, the check fails, and somebody looks again.
$known = @("found hash in $window")
if ([Environment]::OSVersion.Version.Build -ge 22000) {
  $known += "found challenge in $window"
  Result 'as documented, a reason against Windows Hello: on Windows 11 they can read the challenge there too' (
    $reply -match "found challenge in $window") ''
}
$others = @($reply -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^found ' -and $_ -notmatch ' in attack.exe$' -and $_ -notin $known })
Result 'nothing more is found, and nowhere else' ($others.Count -eq 0) ($others -join '; ')
$unverified = 'whether a program of the user can change what is signed in Windows'' own window, and so forge an approval'
Write-Output "UNVERIFIED  $unverified"
$holding.Kill()
Get-Process attack -ErrorAction SilentlyContinue | Stop-Process -Force
# The search takes longer than a question stays on some computers.
if ($one.HasExited) {
  Write-Output 'unsure  the question is still open: it ended before the search'
  $script:unproven += 'whether that question stays open'
} else { $one.Kill() }
try { Until { (Screens) -eq 1 } 20 } catch {}
$seen = Person 'windows'
Result 'it goes away with the program that asked' ((Screens) -eq 1) "$(Screens) programs"
Small-Stops
$one = Request
$reply = Finish $one
Result 'stopping the small service stops nothing else' ($reply -match 'cannot show the question' -and (Get-Service $service).Status -eq 'Running') $reply
$null = Small-Starts
Start-Sleep 61
$one = Request
$null = Person 'question'
Small-Stops
$reply = Finish $one
Start-Sleep 1
$shown = Person 'shown'
Result 'stopping it ends its screen, and the normal desktop comes back' ($reply -match 'Cancelled' -and $shown -eq 'Default') "$reply, $shown"
$null = Small-Starts

Write-Output '--- Attacks from the same session'
function Attack([string]$phase, $one) {
  $null = Finish $one
  foreach ($line in Get-Content $one.Output) {
    $what = if ($line -match '^(ok|FAILED) +(.*) \(') { $Matches[2] }
    if ($phase -eq 'control' -and $line -match '^FAILED' -and $what -in $unreliable) {
      $script:unproven += $what
      $line = $line -replace '^FAILED ', 'unsure '
    } elseif ($line -match '^FAILED') { $script:failures++ }
    elseif ($what -in $script:unproven) { $line = ($line -replace '^ok     ', 'unsure ') + ': proves nothing on this computer' }
    $line
  }
  if (-not (Select-String -Quiet -SimpleMatch 'is the user of this session, administrator 0' $one.Output)) { Result 'the attacker is the same user' $false }
  if ($one.ExitCode -lt 0) { Result 'the attacker did not crash' $false }
}
$unreliable = 'copy the screen', 'copy the display', 'hook the keyboard', 'raw input', 'ask which keys are down'
foreach ($i in 1..5) {
  $covering = Start-Process "$installed\attack.exe" covering -PassThru -Wait
  if ($covering.ExitCode -eq 0) { break }
  Get-Process -Id $covering.ExitCode | Stop-Process -Force
  Start-Sleep 2
}
$null = Person 'color control'
$one = Start-One "$installed\attack.exe" 'limited window control'
try { Until { (Get-Content $one.Output -Raw) -match 'ready' } 60 } catch {}
"        $(Person 'front'), $(Person 'keys')"
Write-Output 'The normal desktop, where the attacks work:'
Attack 'control' $one
"        $(Person 'end-color')"
Start-Sleep 61
$request = Request
$null = Person 'question'
$null = Person 'color'
$one = Start-One "$installed\attack.exe" 'limited window own'
try { Until { (Get-Content $one.Output -Raw) -match 'ready' } 40 } catch {}
"        $(Person 'keys')"
Write-Output 'The separate screen:'
Attack 'own' $one
$reply = Person 'end-color'
Result 'nothing arrived at the window' ($reply -eq 'foreign keys 0, messages 0, close 0') $reply
$reply = Finish $request
Result 'the attack approved nothing' ($reply -notmatch 'values') $reply

Write-Output '--- A locked computer'
# The attack ends with a locked computer, where nobody can be asked.
# Windows says only that it will do so, and a computer in a data centre may not. Then this shows nothing.
try { Until { Get-Process LogonUI -ErrorAction SilentlyContinue } 20 } catch {}
$shown = Person 'shown'
$isLocked = [bool](Get-Process LogonUI -ErrorAction SilentlyContinue) -and $shown -ne 'Default'
"        shown: $shown; LogonUI in sessions: $((Get-Process LogonUI -ErrorAction SilentlyContinue).SessionId -join ', ')"
"        forbidden: $((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).DisableLockWorkstation), $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).DisableLockWorkstation)"
if ($isLocked) {
  $reply = Finish (Request)
  Result 'nobody is asked while the computer is locked' ($reply -match 'locked') $reply
  $reply = As-Service "present $me"
  Result 'and nobody is here' ($reply -eq 'present: false, false, 1 programs') $reply
} else {
  Write-Output 'unsure  nobody is asked while the computer is locked: this computer did not lock'
  $script:unproven += 'a locked computer'
}
Small-Stops
$reply = As-Service "present $me"
Result 'without the small service, nobody knows' ($reply -eq 'present: unknown, unknown, 0 programs') $reply
if ($script:failures) { throw "$($script:failures) checks failed" }
Write-Output "All checks passed. Proves nothing here: $($script:unproven -join ', ')"
# On the page of the run too, so that a green result does not hide it.
Write-Output "::warning title=Not verified on Windows::This run does not show $unverified. Windows Hello, real security keys and security chips are untested."
