param([string]$Program)
$folder = 'C:\SecretTrial'; $web = 'SecretWeb'
New-Item -ItemType Directory $folder | Out-Null
Copy-Item $Program "$folder\helper.exe"
New-Service $web -StartupType Manual -BinaryPathName "$folder\helper.exe" | Out-Null
& sc.exe config $web obj= "NT SERVICE\$web"
& sc.exe sidtype $web restricted
& sc.exe privs $web SeChangeNotifyPrivilege
& icacls.exe $folder /grant '*S-1-5-80-483946638-122068358-3381359883-3229547645-3011031164:(OI)(CI)M' | Out-Null
& sc.exe start $web
foreach ($i in 1..200) { if ((Get-Content "$folder\log.txt" -ErrorAction SilentlyContinue) -match 'done') { break }; Start-Sleep 1 }
Get-Content "$folder\log.txt"
Get-WinEvent -MaxEvents 5 -FilterHashtable @{ LogName = 'Application'; Level = 2 } -ErrorAction SilentlyContinue | ForEach-Object { $_.Message }
