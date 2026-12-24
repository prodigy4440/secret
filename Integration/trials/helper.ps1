param([string]$Program)
$folder = 'C:\SecretTrial'; $web = 'SecretWeb'
New-Item -ItemType Directory $folder | Out-Null
Copy-Item $Program "$folder\helper.exe"
New-Item -ItemType Directory "$folder\low" | Out-Null
& icacls.exe "$folder\low" /grant '*S-1-5-80-483946638-122068358-3381359883-3229547645-3011031164:(OI)(CI)F' '*S-1-5-33:(OI)(CI)F' /setintegritylevel '(OI)(CI)L'
$openssl = "$env:ProgramFiles\Git\usr\bin\openssl.exe"
Set-Location $folder
Set-Content -Encoding ASCII ca.cnf "[ca]`ndefault_ca=d`n[d]`ndatabase=C:/SecretTrial/index.txt`ndefault_md=sha256`n[req]`ndistinguished_name=n`n[n]`n"
New-Item index.txt | Out-Null
cmd /c "`"$openssl`" req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout own.key -out own.crt 2>nul"
cmd /c "`"$openssl`" req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=SecretCheck -keyout ca.key -out ca.crt 2>nul"
cmd /c "`"$openssl`" req -x509 -CA ca.crt -CAkey ca.key -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -addext crlDistributionPoints=URI:http://127.0.0.1:8089/ca.crl -keyout site.key -out site.crt 2>&1"
cmd /c "`"$openssl`" ca -config ca.cnf -gencrl -crldays 1 -keyfile ca.key -cert ca.crt -out ca.pem 2>&1"
cmd /c "`"$openssl`" crl -in ca.pem -outform DER -out ca.crl 2>&1"
Get-ChildItem
Import-Certificate own.crt -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Import-Certificate ca.crt -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$here = "$PSScriptRoot\..\linux\website.py"
Start-Process python "-m http.server 8089 --bind 127.0.0.1 --directory $folder" -NoNewWindow -RedirectStandardError "$folder\crl-log" -RedirectStandardOutput "$folder\o1"
Start-Process python "-c `"import runpy,sys,http.server as h; o=h.ThreadingHTTPServer.__init__; h.ThreadingHTTPServer.__init__=lambda s,a,k: o(s,(a[0],8443),k); sys.argv=['x','own.crt','own.key']; runpy.run_path(r'$here')`"" -NoNewWindow -RedirectStandardError "$folder\e2" -RedirectStandardOutput "$folder\o2"
Start-Process python "-c `"import runpy,sys,http.server as h; o=h.ThreadingHTTPServer.__init__; h.ThreadingHTTPServer.__init__=lambda s,a,k: o(s,(a[0],8444),k); sys.argv=['x','site.crt','site.key']; runpy.run_path(r'$here')`"" -NoNewWindow -RedirectStandardError "$folder\e3" -RedirectStandardOutput "$folder\o3"
Start-Sleep 4
Get-Content o2, o3, e2, e3
New-Service $web -StartupType Manual -BinaryPathName "$folder\helper.exe" | Out-Null
& sc.exe config $web obj= "NT SERVICE\$web"
& sc.exe sidtype $web restricted
& sc.exe privs $web SeChangeNotifyPrivilege
& icacls.exe $folder /grant '*S-1-5-80-483946638-122068358-3381359883-3229547645-3011031164:(OI)(CI)M' | Out-Null
& sc.exe start $web
foreach ($i in 1..400) { if ((Get-Content "$folder\log.txt" -ErrorAction SilentlyContinue) -match 'done') { break }; Start-Sleep 1 }
Get-Content "$folder\log.txt"
Get-WinEvent -MaxEvents 5 -FilterHashtable @{ LogName = 'Application'; Level = 2 } -ErrorAction SilentlyContinue | ForEach-Object { $_.Message }

foreach ($i in 1..40) {
  $file = "$folder\low\$i.txt"
  if (Test-Path $file) { $seen = Get-Content $file | Select-String 'curl: \(|^< HTTP|0x8|schannel: .*fail'; "$i " + ($seen -join ' / ') }
}
Get-Content "$folder\crl-log"
& curl.exe --version
