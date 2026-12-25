# Lets Swift use the C++ headers 14.44. The newest ones on GitHub's computers with ARM want a newer clang than the
# one of Swift 6.4, which always takes the newest headers. So only those stay that the computers for x64 have too.
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'This changes Visual Studio. Run it only on a disposable computer' }
$all = "$(& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath)\VC\Tools"
(Get-ChildItem "$all\MSVC").Name
if (-not (Test-Path "$all\MSVC\14.44.*\include\setjmp.h")) { throw 'The headers 14.44 are not there' }
# Parts of Swift look here instead.
$default = "$all\..\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt"
"By default: $(Get-Content $default)"
Set-Content -Encoding ASCII $default (Get-ChildItem "$all\MSVC\14.44.*").Name
mkdir "$all\Newer" | Out-Null
Get-ChildItem "$all\MSVC" | Where-Object { [version]$_.Name -ge '14.45' } | Move-Item -Destination "$all\Newer"
