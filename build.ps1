$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force payload | Out-Null
$fx='C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
& "$fx\csc.exe" /codepage:65001 /nologo /target:winexe /platform:x64 /optimize+ /out:payload\Airway.exe /win32icon:Airway-eye.ico /win32manifest:Airway.manifest /resource:eye.png,eye.png /resource:View.xaml,View.xaml /resource:services.json,services.json "/r:$fx\WPF\PresentationFramework.dll" "/r:$fx\WPF\PresentationCore.dll" "/r:$fx\WPF\WindowsBase.dll" /r:System.Xaml.dll /r:System.Web.Extensions.dll /r:System.Web.dll /r:System.Security.dll /r:System.Net.Http.dll Airway.cs Privacy.cs Motion.cs Split.cs Services.cs Sites.cs


if($LASTEXITCODE -ne 0){throw "Compilation failed"}
