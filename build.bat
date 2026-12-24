@echo off
setlocal
set CSC=C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo csc.exe introuvable : %CSC%
  exit /b 1
)
"%CSC%" /target:winexe /platform:x86 /optimize+ /out:"%~dp0SCCTFirstTry.exe" ^
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:Microsoft.CSharp.dll ^
  /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll /r:System.ServiceProcess.dll ^
  "%~dp0SCCTFirstTryClient.cs"
if errorlevel 1 exit /b 1
echo Compilation reussie : %~dp0SCCTFirstTry.exe
