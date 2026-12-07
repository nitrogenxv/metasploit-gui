@echo off
title Metasploit GUI (Rust) launcher
set "EXE=%~dp0msf-gui\target\release\msf-gui.exe"
if not exist "%EXE%" (
  echo Release build not found. In the msf-gui folder run:  cargo build --release -p msf-gui
  pause
  exit /b 1
)
echo Starting Metasploit server in WSL (database + RPC daemon)...
wsl -d Ubuntu -- bash -lc "~/msf_launch.sh"
echo Waiting for RPC on 127.0.0.1:55553 ...
powershell -NoProfile -Command "for($i=0;$i -lt 80;$i++){ if(Test-NetConnection 127.0.0.1 -Port 55553 -InformationLevel Quiet -WarningAction SilentlyContinue){ exit 0 }; Start-Sleep -Milliseconds 750 }; exit 1"
if errorlevel 1 (
  echo Could not reach the RPC server. Check WSL / msfrpcd ^(log: /tmp/msfrpcd.log^).
  pause
  exit /b 1
)
rem Prefills the password field. Set only after the WSL step so it never reaches WSL.
if exist "%USERPROFILE%\.msf_rpc_pw.txt" set /p MSF_RPC_PASSWORD=<"%USERPROFILE%\.msf_rpc_pw.txt"
echo Launching GUI...
start "" "%EXE%"
