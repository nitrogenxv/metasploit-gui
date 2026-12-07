@echo off
title Metasploit GUI launcher
echo Starting Metasploit server in WSL (database + RPC daemon)...
wsl -d Ubuntu -- bash -lc "~/msf_launch.sh"
echo Waiting for RPC on 127.0.0.1:55553 ...
powershell -NoProfile -Command "for($i=0;$i -lt 40;$i++){ if(Test-NetConnection 127.0.0.1 -Port 55553 -InformationLevel Quiet){ exit 0 }; Start-Sleep -Milliseconds 750 }; exit 1"
if errorlevel 1 (
  echo Could not reach the RPC server. Check WSL / msfrpcd.
  pause
  exit /b 1
)
echo Launching GUI...
start "" "%~dp0dist\MetasploitGUI.exe"
