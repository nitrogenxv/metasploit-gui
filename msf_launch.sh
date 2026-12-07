#!/bin/bash
# Start the Metasploit DB + RPC daemon for the GUI client. Idempotent:
# safe to run every launch. The RPC password is read at runtime from the
# Windows-side file (not embedded here).
msfdb start >/dev/null 2>&1
if ! pgrep -f msfrpcd >/dev/null 2>&1; then
  PW="$(tr -d '\r\n' < /mnt/c/Users/laits/.msf_rpc_pw.txt)"
  nohup msfrpcd -U msf -P "$PW" -a 127.0.0.1 -p 55553 >/tmp/msfrpcd.log 2>&1 &
  disown
fi
