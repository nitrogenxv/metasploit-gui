# Bug log — Metasploit GUI

Found while testing against Metasploitable (192.168.26.140), exploit/multi/samba/usermap_script.
Not fixed yet — logging only.

## 1. Command preview duplicates "exploit/"

- Where: `build_commands()` in [msf_gui.py:320](msf_gui.py#L320)
  `lines = [f"use {module_type}/{fullname}"]`
- Repro: load any exploit module -> COMMANDS box shows
  `use exploit/exploit/multi/samba/usermap_script` instead of
  `use exploit/multi/samba/usermap_script`.
- Cause: `mod.fullname` (pymetasploit3) already returns the type-prefixed
  full path (`exploit/multi/...`), so prepending `module_type` again
  duplicates it.
- Impact: cosmetic only — the preview text is wrong, but `_run_module()`
  doesn't use this string to actually execute, so Run itself isn't affected.
- Suggested fix: `f"use {fullname}"` (drop the `module_type/` prefix), or
  strip `fullname` back to the bare name and keep the current format —
  pick one, don't do both.

## 2. Selecting a payload never surfaces its options (LHOST/LPORT missing)

- Where: payload combobox binding, [msf_gui.py:691-692](msf_gui.py#L691);
  options table population, `_refresh_options()` [msf_gui.py:802-825](msf_gui.py#L802).
- Repro: load an exploit, pick a reverse payload (e.g. `cmd/unix/reverse`)
  in the Payload row -> Options table stays unchanged, no LHOST/LPORT rows
  appear anywhere to edit.
- Cause: `_refresh_options()` only reads `self._cur_module.options` (the
  exploit module's own options). The payload combobox's
  `<<ComboboxSelected>>` handler only calls `_update_preview()`, never
  `_refresh_options()`, and even if it did, nothing currently merges the
  payload module's own options (`client.modules.use("payload", name).options`)
  into the displayed tree.
- Impact: real — for any payload that needs LHOST/LPORT (or RHOST for
  bind shells needing explicit host), there is currently no way to set
  them from the GUI before clicking Run. `_run_module()` calls
  `mod.execute(payload=payload)` without ever setting payload options, so
  Run will likely fail or hang waiting on an unset LHOST.
- Suggested fix: when the payload combobox changes (and when a module is
  first loaded with a payload already selected), fetch
  `client.modules.use("payload", payload_name)`, merge its `.options`
  (keyed separately so edits write to the payload object, not the exploit
  object) into the opt_tree display, and apply any set payload options in
  `_run_module()` before calling `execute()`.

## Confirmed working (not a bug): vsftpd_234_backdoor

- `exploit/unix/ftp/vsftpd_234_backdoor` default payload in this Metasploit
  version is `cmd/linux/http/x86/meterpreter_reverse_tcp` (needs LHOST) —
  hits bug #2 above if left on default.
- `cmd/unix/interact` does NOT exist/is not compatible with this module's
  target in this framework version — GUI correctly rejects it
  ("Invalid payload ... for given target (0)"). Earlier chat guidance
  suggesting it was wrong.
- Working payload, confirmed via both raw msfconsole and the GUI's own
  Run button: **`cmd/unix/bind_netcat`** (no LHOST needed, got root shell
  both times). Use this as the known-good manual payload choice for this
  module until bug #2 is fixed.

## TODO / feature requests

- **Jobs tab: history + status, not just live list.** Implemented
  (Workstream C): the Jobs tab now has a "History" `Treeview` below the
  live job list, fed by the same 3s poll in `_refresh_jobs()` (no second
  poller). A new job appearing since the last tick gets a "running" row
  with a start timestamp; a job that disappears gets its row updated with
  an end timestamp and an outcome via the new pure helper `diff_jobs()`.
  When a job disappears while the user is on another tab, the Jobs tab
  label gets a "●" indicator, cleared by `_on_tab_changed` the next time
  the user actually opens that tab.
  - In-memory only — no persistence across restarts (`_prev_jobs`,
    `_prev_sessions`, `_hist_row` reset when the app restarts).
  - Outcome is only "ended" or "session opened", a same-tick heuristic:
    msfrpcd's API has no way to attribute a specific session to the
    specific job that spawned it, so "session opened" only means *some*
    session appeared the same tick a job vanished, not that this job
    opened it. A real job→session mapping would need msfrpcd itself to
    expose that link.

## 3. Listener tab AND Payload-generator tab both default LHOST to the wrong NIC

- Where: `local_ip()` [msf_gui.py:295-304](msf_gui.py#L295), used for
  `self.gen_lhost` default ([msf_gui.py:1681](msf_gui.py#L1681)) and the
  Listener tab's LHOST default.
- Repro on this machine: host has 4 NICs (home LAN 192.168.1.51, VMnet1
  192.168.174.1, VMnet8 192.168.26.1, WSL vEthernet 172.19.16.1).
  `local_ip()` opens a UDP socket to 8.8.8.8 to find "the" local IP, which
  resolves via the default gateway (home LAN), so it always returns
  192.168.1.51 — never the VMnet8 address (192.168.26.1) that can
  actually reach a local VMware-hosted lab target like 192.168.26.140.
- Impact: real, and easy to miss — both tabs look correctly filled in,
  but a reverse payload/listener using the auto-filled LHOST will never
  receive a callback from a VM on an isolated/NAT network; it just looks
  like the exploit silently failed.
- Suggested fix: no generic fix possible (can't guess which adapter is
  "the lab one"), but could at least list all local IPv4 addresses in the
  LHOST field as a dropdown/picker instead of a single guessed default,
  or show a hint next to LHOST ("also seen on this host: ...").

## 4. Console tab: async exploit output is sometimes never displayed

- Repro: `use exploit/multi/samba/usermap_script`, set RHOSTS/LHOST/LPORT,
  `set DisablePayloadHandler true`, `exploit` — ran 3 times in the GUI
  Console tab, waited 10-20s each time, got **zero** output (not even the
  command echo's response). Verified independently via raw `msfconsole`
  with the identical module/options that the framework DOES print
  `[*] Started reverse TCP handler...` / `[*] Exploit completed, but no
  session was created.` for this exact case — so the messages exist, the
  GUI's console just never surfaces them.
- Where: `_console_reader()` / `_poll_console()`
  [msf_gui.py:1563-1581](msf_gui.py#L1563) — reads `console(id).read()`
  on a 0.4s loop and queues text; should eventually catch delayed output,
  but didn't in this repro.
- Impact: real — makes the Console tab look hung/broken for any
  long-running or backgrounded module command, with no visual difference
  between "still running" and "silently finished with no session".
- Not yet root-caused; needs a repro with simpler/faster modules to see
  if it's console-id specific, thread-dying-silently, or an msfrpcd
  read() quirk (e.g. only returns new data once per call and something
  upstream is swallowing it).

**Update (Workstream B):** Root-caused one confirmed, confirmable-from-code
bug: `_console_reader`'s loop had `except Exception: return` with no
logging. Any transient RPC hiccup (a read timeout, a brief connection blip)
silently killed the reader thread for good; after that, the Console tab
would never show output again for the rest of the session no matter what
the user ran -- which matches "sometimes shows zero output" (it isn't
per-command random, it's "died once, silently, stays dead"). Checked the
other `.read()`/`.console()` call sites (`_scan_worker`, `_scan_worker_nmap`
is nmap-only so N/A, `_scan_worker_msfdb`): each opens its own console via
`self.client.consoles.console()` and destroys it in a `finally`, using its
own `cid`, never `self.console_id` -- they are already isolated from the
Console tab's reader and are not racing it.

Fixed: `_console_reader` now retries on a read exception (consulting the new
`reader_backoff()` helper for the nap/give-up decision), resets its failure
count on any successful read, and only stops for good after 5 consecutive
failures. Every failure (transient or final) is now pushed to the queue as
an `("err", message)` sentinel that `_poll_console` shows both in the
Console text output and in a new small status label next to the console
entry, instead of going silent with no trace.

Honest caveat: this fixes the silent-thread-death path with confidence --
that part was readable directly from the code. Whether msfrpcd's `read()`
has some additional timing quirk (e.g. only surfacing buffered output on a
later call, under conditions not reproduced here) is NOT confirmed either
way; that needs a live repro against a real msfrpcd/exploit run, which
wasn't available in this pass. Don't treat bug #4 as fully closed, only
as "the one cause we could prove is no longer silent."

## 5. Console tab: fast/automated typing can drop characters

- Repro (automation-only, not yet confirmed with a human typing at
  normal speed): typing `exploit` character-by-character into
  `self.console_entry` sometimes left only `e` in the field. Note:
  `set RHOSTS ...` / `set LHOST ...` (typed via clipboard paste) always
  landed correctly; only literal fast keystroke sequences were lossy.
  Flagging for awareness, not confirmed as a real user-facing bug yet.

**Update (Workstream B):** Checked `self.console_entry`'s actual setup
([msf_gui.py](msf_gui.py), `_build_console_tab`): it's a plain `ttk.Entry`
with no `validate`/`validatecommand` set at all, and its only binding is
`<Return>` -> `_send_console_cmd`. The only other binding that could touch
this widget is the class-level one from `_install_clipboard_keys`
(`bind_class` on `"TEntry"`/`"Entry"`/`"Text"` for `<Control-KeyPress>`),
and that handler's first line checks `event.state & 0x0004` (Control held)
and returns immediately (does nothing, doesn't swallow the event) for any
keystroke without Control held -- so plain character keys are never
touched by it. No validation hook and no non-modifier-gated binding exists
that could drop or alter a keystroke. Conclusion: not reproducible with
human typing, no GUI code issue found -- this is an artifact of
character-by-character automated typing outrunning the Tk event loop, not
a real defect. Left the code untouched per the investigation plan.

## Operational note (not a bug): generated payloads get flagged by Defender

- `Payload` tab generated `linux/x64/meterpreter/reverse_tcp` as `.elf`
  successfully (GUI reported "Saved 250 bytes"), but Windows Defender
  immediately blocked reading the file back ("contains a virus or
  potentially unwanted software") — expected AV behavior for a real
  meterpreter stager saved to a Windows disk, not a GUI bug. If payloads
  need to survive on this host, the save folder needs a Defender
  exclusion, or generate/transfer from the WSL/Kali side instead.
