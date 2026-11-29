#!/usr/bin/env python3
"""Modern Tkinter GUI for the Metasploit Framework, talking to msfrpcd
(Metasploit's MessagePack RPC daemon) via the pymetasploit3 library.

Theme: sv-ttk (Sun Valley / Windows 11 Fluent look).

For use only against systems you are authorized to test (labs, CTFs,
your own pentest engagements).

Setup: see SETUP.md. Quick version:
    1. Start msfrpcd (usually inside WSL/Kali):
         msfrpcd -U msf -P <password> -a 127.0.0.1 -p 55553
    2. pip install -r requirements.txt
    3. python msf_gui.py
"""
import queue
import threading
import time
import tkinter as tk
from tkinter import font as tkfont
from tkinter import messagebox, scrolledtext, ttk

import sv_ttk
from pymetasploit3.msfrpc import MsfRpcClient

# RPC "use" calls want the singular type name; module listings live under
# the plural attribute on client.modules. Keep the mapping in one place.
MODULE_TYPES = {
    "exploit": "exploits",
    "auxiliary": "auxiliary",
    "post": "post",
    "payload": "payloads",
    "encoder": "encoders",
    "nop": "nops",
}

# Console-green accent for the "connected" dot and the command preview.
ACCENT = "#4cc2ff"   # sv-ttk dark accent blue
DANGER = "#ff6b6b"   # required-but-missing (paired with text, not color alone)
MUTED = "#9aa0a6"


def filter_modules(names, term):
    """Case-insensitive substring filter, capped so the Listbox stays usable."""
    term = (term or "").lower()
    matches = [n for n in names if term in n.lower()] if term else list(names)
    return matches[:500]


def build_commands(module_type, fullname, runoptions, payload):
    """Build the msfconsole-equivalent command list for the preview pane.

    Shows exactly what the user has set — this is the 'set RHOSTS / set LHOST'
    view they asked for, kept honest against runoptions (no guessing).
    """
    lines = [f"use {module_type}/{fullname}"]
    if module_type == "exploit" and payload:
        lines.append(f"set PAYLOAD {payload}")
    for k, v in sorted(runoptions.items()):
        if v not in (None, ""):
            lines.append(f"set {k} {v}")
    lines.append("exploit" if module_type == "exploit" else "run")
    return lines


class MsfGui(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Metasploit GUI")
        self.geometry("1200x780")
        self.minsize(1000, 640)
        sv_ttk.set_theme("dark")

        self.client = None
        self.console_id = None
        self.console_q = queue.Queue()
        self._cur_module = None

        self.f_title = tkfont.Font(family="Segoe UI", size=16, weight="bold")
        self.f_sub = tkfont.Font(family="Segoe UI", size=10)
        self.f_mono = tkfont.Font(family="Consolas", size=10)

        # Custom styles layered on top of sv-ttk.
        style = ttk.Style()
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Danger.TLabel", foreground=DANGER)
        style.configure("Rank.TLabel", foreground=ACCENT, font=("Segoe UI", 9, "bold"))
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"))

        self._build_connect_tab()

    # ---------- Connect ----------
    def _build_connect_tab(self):
        frm = ttk.Frame(self, padding=40)
        frm.place(relx=0.5, rely=0.5, anchor="center")

        ttk.Label(frm, text="Metasploit", style="Header.TLabel").grid(
            row=0, column=0, columnspan=2
        )
        ttk.Label(frm, text="Connect to msfrpcd", style="Muted.TLabel").grid(
            row=1, column=0, columnspan=2, pady=(0, 20)
        )

        fields = [("Host", "127.0.0.1"), ("Port", "55553"), ("User", "msf"), ("Password", "")]
        self.vars = {}
        for i, (label, default) in enumerate(fields, start=2):
            ttk.Label(frm, text=label).grid(row=i, column=0, sticky="e", padx=(0, 12), pady=6)
            var = tk.StringVar(value=default)
            show = "•" if label == "Password" else None
            e = ttk.Entry(frm, textvariable=var, show=show, width=32)
            e.grid(row=i, column=1, pady=6, ipady=3)
            self.vars[label] = var

        self.ssl_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(frm, text="SSL (msfrpcd default)", variable=self.ssl_var).grid(
            row=6, column=1, sticky="w", pady=(4, 0)
        )

        self.status_lbl = ttk.Label(frm, text="", style="Danger.TLabel", wraplength=320)
        self.status_lbl.grid(row=7, column=0, columnspan=2, pady=12)

        self.connect_btn = ttk.Button(
            frm, text="Connect", style="Accent.TButton", command=self._connect
        )
        self.connect_btn.grid(row=8, column=0, columnspan=2, sticky="ew", ipady=4)
        self.connect_frame = frm
        self.bind("<Return>", lambda e: self._connect())

    def _connect(self):
        self.connect_btn.config(text="Connecting…", state="disabled")
        self.update_idletasks()
        try:
            self.client = MsfRpcClient(
                self.vars["Password"].get(),
                server=self.vars["Host"].get(),
                port=int(self.vars["Port"].get()),
                username=self.vars["User"].get(),
                ssl=self.ssl_var.get(),
            )
            self.version = self.client.core.version
        except Exception as e:
            self.status_lbl.config(text=f"Connection failed: {e}")
            self.connect_btn.config(text="Connect", state="normal")
            return
        self.unbind("<Return>")
        self.connect_frame.destroy()
        self._build_main_ui()

    # ---------- Main UI ----------
    def _build_main_ui(self):
        bar = ttk.Frame(self, padding=(14, 10))
        bar.pack(fill="x")
        ttk.Label(bar, text="Metasploit", font=("Segoe UI", 13, "bold")).pack(side="left")
        host = f"{self.vars['Host'].get()}:{self.vars['Port'].get()}"
        ver = self.version.get("version", "")
        dot = tk.Canvas(bar, width=10, height=10, highlightthickness=0, bg=self["bg"])
        dot.create_oval(1, 1, 9, 9, fill="#2ecc71", outline="")
        ttk.Label(bar, text=f"  Framework {ver}", style="Muted.TLabel").pack(side="right")
        ttk.Label(bar, text=f"Connected  {host}", style="Muted.TLabel").pack(side="right")
        dot.pack(side="right", padx=(0, 2))

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self._build_modules_tab()
        self._build_console_tab()
        self._build_sessions_tab()
        self._build_jobs_tab()
        self.after(200, self._poll_console)
        self.after(1000, self._refresh_sessions)
        self.after(1000, self._refresh_jobs)

    # ---------- Modules tab ----------
    def _build_modules_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Modules  ")

        paned = ttk.PanedWindow(tab, orient="horizontal")
        paned.pack(fill="both", expand=True)

        # ----- Left: browser -----
        left = ttk.Frame(paned, padding=(0, 0, 10, 0))
        paned.add(left, weight=0)

        row = ttk.Frame(left)
        row.pack(fill="x", pady=(0, 8))
        self.mod_type = tk.StringVar(value="exploit")
        type_cb = ttk.Combobox(
            row, textvariable=self.mod_type, values=list(MODULE_TYPES),
            width=11, state="readonly",
        )
        type_cb.pack(side="left")
        type_cb.bind("<<ComboboxSelected>>", lambda e: self._list_modules())

        self.mod_search = tk.StringVar()
        se = ttk.Entry(row, textvariable=self.mod_search)
        se.pack(side="left", fill="x", expand=True, padx=(8, 0))
        se.bind("<Return>", lambda e: self._list_modules())
        se.bind("<KeyRelease>", self._debounced_search)

        listwrap = ttk.Frame(left)
        listwrap.pack(fill="both", expand=True)
        self.mod_list = tk.Listbox(
            listwrap, width=42, activestyle="none", borderwidth=0,
            highlightthickness=0, font=self.f_sub,
        )
        self.mod_list.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(listwrap, command=self.mod_list.yview)
        sb.pack(side="right", fill="y")
        self.mod_list.config(yscrollcommand=sb.set)
        self.mod_list.bind("<<ListboxSelect>>", self._on_module_select)

        self.mod_count = ttk.Label(left, text="", style="Muted.TLabel")
        self.mod_count.pack(anchor="w", pady=(6, 0))

        # ----- Right: detail -----
        right = ttk.Frame(paned, padding=(10, 0, 0, 0))
        paned.add(right, weight=1)

        self.mod_name = ttk.Label(right, text="Select a module", style="Header.TLabel")
        self.mod_name.pack(anchor="w")
        self.mod_rank = ttk.Label(right, text="", style="Rank.TLabel")
        self.mod_rank.pack(anchor="w")
        self.mod_desc = ttk.Label(right, text="", style="Muted.TLabel", wraplength=640, justify="left")
        self.mod_desc.pack(anchor="w", pady=(4, 10), fill="x")

        ttk.Label(right, text="OPTIONS", style="Muted.TLabel").pack(anchor="w")
        opt_wrap = ttk.Frame(right)
        opt_wrap.pack(fill="both", expand=True, pady=(2, 6))
        self.opt_tree = ttk.Treeview(
            opt_wrap, columns=("name", "value", "req", "desc"),
            show="headings", selectmode="browse",
        )
        for col, txt, w, anchor in (
            ("name", "Name", 150, "w"),
            ("value", "Setting", 180, "w"),
            ("req", "Required", 85, "w"),
            ("desc", "Description", 320, "w"),
        ):
            self.opt_tree.heading(col, text=txt)
            self.opt_tree.column(col, width=w, anchor=anchor, stretch=(col == "desc"))
        self.opt_tree.tag_configure("missing", foreground=DANGER)
        self.opt_tree.pack(side="left", fill="both", expand=True)
        osb = ttk.Scrollbar(opt_wrap, command=self.opt_tree.yview)
        osb.pack(side="right", fill="y")
        self.opt_tree.config(yscrollcommand=osb.set)
        self.opt_tree.bind("<Double-1>", self._edit_option)

        self.adv_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            right, text="Show advanced options", variable=self.adv_var,
            command=self._refresh_options,
        ).pack(anchor="w")

        # Payload row (exploit only)
        self.payload_row = ttk.Frame(right)
        ttk.Label(self.payload_row, text="Payload").pack(side="left")
        self.payload_var = tk.StringVar()
        self.payload_cb = ttk.Combobox(self.payload_row, textvariable=self.payload_var)
        self.payload_cb.pack(side="left", fill="x", expand=True, padx=(8, 0))
        self.payload_cb.bind("<<ComboboxSelected>>", lambda e: self._update_preview())
        self.payload_cb.bind("<KeyRelease>", lambda e: self._update_preview())

        # Command preview
        ttk.Label(right, text="COMMANDS", style="Muted.TLabel").pack(anchor="w", pady=(8, 0))
        self.cmd_preview = tk.Text(
            right, height=5, font=self.f_mono, borderwidth=0,
            highlightthickness=0, padx=10, pady=8, state="disabled",
        )
        self.cmd_preview.pack(fill="x", pady=(2, 8))

        runrow = ttk.Frame(right)
        runrow.pack(fill="x")
        self.run_btn = ttk.Button(
            runrow, text="▶  Run", style="Accent.TButton",
            command=self._run_module, state="disabled",
        )
        self.run_btn.pack(side="left", ipady=3, ipadx=8)
        self.missing_lbl = ttk.Label(runrow, text="", style="Danger.TLabel")
        self.missing_lbl.pack(side="left", padx=12)

        self._search_job = None
        self._list_modules()

    def _debounced_search(self, event):
        if event.keysym in ("Return", "Up", "Down"):
            return
        if self._search_job:
            self.after_cancel(self._search_job)
        self._search_job = self.after(250, self._list_modules)

    def _list_modules(self):
        mtype = self.mod_type.get()
        try:
            names = getattr(self.client.modules, MODULE_TYPES[mtype])
        except Exception as e:
            messagebox.showerror("Error listing modules", str(e))
            return
        shown = filter_modules(names, self.mod_search.get())
        self.mod_list.delete(0, "end")
        for n in shown:
            self.mod_list.insert("end", n)
        extra = " (showing first 500)" if len(shown) == 500 else ""
        self.mod_count.config(text=f"{len(shown)} of {len(names)} modules{extra}")

    def _on_module_select(self, event):
        sel = self.mod_list.curselection()
        if not sel:
            return
        name = self.mod_list.get(sel[0])
        mtype = self.mod_type.get()
        try:
            mod = self.client.modules.use(mtype, name)
        except Exception as e:
            messagebox.showerror("Error loading module", str(e))
            return
        self._cur_module = mod
        self.mod_name.config(text=name)
        rank = getattr(mod, "rank", "")
        self.mod_rank.config(text=f"{mtype.upper()}   •   rank: {rank}" if rank else mtype.upper())
        self.mod_desc.config(text=" ".join((mod.description or "").split()))

        # Payload picker only for exploits
        if mtype == "exploit":
            self.payload_row.pack(fill="x", pady=(2, 0))
            try:
                payloads = mod.payloads
            except Exception:
                payloads = []
            self.payload_cb.config(values=payloads)
            self.payload_var.set("")
        else:
            self.payload_row.pack_forget()
            self.payload_var.set("")

        self.run_btn.config(state="normal")
        self._refresh_options()

    def _refresh_options(self):
        mod = self._cur_module
        if mod is None:
            return
        self.opt_tree.delete(*self.opt_tree.get_children())
        missing = set(mod.missing_required)
        for opt in mod.options:
            info = mod.optioninfo(opt)
            if info.get("advanced") and not self.adv_var.get():
                continue
            val = mod[opt]
            if val is None:
                val = info.get("default", "")
            required = info.get("required", False)
            is_missing = opt in missing
            req_txt = ("● required" if is_missing else "required") if required else ""
            desc = " ".join((info.get("desc") or "").split())
            tags = ("missing",) if is_missing else ()
            self.opt_tree.insert(
                "", "end", iid=opt,
                values=(opt, "" if val is None else val, req_txt, desc),
                tags=tags,
            )
        self._update_missing_label()
        self._update_preview()

    def _update_missing_label(self):
        missing = self._cur_module.missing_required if self._cur_module else []
        if missing:
            self.missing_lbl.config(text="Missing required:  " + ", ".join(missing))
        else:
            self.missing_lbl.config(text="")

    def _update_preview(self):
        mod = self._cur_module
        if mod is None:
            return
        lines = build_commands(
            self.mod_type.get(), mod.fullname, dict(mod.runoptions), self.payload_var.get().strip()
        )
        self.cmd_preview.config(state="normal")
        self.cmd_preview.delete("1.0", "end")
        self.cmd_preview.insert("1.0", "\n".join(lines))
        self.cmd_preview.config(state="disabled")

    def _edit_option(self, event):
        if self.opt_tree.identify_row(event.y) == "":
            return
        item = self.opt_tree.identify_row(event.y)
        col = self.opt_tree.identify_column(event.x)
        if col != "#2" or self._cur_module is None:  # only the Setting column
            return
        x, y, w, h = self.opt_tree.bbox(item, "#2")
        cur = self._cur_module[item]
        var = tk.StringVar(value="" if cur is None else str(cur))
        entry = ttk.Entry(self.opt_tree, textvariable=var)
        entry.place(x=x, y=y, width=w, height=h)
        entry.focus()
        entry.select_range(0, "end")

        def commit(event=None):
            val = var.get().strip()
            try:
                if val == "":
                    self._cur_module.runoptions.pop(item, None)
                else:
                    self._cur_module[item] = val
            except Exception as e:
                messagebox.showerror("Invalid value", str(e))
            entry.destroy()
            self._refresh_options()

        entry.bind("<Return>", commit)
        entry.bind("<Escape>", lambda e: entry.destroy())
        entry.bind("<FocusOut>", commit)

    def _run_module(self):
        mod = self._cur_module
        if mod is None:
            return
        missing = mod.missing_required
        if missing:
            if not messagebox.askyesno(
                "Required options missing",
                "These required options are not set:\n\n"
                + ", ".join(missing)
                + "\n\nRun anyway?",
            ):
                return
        mtype = self.mod_type.get()
        try:
            if mtype == "exploit" and self.payload_var.get().strip():
                payload = self.client.modules.use("payload", self.payload_var.get().strip())
                result = mod.execute(payload=payload)
            else:
                result = mod.execute()
        except Exception as e:
            messagebox.showerror(
                "Run failed",
                f"{e}\n\nFallback: use the Console tab and paste the COMMANDS block.",
            )
            return
        jid = result.get("job_id") if isinstance(result, dict) else result
        messagebox.showinfo("Started", f"Module launched.\nJob: {jid}")
        self._refresh_jobs()
        self.nb.select(3)  # jump to Jobs

    # ---------- Console tab ----------
    def _build_console_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Console  ")
        self.console_out = scrolledtext.ScrolledText(
            tab, state="disabled", bg="#0c0c0c", fg="#d4d4d4",
            insertbackground="#d4d4d4", font=self.f_mono, borderwidth=0,
            highlightthickness=0, padx=10, pady=8,
        )
        self.console_out.pack(fill="both", expand=True)
        row = ttk.Frame(tab)
        row.pack(fill="x", pady=(8, 0))
        ttk.Label(row, text="msf6 >", font=self.f_mono).pack(side="left", padx=(0, 6))
        self.console_entry = ttk.Entry(row, font=self.f_mono)
        self.console_entry.pack(side="left", fill="x", expand=True)
        self.console_entry.bind("<Return>", self._send_console_cmd)
        ttk.Button(row, text="Send", command=self._send_console_cmd).pack(side="left", padx=(8, 0))

        c = self.client.consoles.console()
        self.console_id = c.cid
        threading.Thread(target=self._console_reader, daemon=True).start()

    def _console_reader(self):
        while True:
            try:
                data = self.client.consoles.console(self.console_id).read()
                text = data.get("data", "")
                if text:
                    self.console_q.put(text)
            except Exception:
                return
            time.sleep(0.4)

    def _poll_console(self):
        while not self.console_q.empty():
            text = self.console_q.get_nowait()
            self.console_out.configure(state="normal")
            self.console_out.insert("end", text)
            self.console_out.see("end")
            self.console_out.configure(state="disabled")
        self.after(200, self._poll_console)

    def _send_console_cmd(self, event=None):
        cmd = self.console_entry.get()
        if not cmd:
            return
        self.console_out.configure(state="normal")
        self.console_out.insert("end", f"\n\033msf6 > {cmd}\n")
        self.console_out.configure(state="disabled")
        self.console_entry.delete(0, "end")
        self.client.consoles.console(self.console_id).write(cmd + "\n")

    # ---------- Sessions tab ----------
    def _build_sessions_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Sessions  ")
        self.sess_tree = ttk.Treeview(
            tab, columns=("id", "type", "info", "tunnel"), show="headings"
        )
        for col, txt, w in (
            ("id", "ID", 50), ("type", "Type", 110),
            ("info", "Info", 460), ("tunnel", "Tunnel", 200),
        ):
            self.sess_tree.heading(col, text=txt)
            self.sess_tree.column(col, width=w)
        self.sess_tree.pack(fill="both", expand=True)
        self.sess_tree.bind("<Double-1>", self._interact_session)
        self.sess_empty = ttk.Label(
            tab, text="No active sessions yet. Double-click a session to interact.",
            style="Muted.TLabel",
        )
        self.sess_empty.pack(pady=8)
        btns = ttk.Frame(tab)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(
            btns, text="▶  Interact", style="Accent.TButton",
            command=self._interact_session,
        ).pack(side="left", ipadx=4)
        ttk.Button(btns, text="Refresh", command=self._refresh_sessions).pack(side="left", padx=8)
        ttk.Button(btns, text="Kill session", command=self._kill_session).pack(side="left")

    def _refresh_sessions(self):
        try:
            sessions = self.client.sessions.list
            self.sess_tree.delete(*self.sess_tree.get_children())
            for sid, info in sessions.items():
                self.sess_tree.insert(
                    "", "end", iid=sid,
                    values=(sid, info.get("type"), info.get("info"), info.get("tunnel_peer")),
                )
            self.sess_empty.pack_forget() if sessions else self.sess_empty.pack(pady=8)
        except Exception:
            pass
        self.after(3000, self._refresh_sessions)

    def _kill_session(self):
        sel = self.sess_tree.focus()
        if not sel:
            return
        try:
            self.client.sessions.session(sel).stop()
        except Exception as e:
            messagebox.showerror("Error", str(e))
        self._refresh_sessions()

    def _interact_session(self, event=None):
        sel = self.sess_tree.focus()
        if not sel:
            return
        self._open_session_window(sel, self.sess_tree.item(sel, "values"))

    def _open_session_window(self, sid, info):
        """Armitage-style live interaction window. Works for both meterpreter
        and shell sessions (both expose .write/.read), same pattern as the
        Console tab: a reader thread feeds a queue, the UI thread drains it."""
        try:
            sess = self.client.sessions.session(sid)
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return
        stype = info[1] if len(info) > 1 else ""
        target = info[2] if len(info) > 2 else ""
        prompt = "meterpreter >" if stype == "meterpreter" else "shell >"

        win = tk.Toplevel(self)
        win.title(f"Session {sid}  •  {stype}  •  {target}")
        win.geometry("880x560")
        out = scrolledtext.ScrolledText(
            win, state="disabled", bg="#0c0c0c", fg="#8fd98f",
            insertbackground="#8fd98f", font=self.f_mono, borderwidth=0,
            highlightthickness=0, padx=10, pady=8,
        )
        out.pack(fill="both", expand=True, padx=8, pady=8)
        row = ttk.Frame(win)
        row.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Label(row, text=prompt, font=self.f_mono).pack(side="left", padx=(0, 6))
        entry = ttk.Entry(row, font=self.f_mono)
        entry.pack(side="left", fill="x", expand=True)
        entry.focus()

        q = queue.Queue()
        stop = threading.Event()

        def reader():
            while not stop.is_set():
                try:
                    data = sess.read()
                    if data:
                        q.put(data)
                except Exception as e:
                    q.put(f"\n[session closed: {e}]\n")
                    return
                time.sleep(0.4)

        def poll():
            if stop.is_set():
                return
            while not q.empty():
                out.configure(state="normal")
                out.insert("end", q.get_nowait())
                out.see("end")
                out.configure(state="disabled")
            win.after(200, poll)

        def send(event=None):
            cmd = entry.get()
            if not cmd:
                return
            entry.delete(0, "end")
            out.configure(state="normal")
            out.insert("end", f"\n{prompt} {cmd}\n")
            out.see("end")
            out.configure(state="disabled")
            try:
                sess.write(cmd)
            except Exception as e:
                messagebox.showerror("Write failed", str(e))

        def on_close():
            stop.set()
            win.destroy()

        entry.bind("<Return>", send)
        ttk.Button(row, text="Send", command=send).pack(side="left", padx=(8, 0))
        win.protocol("WM_DELETE_WINDOW", on_close)
        threading.Thread(target=reader, daemon=True).start()
        win.after(200, poll)

    # ---------- Jobs tab ----------
    def _build_jobs_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Jobs  ")
        self.job_tree = ttk.Treeview(tab, columns=("id", "name"), show="headings")
        self.job_tree.heading("id", text="ID")
        self.job_tree.heading("name", text="Job")
        self.job_tree.column("id", width=50)
        self.job_tree.column("name", width=620)
        self.job_tree.pack(fill="both", expand=True)
        self.job_empty = ttk.Label(tab, text="No background jobs.", style="Muted.TLabel")
        self.job_empty.pack(pady=8)
        btns = ttk.Frame(tab)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Refresh", command=self._refresh_jobs).pack(side="left")
        ttk.Button(btns, text="Kill job", command=self._kill_job).pack(side="left", padx=8)

    def _refresh_jobs(self):
        try:
            jobs = self.client.jobs.list
            self.job_tree.delete(*self.job_tree.get_children())
            for jid, name in jobs.items():
                self.job_tree.insert("", "end", iid=jid, values=(jid, name))
            self.job_empty.pack_forget() if jobs else self.job_empty.pack(pady=8)
        except Exception:
            pass
        self.after(3000, self._refresh_jobs)

    def _kill_job(self):
        sel = self.job_tree.focus()
        if not sel:
            return
        try:
            self.client.jobs.stop(sel)
        except Exception as e:
            messagebox.showerror("Error", str(e))
        self._refresh_jobs()


if __name__ == "__main__":
    MsfGui().mainloop()
