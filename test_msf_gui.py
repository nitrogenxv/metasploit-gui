"""Self-check for the pure logic in msf_gui.py (no live msfrpcd needed).

Run: python -I test_msf_gui.py
"""
import json
import os
import sys
import time

# python -I (isolated mode) drops the script's own directory from sys.path
# (its -P behavior) on 3.11+, so the sibling import below would fail even
# though msf_gui.py sits right next to this file.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from msf_gui import (
    MODULE_TYPES,
    MsfGui,
    build_commands,
    diff_jobs,
    filter_modules,
    guess_os,
    local_ips,
    parse_hashdump,
    parse_nmap_hosts,
    parse_nmap_xml,
    parse_open_ports,
    parse_open_ports_by_host,
    parse_opt_iid,
    parse_port,
    payload_iid,
    product_terms,
    reader_backoff,
)


def demo():
    names = ["exploit/windows/smb/ms17_010_eternalblue", "exploit/multi/handler", "auxiliary/scanner/smb/smb_version"]

    assert filter_modules(names, "") == names
    assert filter_modules(names, "ETERNAL") == [names[0]]
    assert filter_modules(names, "smb") == [names[0], names[2]]
    assert filter_modules(names, "nope") == []

    # every combobox value must map to a real client.modules attribute name
    assert set(MODULE_TYPES) == {"exploit", "auxiliary", "post", "payload", "encoder", "nop"}

    # command preview: use + set lines (sorted) + payload + run verb
    cmds = build_commands(
        "exploit", "windows/smb/ms17_010_eternalblue",
        {"RHOSTS": "10.0.0.1", "RPORT": 445, "EMPTY": "", "NONE": None},
        "windows/x64/meterpreter/reverse_tcp",
    )
    assert cmds[0] == "use exploit/windows/smb/ms17_010_eternalblue"
    assert cmds[1] == "set PAYLOAD windows/x64/meterpreter/reverse_tcp"
    assert "set RHOSTS 10.0.0.1" in cmds and "set RPORT 445" in cmds
    assert not any("EMPTY" in c or "NONE" in c for c in cmds)  # empty/None skipped
    assert cmds[-1] == "exploit"

    # non-exploit uses 'run' and ignores payload
    aux = build_commands("auxiliary", "scanner/smb/smb_version", {"RHOSTS": "x"}, "ignored")
    assert aux[-1] == "run"
    assert not any("PAYLOAD" in c for c in aux)

    # regression: fullname already carries the type prefix (the real caller's
    # contract) must not double it up into "use exploit/exploit/..."
    assert build_commands("exploit", "exploit/windows/smb/ms17_010_eternalblue", {}, "")[0] \
        == "use exploit/windows/smb/ms17_010_eternalblue"

    # payload option row routing (pure helper, no live client needed)
    assert payload_iid("LHOST") == "payload:LHOST"
    assert parse_opt_iid("RHOSTS") == (False, "RHOSTS")
    assert parse_opt_iid("payload:LHOST") == (True, "LHOST")

    # local_ips(): all distinct, loopback always present as a fallback choice
    ips = local_ips()
    assert isinstance(ips, list) and ips and len(ips) == len(set(ips))
    assert "127.0.0.1" in ips

    # port parsing guards the listener
    assert parse_port("4444") == 4444
    assert parse_port(" 80 ") == 80
    for bad in ("0", "65536", "-1", "abc", ""):
        try:
            parse_port(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"parse_port({bad!r}) should have raised")

    # recon output parsing -> open ports, deduped and sorted
    scan = (
        "[+] 192.168.1.10:        - 192.168.1.10:445 - TCP OPEN\n"
        "[+] 192.168.1.10:        - 192.168.1.10:139 - TCP OPEN\n"
        "[*] 192.168.1.10:        - 192.168.1.10:445 - TCP OPEN\n"  # dup
        "[*] Scanned 1 of 1 hosts (100% complete)\n"
    )
    assert parse_open_ports(scan) == [139, 445]
    assert parse_open_ports("nothing open here") == []

    # nmap -sV XML -> open-port service dicts (real 7.98 output shape)
    nmap_xml = (
        '<?xml version="1.0"?><nmaprun>'
        '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        '<ports>'
        '<port protocol="tcp" portid="445"><state state="open"/>'
        '<service name="microsoft-ds" product="Samba smbd" version="4.6.2"/></port>'
        '<port protocol="tcp" portid="23"><state state="closed"/>'
        '<service name="telnet"/></port>'
        '</ports></host></nmaprun>'
    )
    svcs = parse_nmap_xml(nmap_xml)
    assert len(svcs) == 1, svcs  # closed port dropped
    s = svcs[0]
    assert s["port"] == 445 and s["service"] == "microsoft-ds"
    assert s["product"] == "Samba smbd" and s["version"] == "4.6.2"
    assert parse_nmap_xml("not xml at all") == []

    # product -> distinctive search tokens (drops generic words + versions)
    assert product_terms("Apache httpd 2.4.49") == ["apache"]
    assert product_terms("Samba smbd 4.6.2") == ["samba"]
    assert product_terms("Microsoft IIS httpd") == ["microsoft", "iis"]
    assert product_terms("") == []

    # OS guess from detected services
    assert guess_os([{"service": "microsoft-ds", "product": "Windows Server 2016"}]) == "windows"
    assert guess_os([{"service": "ssh", "product": "OpenSSH 8.2 Ubuntu"}]) == "linux"
    assert guess_os([{"service": "ftp", "product": "vsftpd 2.3.4"}]) == "linux"
    assert guess_os([{"service": "http", "product": ""}]) == "unknown"
    assert guess_os([]) == "unknown"

    # multi-host portscan output -> ports grouped by IP
    multi = (
        "10.0.0.5:22 - TCP OPEN\n10.0.0.5:80 - TCP OPEN\n"
        "10.0.0.6:445 - TCP OPEN\n10.0.0.5:22 - TCP OPEN\n"  # dup
    )
    bh = parse_open_ports_by_host(multi)
    assert bh == {"10.0.0.5": [22, 80], "10.0.0.6": [445]}, bh

    # multi-host nmap XML -> per-host service records
    mx = (
        '<?xml version="1.0"?><nmaprun>'
        '<host><address addr="10.0.0.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH"/></port></ports></host>'
        '<host><address addr="10.0.0.6" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="445"><state state="open"/>'
        '<service name="microsoft-ds"/></port></ports></host>'
        '</nmaprun>'
    )
    nh = parse_nmap_hosts(mx)
    assert [h["ip"] for h in nh] == ["10.0.0.5", "10.0.0.6"], nh
    assert nh[0]["services"][0]["service"] == "ssh"

    # hashdump parsing -> credentials
    dump = (
        "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        "guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        "noise line without a hash\n"
    )
    creds = parse_hashdump(dump)
    assert len(creds) == 2 and creds[0]["user"] == "Administrator"
    assert creds[0]["rid"] == "500" and len(creds[0]["ntlm"]) == 32

    # console reader retry policy: short backoff while failures are few,
    # give up for good past max_failures (so a dead thread isn't mistaken
    # for a live one that's just quiet)
    assert reader_backoff(1) == (True, 1.0)
    assert reader_backoff(5) == (False, 0)

    # Jobs tab history: diff_jobs flags what disappeared since last poll
    assert diff_jobs({}, {}, [], []) == []
    assert diff_jobs({"0": "handler"}, {}, [], []) == [("0", "handler", "ended")]
    assert diff_jobs({"0": "handler"}, {}, [], ["1"]) == [("0", "handler", "session opened")]
    assert diff_jobs({"0": "a", "1": "b"}, {"1": "b"}, ["5"], ["5"]) == [("0", "a", "ended")]
    assert diff_jobs({}, {"2": "c"}, [], []) == []

    # workspace survives a JSON round-trip (Save/Load)
    ws = {"10.0.0.5": {"services": [{"port": 22, "service": "ssh", "product": "OpenSSH"}],
                       "os": "linux", "owned": False, "vuln": True, "suggestions": []}}
    assert json.loads(json.dumps(ws)) == ws

    print("ok")


def login_screen_check():
    """Animated login: contract vars exist, loops run, and all stop when the frame is destroyed."""
    app = MsfGui()
    app.withdraw()

    def pump(secs):
        for _ in range(int(secs / 0.05)):
            app.update()
            time.sleep(0.05)

    pump(0.5)
    assert app.vars["Port"].get() == "55553" and app.ssl_var.get() is True
    assert app._login_jobs and app._login_alive
    app.connect_frame.destroy()     # what _connect does on success
    pump(0.5)                       # a dangling after-loop would raise TclError here
    assert app._login_alive is False
    app.destroy()
    print("login ok")


if __name__ == "__main__":
    demo()
    login_screen_check()
