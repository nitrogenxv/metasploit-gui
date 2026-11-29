"""Self-check for the pure logic in msf_gui.py (no live msfrpcd needed).

Run: python -I test_msf_gui.py
"""
from msf_gui import MODULE_TYPES, build_commands, filter_modules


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

    print("ok")


if __name__ == "__main__":
    demo()
