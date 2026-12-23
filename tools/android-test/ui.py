#!/usr/bin/env python3
"""Drive the Rootvault debug app on an emulator through adb (never a real phone).

    ui.py dump                 list visible texts with their centres
    ui.py tap TEXT             tap the element whose text or description contains TEXT
    ui.py field LABEL VALUE    tap the text field labelled LABEL and type VALUE
    ui.py type VALUE           type into the focused field
    ui.py shot FILE            screenshot
    ui.py wait TEXT [SECS]     wait until TEXT is visible
    ui.py gone TEXT [SECS]     wait until TEXT is no longer visible
Set ADB_SERIAL (default emulator-5554).
"""
import os, re, subprocess, sys, time, xml.etree.ElementTree as ET

SERIAL = os.environ.get("ADB_SERIAL", "emulator-5554")
if not SERIAL.startswith("emulator-"):
    sys.exit("refusing to drive a device that is not an emulator")

def adb(*a, out=False):
    cmd = ["adb", "-s", SERIAL, *a]
    return subprocess.run(cmd, check=True, capture_output=True).stdout if out else subprocess.run(cmd, check=True, capture_output=True)

def nodes():
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    xml = adb("exec-out", "cat", "/sdcard/ui.xml", out=True)
    for n in ET.fromstring(xml).iter("node"):
        b = [int(x) for x in re.findall(r"\d+", n.get("bounds", ""))]
        if len(b) == 4:
            yield n, ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2)

def find(text):
    t = text.lower()
    best = None
    for n, c in nodes():
        hay = (n.get("text", "") + " " + n.get("content-desc", "")).lower()
        if t in hay:
            if n.get("text", "").lower() == t or n.get("content-desc", "").lower() == t:
                return n, c
            best = best or (n, c)
    return best

def hide_keyboard():
    out = adb("shell", "dumpsys", "input_method", out=True).decode()
    if "mInputShown=true" in out or "isInputViewShown=true" in out:
        adb("shell", "input", "keyevent", "4")
        time.sleep(0.4)

def scroll_to(text, tries=6):
    for _ in range(tries):
        if find(text):
            return
        adb("shell", "input", "swipe", "540", "1500", "540", "700", "300")
        time.sleep(0.5)

def tap(text):
    hide_keyboard()
    scroll_to(text)
    f = find(text)
    if not f:
        sys.exit(f"not found: {text}")
    adb("shell", "input", "tap", *map(str, f[1]))

def typ(value):
    # input text needs spaces as %s and some characters escaped.
    v = value.replace("%", "\\%").replace(" ", "%s")
    v = re.sub(r"([&|;<>()$`\\\"'*?!#~])", r"\\\1", v)
    adb("shell", "input", "text", v)

def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "dump":
        for n, c in nodes():
            s = n.get("text") or n.get("content-desc")
            if s:
                print(c, repr(s), n.get("class", "").split(".")[-1])
    elif cmd == "tap":
        tap(args[0])
    elif cmd == "field":
        tap(args[0]); time.sleep(0.3)
        adb("shell", "input", "keyevent", "123")  # end of the text
        adb("shell", "input", "keyevent", *["67"] * 60)
        typ(args[1])
    elif cmd == "hidekb":
        hide_keyboard()
    elif cmd == "type":
        typ(args[0])
    elif cmd == "back":
        adb("shell", "input", "keyevent", "4")
    elif cmd == "shot":
        open(args[0], "wb").write(adb("exec-out", "screencap", "-p", out=True))
    elif cmd == "wait":
        end = time.time() + float(args[1] if len(args) > 1 else 30)
        while time.time() < end:
            if find(args[0]):
                return
            time.sleep(1)
        sys.exit(f"timeout waiting for {args[0]}")
    elif cmd == "gone":
        end = time.time() + float(args[1] if len(args) > 1 else 30)
        while time.time() < end:
            if not find(args[0]):
                return
            time.sleep(1)
        sys.exit(f"still visible: {args[0]}")
main()
