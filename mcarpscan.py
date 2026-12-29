#!/usr/bin/env python3
"""
mcarpscan - a small Midnight Commander style TUI front-end for arp-scan.

Setup (Kali):
    apt install arp-scan nmap python3
    # arp-scan needs raw sockets; either run this as root, or give the
    # binary the capability once (no sudo needed afterwards):
    sudo setcap cap_net_raw+ep /usr/sbin/arp-scan

Run:
    ./mcarpscan.py                       # scans --localnet
    ./mcarpscan.py 192.168.0.0/24        # scan a range
    ./mcarpscan.py -i wlan0 192.168.0.0/24

Keys:
    F9    menu bar (Left/Right move, Down/Enter open, Esc close)
    F4    nmap the selected host (quick port scan)
    F5    new scan (replaces the list)
    F6    rescan and KEEP previous hosts (new ones flagged '*')
    F7    stop scan
    F2    save list to a text file
    F10   quit
    Up/Down PgUp/PgDn Home/End  move in the list
    s     cycle sort: IP -> MAC -> vendor
    c     clear the list
"""

import curses
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime

VERSION = "1.1"

# "192.168.0.1<ws>f0:c7:...<ws>VENDOR NAME"  (arp-scan pads with spaces or tabs)
RESULT_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})(?:\s+(.*?))?\s*$"
)
DUP_RE = re.compile(r"\(DUP:\s*(\d+)\)\s*$")
END_RE = re.compile(r"(\d+)\s+hosts?\s+scanned\b.*?(\d+)\s+responded")

IFACE_RE = re.compile(r"Interface:\s*([^,]+),")
ERR_HINTS = (
    "permission", "Operation not permitted", "not permitted", "socket",
    "Unable to", "arp-scan: ", "sudo:", "not found", "No such",
)

# (name, [(label, action, shortcut-label)])
MENU = [
    ("File", [
        ("Save results to file", "save", "F2"),
        ("Quit", "quit", "F10"),
    ]),
    ("Scan", [
        ("New scan (replace list)", "scan_new", "F5"),
        ("Rescan, keep previous hosts", "scan_merge", "F6"),
        ("Stop scan", "scan_stop", "F7"),
        ("Scan range / network...", "scan_range", ""),
    ]),
    ("Host", [
        ("nmap selected host (fast ports)", "nmap_quick", "F4"),
        ("nmap selected host (service scan)", "nmap_service", ""),
    ]),
    ("View", [
        ("Sort by IP address", "sort_ip", ""),
        ("Sort by MAC address", "sort_mac", ""),
        ("Sort by vendor", "sort_vendor", ""),
        ("Clear host list", "clear", ""),
    ]),
    ("Help", [
        ("Key reference", "help", "F1"),
        ("About", "about", ""),
    ]),
]

COL_FLAG = 1
COL_IP = 3
COL_MAC = 19
COL_VEN = 37

HINTS = "F2 Save  F4 nmap  F5 Scan  F6 Rescan+keep  F7 Stop  F9 Menu  F10 Quit"


def ip_key(ip):
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (999,)


class Runner(threading.Thread):
    """Runs a command in the background and pushes its output into a queue."""

    def __init__(self, cmd, q):
        super().__init__(daemon=True)
        self.cmd = cmd
        self.q = q
        self.proc = None
        self.cancelled = False

    def stop(self):
        self.cancelled = True
        p = self.proc
        if p and p.poll() is None:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    p.terminate()
                except OSError:
                    pass

    def run(self):
        try:
            self.proc = subprocess.Popen(
                self.cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True,
            )
        except FileNotFoundError:
            self.q.put(("error", "%s not found" % self.cmd[0]))
            return
        except PermissionError as e:
            self.q.put(("error", str(e)))
            return

        p = self.proc
        try:
            for line in p.stdout:
                if self.cancelled:
                    break
                self.q.put(("line", line.rstrip("\n")))
            p.wait()
        except Exception as e:  # noqa: BLE001 - keep the TUI alive on odd failures
            self.q.put(("error", str(e)))
            return
        self.q.put(("stopped" if self.cancelled else "done", p.returncode))


def find_bin(name, fallbacks):
    path = shutil.which(name)
    if path:
        return path
    for cand in fallbacks:
        if os.path.exists(cand):
            return cand
    return name


class App:
    def __init__(self, target=None, iface=None):
        self.target = target
        self.iface = iface

        self.scr = None
        self.quit = False

        self.hosts = {}        # "ip|mac" -> record
        self.sel = 0
        self.top = 0
        self.sort_key = "ip"

        self.q = queue.Queue()
        self.worker = None
        self.scanning = False
        self.start_time = None
        self.scan_tail = []
        self.last_summary = ""

        self.state = "main"    # main | menubar | drop | output
        self.menu_idx = 0
        self.drop_idx = 0
        self.status = "Ready. F5 = scan local network"

        # output viewer (nmap)
        self.out_q = queue.Queue()
        self.out_worker = None
        self.out_title = ""
        self.out_lines = []
        self.out_scroll = 0
        self.out_follow = True
        self.out_running = False

        self.c = {}            # color attributes

    # ---------------------------------------------------------------- setup

    def init_colors(self):
        if not curses.has_colors():
            self.c = {}
            return
        try:
            curses.start_color()
            curses.use_default_colors()
            base = -1
        except curses.error:
            base = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_CYAN, base)
        curses.init_pair(2, curses.COLOR_GREEN, base)
        curses.init_pair(3, curses.COLOR_YELLOW, base)
        curses.init_pair(4, curses.COLOR_RED, base)
        curses.init_pair(5, curses.COLOR_BLUE, base)
        self.c = {
            "cyan": curses.color_pair(1),
            "green": curses.color_pair(2) | curses.A_BOLD,
            "yellow": curses.color_pair(3),
            "red": curses.color_pair(4),
            "blue": curses.color_pair(5),
        }

    def col(self, name):
        return self.c.get(name, 0)

    # ------------------------------------------------------------- helpers

    def adds(self, y, x, text, attr=0):
        """Safe addnstr: never raises, never touches the last column."""
        h, w = self.scr.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w - 1:
            return
        try:
            self.scr.addnstr(y, x, text, max(0, w - x - 1), attr)
        except curses.error:
            pass

    def draw_box(self, y, x, height, width, title=""):
        if height < 3 or width < 4:
            return
        self.adds(y, x, "\u250c" + "\u2500" * (width - 2) + "\u2510", curses.A_BOLD)
        self.adds(y + height - 1, x, "\u2514" + "\u2500" * (width - 2) + "\u2518", curses.A_BOLD)
        for i in range(1, height - 1):
            self.adds(y + i, x, "\u2502", curses.A_BOLD)
            self.adds(y + i, x + width - 1, "\u2502", curses.A_BOLD)
        if title:
            self.adds(y, x + 2, " " + title + " ", curses.A_BOLD | self.col("cyan"))

    # -------------------------------------------------------------- data

    def rows(self):
        if self.sort_key == "ip":
            key = lambda r: (ip_key(r["ip"]), r["mac"])
        elif self.sort_key == "mac":
            key = lambda r: (r["mac"], ip_key(r["ip"]))
        else:
            key = lambda r: (r["vendor"].lower(), ip_key(r["ip"]))
        return sorted(self.hosts.values(), key=key)

    def build_cmd(self):
        # No sudo: arp-scan with CAP_NET_RAW works as a normal user, and sudo
        # would break both non-interactive runs and the inherited environment.
        return [
            find_bin("arp-scan", ("/usr/sbin/arp-scan", "/usr/bin/arp-scan", "/bin/arp-scan")),
        ] + (["-I", self.iface] if self.iface else []) + [self.target or "--localnet"]

    # -------------------------------------------------------------- scan

    def start_scan(self, merge=False):
        if self.scanning:
            self.status = "A scan is already running (F7 stops it)."
            return
        if merge:
            for r in self.hosts.values():
                r["new"] = False
                r["stale"] = False
                r["seen"] = False
        else:
            self.hosts.clear()
            self.sel = 0
            self.top = 0
        self.scanning = True
        self.start_time = time.monotonic()
        self.scan_tail = []
        self.last_summary = ""
        self.q = queue.Queue()
        self.worker = Runner(self.build_cmd(), self.q)
        self.worker.start()
        self.status = "Scanning " + (self.target or "local network") + " ..."

    def stop_scan(self):
        if not self.scanning:
            self.status = "No scan running."
            return
        if self.worker:
            self.worker.stop()
        self.status = "Stopping scan..."

    def handle_line(self, line):
        m = RESULT_RE.match(line)
        if m:
            ip, mac = m.group(1), m.group(2)
            vendor = (m.group(3) or "").strip()
            dup = 0
            dm = DUP_RE.search(vendor)
            if dm:
                dup = int(dm.group(1))
                vendor = vendor[:dm.start()].strip()
            key = ip + "|" + mac
            now = datetime.now()
            r = self.hosts.get(key)
            if r is None:
                self.hosts[key] = {
                    "ip": ip, "mac": mac, "vendor": vendor, "dup": dup,
                    "first": now, "last": now,
                    "new": True, "seen": True, "stale": False,
                }
            else:
                r["seen"] = True
                r["stale"] = False
                r["last"] = now
                r["dup"] = max(r.get("dup", 0), dup)
                if vendor:
                    r["vendor"] = vendor
            return

        self.scan_tail.append(line)
        if len(self.scan_tail) > 40:
            del self.scan_tail[:-40]

        if line.startswith("Interface:"):
            im = IFACE_RE.search(line)
            if im:
                self.iface = im.group(1).strip() or self.iface
            return
        if line.startswith("Ending arp-scan"):
            em = END_RE.search(line)
            if em:
                self.last_summary = "%s hosts scanned, %s responded" % (em.group(1), em.group(2))
            return
        if any(s in line for s in ERR_HINTS) and "packets" not in line:
            if self.scanning:
                self.status = line.strip()[:160]

    def handle_finish(self, ok, rc):
        self.scanning = False
        for r in self.hosts.values():
            if not r.get("seen"):
                r["stale"] = True
        n = len(self.hosts)
        if not ok:
            self.status = "Scan stopped - %d host(s) in list." % n
        elif rc == 0:
            extra = ("; " + self.last_summary) if self.last_summary else ""
            self.status = "Scan finished - %d host(s) in list%s." % (n, extra)
        else:
            self.status = "arp-scan failed with status %d - see message." % rc
            tail = self.scan_tail[-12:] or ["(no output)"]
            self.overlay("arp-scan failed (status %d)" % rc, tail + [
                "",
                "Check: setcap cap_net_raw+ep " + self.cmd0(),
                "   or run this TUI as root.",
            ])

    def cmd0(self):
        return find_bin("arp-scan", ("/usr/sbin/arp-scan", "/usr/bin/arp-scan", "/bin/arp-scan"))

    def drain(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "line":
                    self.handle_line(payload)
                elif kind == "done":
                    self.handle_finish(True, payload)
                elif kind == "stopped":
                    self.handle_finish(False, payload)
                elif kind == "error":
                    self.scanning = False
                    self.status = "Error: " + str(payload)[:150]
        except queue.Empty:
            pass

    # ------------------------------------------------------------- nmap

    def nmap_host(self, service=False):
        data = self.rows()
        if not data or self.sel >= len(data):
            self.status = "No host selected - run a scan first."
            return
        ip = data[self.sel]["ip"]
        path = find_bin("nmap", ("/usr/bin/nmap", "/usr/local/bin/nmap"))
        cmd = [path, "-Pn", "-T4"]
        if service:
            cmd += ["-sV", "--version-light", "--top-ports", "100"]
        else:
            cmd += ["-F"]
        cmd.append(ip)

        self.out_title = "nmap " + " ".join(cmd[1:])
        self.out_lines = []
        self.out_scroll = 0
        self.out_follow = True
        self.out_running = True
        self.out_q = queue.Queue()
        self.out_worker = Runner(cmd, self.out_q)
        self.out_worker.start()
        self.state = "output"

    def drain_output(self):
        try:
            while True:
                kind, payload = self.out_q.get_nowait()
                if kind == "line":
                    self.out_lines.append(payload)
                elif kind in ("done", "stopped"):
                    self.out_running = False
                    self.out_lines.append("")
                    self.out_lines.append("[nmap exited with status %s]" % payload)
                elif kind == "error":
                    self.out_running = False
                    self.out_lines.append("Error: %s" % payload)
        except queue.Empty:
            pass

    def draw_output(self):
        h, w = self.scr.getmaxyx()
        self.scr.erase()
        box_y = 1
        box_h = max(3, h - 3)
        title = self.out_title + ("   [running]" if self.out_running else "")
        self.draw_box(box_y, 0, box_h, w - 1, title)
        rows = max(1, box_h - 2)
        total = len(self.out_lines)
        if self.out_follow:
            self.out_scroll = max(0, total - rows)
        self.out_scroll = max(0, min(self.out_scroll, max(0, total - rows)))
        for i in range(rows):
            idx = self.out_scroll + i
            if idx >= total:
                self.adds(box_y + 1 + i, 1, "~", self.col("blue"))
                continue
            self.adds(box_y + 1 + i, 1, self.out_lines[idx], 0)

        left = " lines %d-%d of %d" % (
            (self.out_scroll + 1) if total else 0, min(total, self.out_scroll + rows), total)
        self.adds(h - 2, 1, left, self.col("cyan"))
        self.adds(h - 1, 0, (" Esc/q close   Up/Down PgUp/PgDn scroll   End follow ").ljust(max(0, w - 1)),
                  curses.A_REVERSE)
        self.scr.refresh()

    def handle_output(self, ch):
        rows = max(1, self.scr.getmaxyx()[0] - 6)
        if ch in ("\x1b", "q", curses.KEY_F10):
            if self.out_worker and self.out_worker.is_alive():
                self.out_worker.stop()
            self.state = "main"
        elif ch in (curses.KEY_UP, "k"):
            self.out_follow = False
            self.out_scroll -= 1
        elif ch in (curses.KEY_DOWN, "j"):
            self.out_scroll += 1
        elif ch == curses.KEY_PPAGE:
            self.out_follow = False
            self.out_scroll -= rows
        elif ch == curses.KEY_NPAGE:
            self.out_scroll += rows
        elif ch in (curses.KEY_HOME, "g"):
            self.out_follow = False
            self.out_scroll = 0
        elif ch in (curses.KEY_END, "G"):
            self.out_follow = True

    # ---------------------------------------------------------- drawing

    def draw(self):
        h, w = self.scr.getmaxyx()
        self.scr.erase()
        self.draw_menubar(w)
        self.draw_header(w)
        self.draw_table(h, w)
        self.draw_status(h, w)
        self.draw_hints(h, w)
        if self.state == "drop":
            self.draw_dropdown(h, w)
        self.scr.refresh()

    def draw_menubar(self, w):
        active = self.state in ("menubar", "drop")
        x = 1
        for i, (name, _) in enumerate(MENU):
            label = " " + name + " "
            if i == self.menu_idx and active:
                attr = curses.A_REVERSE | curses.A_BOLD
            elif i == self.menu_idx:
                attr = curses.A_BOLD | self.col("cyan")
            else:
                attr = curses.A_NORMAL
            self.adds(0, x, label, attr)
            x += len(label) + 1
        title = " mcarpscan " + VERSION + " "
        if w - len(title) - 2 > x:
            self.adds(0, w - len(title) - 1, title, curses.A_DIM)

    def draw_header(self, w):
        self.adds(1, COL_FLAG, " ", 0)
        self.adds(1, COL_IP, "IP address".ljust(COL_MAC - COL_IP), curses.A_BOLD | self.col("cyan"))
        self.adds(1, COL_MAC, "MAC address".ljust(COL_VEN - COL_MAC), curses.A_BOLD | self.col("cyan"))
        self.adds(1, COL_VEN, "Vendor", curses.A_BOLD | self.col("cyan"))
        self.adds(2, 0, "\u2500" * max(1, w - 1), self.col("blue"))

    def draw_table(self, h, w):
        data = self.rows()
        if data:
            self.sel = max(0, min(self.sel, len(data) - 1))
        else:
            self.sel = 0

        rows = max(1, h - 5)
        if self.sel < self.top:
            self.top = self.sel
        if self.sel >= self.top + rows:
            self.top = self.sel - rows + 1
        self.top = max(0, min(self.top, max(0, len(data) - rows)))

        for i in range(rows):
            y = 3 + i
            idx = self.top + i
            if idx >= len(data):
                self.adds(y, 1, "~", self.col("blue"))
                continue
            r = data[idx]
            flag = "*" if r["new"] else " "
            ip = r["ip"].ljust(COL_MAC - COL_IP)
            mac = r["mac"].ljust(COL_VEN - COL_MAC)
            vendor = r["vendor"] if r["vendor"] else "(unknown)"
            if idx == self.sel:
                attr = curses.A_REVERSE
            elif r["stale"]:
                attr = curses.A_DIM | self.col("yellow")
            elif r["new"]:
                attr = self.col("green")
            else:
                attr = curses.A_NORMAL
            self.adds(y, COL_FLAG, flag, attr | curses.A_BOLD)
            self.adds(y, COL_IP, ip, attr)
            self.adds(y, COL_MAC, mac, attr)
            self.adds(y, COL_VEN, vendor, attr)

    def draw_status(self, h, w):
        y = h - 2
        if self.scanning and self.start_time is not None:
            spin = "|/-\\"[int(time.monotonic() * 8) % 4]
            right = " %s scanning %s   %d hosts   %4.1fs " % (
                spin, self.target or "localnet", len(self.hosts),
                time.monotonic() - self.start_time)
        else:
            right = " %d hosts   sort: %s   target: %s " % (
                len(self.hosts), self.sort_key, self.target or "localnet")
        left = " " + self.status
        if len(left) + len(right) < w - 1:
            self.adds(y, 1, left, curses.A_NORMAL)
            self.adds(y, w - len(right) - 1, right, self.col("cyan"))
        else:
            self.adds(y, 1, left[:max(0, w - 2)], curses.A_NORMAL)

    def draw_hints(self, h, w):
        y = h - 1
        line = HINTS.ljust(max(0, w - 1))
        self.adds(y, 0, line, curses.A_REVERSE)

    def draw_dropdown(self, h, w):
        name, items = MENU[self.menu_idx]
        x = 1
        for i in range(self.menu_idx):
            x += len(MENU[i][0]) + 3
        width = max(len(t) + (len(k) + 2 if k else 0) for t, _, k in items) + 6
        height = len(items) + 2
        y = 1
        if y + height >= h - 1:
            return
        if x + width > w - 1:
            x = max(0, w - width - 1)
        self.draw_box(y, x, height, width, name)
        for i, (t, _act, key) in enumerate(items):
            rowy = y + 1 + i
            attr = curses.A_REVERSE if i == self.drop_idx else curses.A_NORMAL
            self.adds(rowy, x + 1, (" " + t).ljust(width - 2), attr)
            if key:
                self.adds(rowy, x + width - 1 - len(key) - 2, " " + key + " ", attr | curses.A_BOLD)

    def overlay(self, title, lines):
        h, w = self.scr.getmaxyx()
        width = min(w - 4, max([len(title) + 4] + [len(l) for l in lines] + [10]) + 4)
        height = min(h - 3, len(lines) + 4)
        y = max(1, (h - height) // 2)
        x = max(0, (w - width) // 2)
        self.draw_box(y, x, height, width, title)
        for i, line in enumerate(lines[:max(0, height - 4)]):
            self.adds(y + 2 + i, x + 2, line, curses.A_NORMAL)
        self.adds(y + height - 2, x + 2, "Press any key to continue...", curses.A_DIM)
        self.scr.refresh()
        self.scr.timeout(-1)
        try:
            self.scr.get_wch()
        except curses.error:
            pass
        except KeyboardInterrupt:
            self.quit = True
        self.scr.timeout(150)

    # ----------------------------------------------------------- dialogs

    def prompt(self, label, default=""):
        buf = list(default)
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        self.scr.timeout(-1)
        result = None
        while True:
            self.draw()
            h, w = self.scr.getmaxyx()
            text = (label + "".join(buf))
            self.adds(h - 2, 1, text, curses.A_NORMAL)
            try:
                self.scr.move(h - 2, min(w - 2, 1 + len(text)))
                self.scr.refresh()
                ch = self.scr.get_wch()
            except curses.error:
                continue
            if ch in ("\n", "\r", curses.KEY_ENTER):
                result = "".join(buf)
                break
            if ch == "\x1b":
                result = None
                break
            if ch in (curses.KEY_BACKSPACE, "\x7f", "\b", "\x08"):
                if buf:
                    buf.pop()
            elif isinstance(ch, str) and ch.isprintable():
                buf.append(ch)
        self.scr.timeout(150)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        return result

    def do_save(self):
        default = "arp-scan-%s.txt" % datetime.now().strftime("%Y%m%d-%H%M%S")
        path = self.prompt("Save to: ", default)
        if path is None:
            self.status = "Save cancelled."
            return
        path = os.path.expanduser(path.strip()) or default
        data = self.rows()
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("# arp-scan results, saved %s\n" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                f.write("# interface: %s   target: %s\n" % (self.iface or "?", self.target or "--localnet"))
                f.write("# hosts: %d (sorted by %s)\n" % (len(data), self.sort_key))
                f.write("#%s%sVendor\n" % ("IP address".ljust(17), "MAC address".ljust(19)))
                for r in data:
                    note = "  [not in last scan]" if r["stale"] else ""
                    if r.get("dup"):
                        note += "  [duplicate ARP reply x%d]" % r["dup"]
                    f.write("%s%s%s%s\n" % (r["ip"].ljust(17), r["mac"].ljust(19), r["vendor"], note))
        except OSError as e:
            self.status = "Save failed: %s" % e
            return
        self.status = "Saved %d host(s) to %s" % (len(data), path)

    def show_help(self):
        self.overlay("Key reference", [
            "F9            menu bar (arrows move, Enter chooses, Esc closes)",
            "F4            nmap the selected host (fast port scan)",
            "F5            new scan, replacing the current list",
            "F6            rescan and KEEP hosts already listed (new ones get '*')",
            "F7            stop a running scan",
            "F2            save the list to a text file",
            "F10  q        quit",
            "arrows PgUp PgDn Home End     move through the results",
            "s             cycle sorting: IP -> MAC -> vendor",
            "c             clear the host list",
            "",
            "Colours:  green = new in the last scan, dim = not seen in the last scan",
            "Vendor comes from arp-scan's OUI file (/usr/share/arp-scan/ieee-oui.txt).",
        ])

    def show_about(self):
        self.overlay("About", [
            "mcarpscan %s" % VERSION,
            "A Midnight Commander style front-end for arp-scan.",
            "",
            "arp-scan needs raw sockets: run with setcap cap_net_raw+ep on the",
            "binary, or run this TUI as root. No sudo is used.",
        ])

    # ----------------------------------------------------------- actions

    def run_action(self, act):
        if act == "save":
            self.do_save()
        elif act == "quit":
            self.quit = True
        elif act == "scan_new":
            self.start_scan(merge=False)
        elif act == "scan_merge":
            self.start_scan(merge=True)
        elif act == "scan_stop":
            self.stop_scan()
        elif act == "scan_range":
            t = self.prompt("Target (e.g. 192.168.1.0/24, empty = --localnet): ", self.target or "")
            if t is not None:
                self.target = t.strip() or None
                self.status = "Target set to %s. Press F5 or F6 to scan." % (self.target or "--localnet")
        elif act == "nmap_quick":
            self.nmap_host(service=False)
        elif act == "nmap_service":
            self.nmap_host(service=True)
        elif act.startswith("sort_"):
            self.sort_key = act[5:]
            self.status = "Sorted by %s." % self.sort_key
        elif act == "clear":
            self.hosts.clear()
            self.sel = 0
            self.top = 0
            self.status = "Host list cleared."
        elif act == "help":
            self.show_help()
        elif act == "about":
            self.show_about()

    # ------------------------------------------------------------- input

    def handle(self, ch):
        if ch == curses.KEY_RESIZE:
            return
        if self.state == "main":
            self.handle_main(ch)
        elif self.state == "menubar":
            self.handle_menubar(ch)
        elif self.state == "drop":
            self.handle_drop(ch)
        elif self.state == "output":
            self.handle_output(ch)

    def handle_main(self, ch):
        rows = max(1, self.scr.getmaxyx()[0] - 5)
        n = len(self.hosts)
        if ch in (curses.KEY_F10, "q", "\x11"):
            self.quit = True
        elif ch == curses.KEY_F9:
            self.state = "menubar"
            self.menu_idx = 0
        elif ch == curses.KEY_F1 or ch == "?":
            self.show_help()
        elif ch == curses.KEY_F2 or ch == "w":
            self.do_save()
        elif ch == curses.KEY_F4:
            self.nmap_host(service=False)
        elif ch == curses.KEY_F5:
            self.start_scan(merge=False)
        elif ch == curses.KEY_F6 or ch == "r":
            self.start_scan(merge=True)
        elif ch == curses.KEY_F7:
            self.stop_scan()
        elif ch in (curses.KEY_UP, "k"):
            self.sel -= 1
        elif ch in (curses.KEY_DOWN, "j"):
            self.sel += 1
        elif ch == curses.KEY_PPAGE:
            self.sel -= rows
        elif ch == curses.KEY_NPAGE:
            self.sel += rows
        elif ch in (curses.KEY_HOME, "g"):
            self.sel = 0
        elif ch in (curses.KEY_END, "G"):
            self.sel = max(0, n - 1)
        elif ch == "s":
            order = ["ip", "mac", "vendor"]
            self.sort_key = order[(order.index(self.sort_key) + 1) % len(order)]
            self.status = "Sorted by %s." % self.sort_key
        elif ch == "c":
            self.run_action("clear")

    def handle_menubar(self, ch):
        if ch == curses.KEY_LEFT:
            self.menu_idx = (self.menu_idx - 1) % len(MENU)
        elif ch == curses.KEY_RIGHT:
            self.menu_idx = (self.menu_idx + 1) % len(MENU)
        elif ch in (curses.KEY_DOWN, "\n", "\r", curses.KEY_ENTER, " "):
            self.state = "drop"
            self.drop_idx = 0
        elif ch in (curses.KEY_F9, "\x1b"):
            self.state = "main"

    def handle_drop(self, ch):
        items = MENU[self.menu_idx][1]
        if ch == curses.KEY_UP:
            self.drop_idx = (self.drop_idx - 1) % len(items)
        elif ch == curses.KEY_DOWN:
            self.drop_idx = (self.drop_idx + 1) % len(items)
        elif ch == curses.KEY_LEFT:
            self.menu_idx = (self.menu_idx - 1) % len(MENU)
            self.drop_idx = 0
        elif ch == curses.KEY_RIGHT:
            self.menu_idx = (self.menu_idx + 1) % len(MENU)
            self.drop_idx = 0
        elif ch in ("\n", "\r", curses.KEY_ENTER):
            act = items[self.drop_idx][1]
            self.state = "main"
            self.run_action(act)
        elif ch in ("\x1b", curses.KEY_F9):
            self.state = "main"

    # --------------------------------------------------------------- loop

    def main(self, stdscr):
        self.scr = stdscr
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)
        stdscr.timeout(150)
        self.init_colors()
        try:
            while not self.quit:
                self.drain()
                if self.state == "output":
                    self.drain_output()
                    self.draw_output()
                else:
                    self.draw()
                try:
                    ch = stdscr.get_wch()
                except curses.error:
                    continue
                if ch == -1:
                    continue
                self.handle(ch)
        finally:
            if self.worker and self.worker.is_alive():
                self.worker.stop()
            if self.out_worker and self.out_worker.is_alive():
                self.out_worker.stop()


def main():
    import argparse

    ap = argparse.ArgumentParser(description="Midnight Commander style TUI for arp-scan")
    ap.add_argument("target", nargs="?", default=None,
                    help="target network, e.g. 192.168.1.0/24 (default: --localnet)")
    ap.add_argument("-i", "--interface", dest="iface", default=None,
                    help="interface to use (-I)")
    ap.add_argument("-V", "--version", action="version", version="mcarpscan " + VERSION)
    args = ap.parse_args()

    app = App(target=args.target, iface=args.iface)
    try:
        curses.wrapper(app.main)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
