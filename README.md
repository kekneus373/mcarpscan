# mcarpscan 🧙‍♂️

A small Midnight Commander–style TUI front-end for [`arp-scan`](https://github.com/royhills/arp-scan).

It gives you a familiar menu bar (F9, arrows to move, Enter to choose), a live list of
discovered hosts with IP, MAC and vendor, rescanning that keeps hosts you already know
about, text export, and a one-key `nmap` probe of the selected host.

```
 File  Scan  Host  View  Help                                    mcarpscan 1.1

  IP address      MAC address         Vendor
  ───────────────────────────────────────────────────────────────────────────
  192.168.0.1     f0:c7:2a:11:44:9b   TECNO MOBILE LIMITED
* 192.168.0.20    a4:5e:60:8c:0d:12   Apple, Inc.
  192.168.0.51    00:1b:44:11:3a:b7   Dell Inc.
  ~               ~
──────────────────────────────────────────────────────────────────────────────
 Scan finished - 3 host(s) in list; 256 hosts scanned, 3 responded.   3 hosts
 F2 Save  F4 nmap  F5 Scan  F6 Rescan+keep  F7 Stop  F9 Menu  F10 Quit
```

<sub>*(TODO: Replace this block with a real screenshot)*</sup>

  - [Features](#features)
  - [Requirements](#requirements)
  - [Installation](#installation)
  - [Usage](#usage)
  - [Keys](#keys)
  - [Menus](#menus)
  - [Reading the list](#reading-the-list)
  - [Saved file format](#saved-file-format)
  - [How scanning works](#how-scanning-works)
  - [Troubleshooting](#troubleshooting)
  - [License](#license)

## Features

- **Live results table** — IP address, MAC address and vendor, filled in while
  `arp-scan` is still running. New hosts appear as they respond.
- **Rescan without losing hosts** — `F6` rescans and merges into the current list.
  Hosts seen again are updated, hosts that responded only this time are flagged `*`
  and drawn in green, and hosts that did not answer this time stay in the list dimmed
  (marked `[not in last scan]` when saved). Handy when you plug in a device and want
  to keep everything you found earlier.
- **MC-style menu bar** — `F9` activates the menus, Left/Right switch menus,
  Up/Down moves through entries, Enter runs the highlighted one, Esc closes.
- **Safe saving** — `F2` writes a plain text file (default name
  `arp-scan-YYYYMMDD-HHMMSS.txt`) with a comment header (time, interface, target,
  host count, sort order) followed by aligned columns. Works with your data as it is,
  no re-scan needed.
- **nmap on the selected host** — `F4` runs a fast port scan; the Host menu also
  offers a light service/version scan. Output opens in a scrollable viewer, and
  closing the viewer stops a still-running nmap.
- **Sorting** — by IP, by MAC, or by vendor (`s` cycles, or via the View menu).
- **Duplicate ARP replies** — `(DUP: n)` notices from `arp-scan` are kept as a
  per-host counter and noted on export (useful hint for ARP conflicts).
- **No sudo** — the tool never calls `sudo`. It works with a capability on the
  `arp-scan` binary (see below) or when you run it as root yourself.

## Requirements

- Linux (tested on Kali Linux)
- Python 3.8+ (standard library only — `curses`, no third-party packages)
- `arp-scan`
- `nmap` (optional, only for `F4` / Host menu)
- A terminal with at least ~80×24 cells; a `TERM` that supports UTF-8 box drawing

```bash
sudo apt install arp-scan nmap python3
```

## Installation

```bash
git clone https://github.com/<you>/mcarpscan.git
cd mcarpscan
chmod +x mcarpscan.py
```

`arp-scan` needs raw sockets. Pick one of these:

**A. Give the binary the capability (recommended, no sudo at runtime):**

```bash
sudo setcap cap_net_raw+ep /usr/sbin/arp-scan
getcap /usr/sbin/arp-scan        # should print: /usr/sbin/arp-scan cap_net_raw=ep
```

**B. Run the TUI as root:**

```bash
sudo ./mcarpscan.py
```

> Note: a package update of `arp-scan` can drop the capability file attribute.
> If scanning suddenly fails with a permission error, re-run the `setcap` command —
> mcarpscan shows arp-scan's own error text in a dialog when a scan fails.

## Usage

```bash
./mcarpscan.py                          # scan --localnet
./mcarpscan.py 192.168.0.0/24           # scan a specific range
./mcarpscan.py -i wlan0 192.168.0.0/24  # pick the interface as well
./mcarpscan.py --version
```

The target can also be changed at runtime from **Scan → Scan range / network…**.
The interface is auto-detected from arp-scan's `Interface:` line if you don't pass `-i`.

## Keys

| Key | Action |
| --- | --- |
| `F9` | Activate menu bar (Left/Right move, Down/Enter open, Esc close) |
| `F1` or `?` | Key reference |
| `F2` or `w` | Save the list to a text file |
| `F4` | nmap the selected host (fast port scan) |
| `F5` | New scan — replaces the current list |
| `F6` or `r` | Rescan and **keep** previous hosts |
| `F7` | Stop a running scan |
| `F10` or `q` | Quit |
| `Up` / `Down` (or `k` / `j`) | Move selection |
| `PgUp` / `PgDn` | Move a page |
| `Home` / `End` (or `g` / `G`) | First / last host |
| `s` | Cycle sort order: IP → MAC → vendor |
| `c` | Clear the host list |

In the nmap output viewer: `Up`/`Down`, `PgUp`/`PgDn`, `Home`/`End` scroll,
`End` re-follows the output, `Esc` or `q` closes (and stops nmap if still running).

## Menus

- **File** — Save results to file, Quit
- **Scan** — New scan, Rescan keeping previous hosts, Stop scan, Scan range / network…
- **Host** — nmap selected host (fast ports), nmap selected host (service scan)
- **View** — Sort by IP / MAC / vendor, Clear host list
- **Help** — Key reference, About

## Reading the list

| Marker | Meaning |
| --- | --- |
| `*` in the left column, green | First seen in the most recent scan |
| Dim / yellow | Was in the list but did not respond to the most recent scan (leftovers kept by `F6`) |
| `(unknown)` in the Vendor column | arp-scan reported no vendor for that MAC |
| `~` at the end of the table | No more rows |

Vendors come from arp-scan's own OUI database (`/usr/share/arp-scan/ieee-oui.txt`).
If every vendor is empty, check that this file exists and is readable by the user
running the scan.

## Saved file format

```
# arp-scan results, saved 2024-05-14 18:22:07
# interface: wlan0   target: --localnet
# hosts: 3 (sorted by ip)
#IP address      MAC address        Vendor
192.168.0.1      f0:c7:2a:11:44:9b  TECNO MOBILE LIMITED
192.168.0.20     a4:5e:60:8c:0d:12  Apple, Inc.
192.168.0.51     00:1b:44:11:3a:b7  Dell Inc.  [not in last scan]
```

Extra notes such as `[not in last scan]` and `[duplicate ARP reply x2]` are appended
after the vendor when they apply.

## How scanning works

- Results are parsed from arp-scan's standard output as lines of
  `IP  MAC  Vendor` (spaces or tabs, either works). Status lines
  (`Interface:`, `Starting/Ending arp-scan`, packet counters, the final
  `N hosts scanned … M responded` summary) are recognised and shown separately.
- A scan runs in a background thread, so the interface stays responsive; one scan at
  a time. **F6** marks the previous list as "not seen yet" and re-marks each host it
  sees; whatever remains unseen at the end is dimmed rather than deleted.
- On a non-zero exit or a permission problem, a dialog shows the last lines of
  arp-scan's output so the cause is visible instead of just an exit code.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| Dialog "arp-scan failed (status 1)" mentioning a permission error | Raw-socket permission. Run `sudo setcap cap_net_raw+ep /usr/sbin/arp-scan`, or start mcarpscan as root. |
| Dialog "arp-scan failed" and `arp-scan not found` | `sudo apt install arp-scan`; the script also looks in `/usr/sbin`, `/usr/bin`, `/bin`. |
| nmap says it needs privileges | Only happens for scan types that require root; the built-in `F4` and service scans use connect scans and work as a normal user. Install nmap if it is missing. |
| Vendor column is empty for everything | `/usr/share/arp-scan/ieee-oui.txt` is missing or unreadable for your user. Reinstall `arp-scan`. |
| Menu bar or box characters look broken | Use a UTF-8 terminal with a font covering box drawing; `LANG` should be UTF-8. |
| F1 does nothing in your terminal | Some terminals grab F1 or F-keys with modifiers; use `?` for the help screen. |

## License

[MIT](LICENSE). Written by Lumo 2.0 Max. Reviewed by me, kekneus373 ✌️.
