"""
MITM (ARP spoofing) Detector
----------------------------
Watches the ARP table of THIS computer and warns when:
  1. the router's (gateway's) MAC address suddenly changes, or
  2. one MAC address claims to be several IP addresses (typical for ARP spoofing).

Works on Windows, macOS and Linux. No extra packages. No admin rights needed.
Only for your own network.

Usage:
    python mitm_detector.py                 # check every 5 seconds
    python mitm_detector.py --interval 10   # check every 10 seconds
    python mitm_detector.py --once          # check one time and stop
"""
import argparse
import datetime
import platform
import re
import subprocess
import time

LOG_FILE = "alerts.log"
# An IP address and a MAC address on the same line, e.g.
# Windows: "  192.168.0.1     a4-2b-b0-11-22-33     dynamic"
# macOS/Linux: "? (192.168.0.1) at a4:2b:b0:11:22:33 on en0"
LINE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}).*?(([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})")
IGNORE_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


def normalize_mac(mac):
    """Make every MAC look the same: lower case, ':' separators, 2 digits per part."""
    return ":".join(part.zfill(2) for part in re.split("[:-]", mac.lower()))


def parse_arp(text):
    """Turn the text of 'arp -a' into a dictionary {ip: mac}."""
    table = {}
    for line in text.splitlines():
        match = LINE.search(line)
        if not match:
            continue
        ip, mac = match.group(1), normalize_mac(match.group(2))
        first = int(ip.split(".")[0])
        if mac in IGNORE_MACS or 224 <= first <= 239 or ip.endswith(".255"):
            continue  # skip broadcast and multicast entries
        table[ip] = mac
    return table


def run(cmd):
    """Run a system command and return its text output ('' if the command does not exist)."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout
    except FileNotFoundError:
        return ""


def read_arp_table():
    return parse_arp(run(["arp", "-a"]))


def find_gateway():
    """Find the router (default gateway) IP address."""
    system = platform.system()
    if system == "Windows":
        out = run(["ipconfig"])
        found = re.findall(r"(?:Default Gateway|Standardgateway)[ .]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", out)
    elif system == "Darwin":  # macOS
        out = run(["route", "-n", "get", "default"])
        found = re.findall(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})", out)
    else:  # Linux
        out = run(["ip", "route"])
        found = re.findall(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
    return found[0] if found else None


def check(table, gateway, gateway_mac):
    """Return a list of warning texts. Empty list = everything looks normal."""
    alerts = []
    # Rule 1: the router's MAC address changed
    if gateway and gateway_mac and gateway in table and table[gateway] != gateway_mac:
        alerts.append(f"Router {gateway} changed MAC from {gateway_mac} to {table[gateway]} - possible MITM attack!")
    # Rule 2: one MAC address answers for several IP addresses
    owners = {}
    for ip, mac in table.items():
        owners.setdefault(mac, []).append(ip)
    for mac, ips in owners.items():
        if len(ips) > 1 and (gateway in ips or gateway is None):
            alerts.append(f"MAC {mac} claims several IPs {ips} (including the router) - possible ARP spoofing!")
    return alerts


def log(message):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {message}"
    print(line)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def main():
    parser = argparse.ArgumentParser(description="Detect ARP spoofing (man-in-the-middle) on your own network.")
    parser.add_argument("--interval", type=int, default=5, help="seconds between checks (default 5)")
    parser.add_argument("--once", action="store_true", help="check one time and stop")
    args = parser.parse_args()

    gateway = find_gateway()
    table = read_arp_table()
    gateway_mac = table.get(gateway)
    print(f"Router (gateway): {gateway}  MAC: {gateway_mac}")
    print(f"Devices in ARP table: {len(table)}")
    print("Watching... press Ctrl+C to stop.\n")

    try:
        while True:
            table = read_arp_table()
            alerts = check(table, gateway, gateway_mac)
            for a in alerts:
                log("ALERT: " + a)
            if not alerts:
                print(f"{datetime.datetime.now():%H:%M:%S}  OK - {len(table)} devices, router MAC unchanged")
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
