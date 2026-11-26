# MITM (ARP Spoofing) Detector 🛡️

A small Python tool that watches your own network and warns you about **man-in-the-middle (MITM) attacks** done with **ARP spoofing**.

## What is ARP spoofing?
Every device in a network has an IP address and a MAC (hardware) address. The ARP table on your computer says which MAC belongs to which IP.
In an ARP spoofing attack, another device lies and says *"I am the router"*. All your traffic then goes through the attacker first: a man in the middle.

## How the detector works
Every few seconds it reads the ARP table (`arp -a`) and checks two rules:

1. **The router's MAC address changed.** The router's MAC should never change. A change can mean someone pretends to be the router.
2. **One MAC address claims several IP addresses**, including the router's. This is typical for ARP spoofing.

Alerts are printed and saved in `alerts.log`.

## How to run
Needs Python 3. No extra packages. No admin rights.

```bash
python mitm_detector.py              # check every 5 seconds (Ctrl+C to stop)
python mitm_detector.py --once       # one check
python mitm_detector.py --interval 10
```

Works on Windows, macOS and Linux.

## Tests
```bash
python -m unittest test_mitm_detector.py
```
The tests use sample `arp -a` outputs: a normal network (no alert) and a spoofed network (2 alerts).

## Results
<!-- Add your own screenshot here: the detector running on your home network -->

## Limits / ideas for later
- Only checks this computer's ARP table (passive). It does not block attacks.
- Next steps: desktop notification, live packet sniffing with Scapy, a small web dashboard.

## Ethics
Use this only on networks you own or are allowed to test.

---
**Author:** Sanika Sarawade · [LinkedIn](https://www.linkedin.com/in/sanika-sarawade-60b62b3aa) · [GitHub](https://github.com/S4nika19)
