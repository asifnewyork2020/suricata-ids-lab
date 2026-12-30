# Wireshark Filters & Workflow Reference

A personal, reusable cheat-sheet built from this project. Display filters go in
the filter bar; capture filters (BPF) go in the capture-options box.

---

## Picking the right interface (Windows + VirtualBox)

- The VirtualBox host-only adapter carries lab traffic to/from the Windows host.
- Confirm which Wireshark interface it is: run `ipconfig`, find the adapter whose
  IPv4 is `192.168.56.1`; its name (e.g. **Ethernet 2**) is the one to capture on.
- Quick check: reload a lab page and watch which interface's sparkline moves.

## Capturing to a file (on a Linux sensor)

```bash
sudo tcpdump -i enp0s8 -w ~/capture.pcap      # Ctrl+C to stop
scp user@192.168.56.102:~/capture.pcap .      # run FROM the analyst host
```

## Opening an AES-encrypted training zip

```bash
# Linux `unzip` fails on AES even with the right password — use 7-Zip:
7z x archive.pcap.zip -pPASSWORD
```

---

## Core display filters

| Goal | Filter |
|---|---|
| HTTP requests only | `http.request` |
| HTTP POSTs (form logins) | `http.request.method == "POST"` |
| DHCP (host name, MAC, IP lease) | `dhcp` |
| DNS queries | `dns` |
| TLS Client Hello (see SNI / domains) | `tls.handshake.type == 1` |
| Traffic to/from one host | `ip.addr == 10.2.28.88` |
| One TCP port (e.g. SSH) | `tcp.port == 22` |
| Kerberos usernames | `kerberos.CNameString` |

## TCP-flag filters (scan analysis)

| Goal | Filter |
|---|---|
| SYN probes (the scan itself) | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| SYN-ACK replies (open ports) | `tcp.flags.syn == 1 && tcp.flags.ack == 1` |
| RST packets (closed ports / resets) | `tcp.flags.reset == 1` |

---

## Key menus & workflows

| Task | Path |
|---|---|
| Count connections per host/port | **Statistics → Conversations** (TCP tab) |
| Protocol breakdown of a capture | **Statistics → Protocol Hierarchy** |
| Reassemble a full request/response | Right-click packet → **Follow → HTTP/TCP Stream** |
| Security/anomaly warnings | **Analyze → Expert Information** |
| Confirm which capture you're in | Check the **title bar** + the **IP subnet** |

---

## Attack & malware signatures (what to look for)

**Port scan**
- One source → one target, many destination ports, same source port, `Len=0`.
- Open port = `SYN-ACK` from target; `-sS` stealth = attacker `RST`s immediately.

**SSH brute force**
- Many short connections to port 22 in seconds, incrementing source ports.
- Non-standard client banner (e.g. `SSH-2.0-libssh_...`) = automated tool.
- Password attempts are encrypted; the *pattern* is still visible.

**C2 beacon**
- Repeated POST/GET to the same URL at regular intervals (a "heartbeat").
- Beaconing to a bare IP (no DNS) = evasion.
- Check the **User-Agent** — malware often hardcodes a fake or product string.
- **Port ≠ protocol:** cleartext HTTP on port 443 is a red flag (Expert Info
  catches it).

**Benign noise to rule out**
- Akamai / `filestreamingservice` (Microsoft update delivery).
- OCSP (certificate revocation checks).
- SSDP `M-SEARCH` to `239.255.255.250` (LAN device discovery).

---

## Golden rules
1. Always confirm **which capture** and **which subnet** you're looking at.
2. **Read-only** on malware pcaps — never Export Objects / run payloads; work in
   an isolated non-Windows VM.
3. Separate **signal from noise** before drawing conclusions.
4. Map findings to **MITRE ATT&CK** for a shared vocabulary.
