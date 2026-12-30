# Incident Report — NetSupport RAT Infection

**Classification:** Training / Lab Analysis (public dataset)
**Analyst:** Asif Hossain
**Date of analysis:** 2026-12-29
**Capture source:** malware-traffic-analysis.net — 2026-02-28 traffic analysis exercise
**Analysis environment:** Isolated Kali Linux VM, Wireshark (read-only, no payload execution)

---

## 1. Executive Summary

A Windows host (`DESKTOP-TEYQ2NR`, `10.2.28.88`) on the `10.2.28.0/24` network was
infected with **NetSupport RAT**, a remote access trojan built on the legitimate
NetSupport Manager remote-administration product. The host established
command-and-control (C2) communication with **`45.131.214.85`**, beaconing at
roughly 60-second intervals using cleartext HTTP disguised on TCP port 443.
Analysis was performed on captured network traffic only; no endpoint was
available for host forensics.

## 2. Affected Host

| Field | Value |
|---|---|
| IP address | `10.2.28.88` |
| Hostname | `DESKTOP-TEYQ2NR` |
| MAC address | `00:e0:4c:68:08:00` (Realtek Semiconductor) |
| Network | `10.2.28.0/24` (DHCP server `10.2.28.1`) |

Host identity was derived from DHCP traffic (`DHCP ACK` and Option 12 Host Name)
and the Ethernet-layer source address.

## 3. Timeline (relative to capture)

| Time (approx.) | Event |
|---|---|
| ~72s | Host obtains IP `10.2.28.88` via DHCP |
| ~286s | First observed C2 check-in to `45.131.214.85` |
| Ongoing | C2 `POST /fakeurl.htm` beacons repeat at ~60-second intervals throughout the capture |

## 4. Detection Details

**C2 communication**
- Repeated `POST http://45.131.214.85/fakeurl.htm HTTP/1.1`
- Destination TCP port **443**, but payload is **unencrypted HTTP** (not TLS) —
  flagged by Wireshark Expert Info: *"Unencrypted HTTP protocol detected over
  encrypted port."*
- **User-Agent:** `NetSupport Manager/1.3`
- **Request body:** `Content-Type: application/x-www-form-urlencoded`,
  field `CMD=ENCD … DATA=…` (NetSupport encoded check-in format)
- **Beacon interval:** ~60 seconds, consistent (automated heartbeat)

**Filters used during analysis**
```
dhcp
http.request
```

## 5. Indicators of Compromise (IOCs)

| Type | Indicator | Context |
|---|---|---|
| IPv4 (C2) | `45.131.214.85` | NetSupport RAT command-and-control |
| URI | `/fakeurl.htm` | C2 check-in endpoint |
| User-Agent | `NetSupport Manager/1.3` | RAT client fingerprint |
| Behavior | Cleartext HTTP over TCP/443 | Evasion / fake-TLS |
| Behavior | ~60s POST beacon to bare IP | C2 heartbeat, no DNS |

## 6. Impact

NetSupport RAT grants an operator **full remote control** of the infected host:
screen viewing/control, file transfer, command execution, and persistence. With
an active C2 channel, the host should be treated as **fully compromised**, with
risk of credential theft, lateral movement, and follow-on payloads (ransomware,
info-stealers).

## 7. Root Cause

The capture shows established C2 but not the initial delivery. NetSupport RAT is
commonly delivered via **fake browser/software-update lures** and malicious
downloads that trick a user into running a dropper. Full root-cause confirmation
would require host artifacts (downloads, scheduled tasks, registry run keys).

## 8. Recommendations

**Immediate**
- **Isolate** `10.2.28.88` from the network.
- **Block** `45.131.214.85` at the firewall/proxy; alert on the User-Agent
  `NetSupport Manager/1.3` and on cleartext HTTP over port 443.
- **Reimage** the host rather than attempting in-place cleanup (RAT + possible
  secondary payloads).
- **Reset credentials** for any account used on the host.

**Preventive**
- User-awareness training on fake-update / download lures.
- Application allow-listing to block unauthorized NetSupport binaries.
- Egress filtering and TLS inspection to catch cleartext-over-443 anomalies.
- IDS/SIEM rules for NetSupport RAT User-Agent and beacon patterns.

## 9. Lessons Learned (analyst notes)

- A legitimate tool (NetSupport Manager) is a RAT when it beacons to attacker
  infrastructure — attribution comes from **behavior + context**, not just the
  product name.
- **Port ≠ protocol.** Port 443 does not guarantee encryption; always verify the
  actual protocol. Wireshark's Expert Info surfaced the mismatch.
- Beaconing to a **bare IP** is itself suspicious — it avoids DNS-based detection.
- Separating malicious traffic from benign CDN/update noise (Microsoft
  `filestreamingservice`, OCSP, SSDP) is essential to avoid false leads.

---

*Analysis performed on a public training dataset in an isolated lab for
educational purposes. No production systems were involved.*
