# AI-Assisted Alert Triage Report

- Generated: 2026-12-20 21:12:08
- Triage engine: rule-based heuristic
- Unique alerts triaged: 9

## Summary table

| Priority | Verdict | Count | Signature | MITRE |
|---|---|---|---|---|
| High | Likely True Positive | 1 | LAB - Possible SSH brute force | T1110 Brute Force |
| High | Likely True Positive | 1 | LAB - Possible SQL Injection | T1190 Exploit Public-Facing Application |
| High | Likely True Positive | 1 | ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt | T1059 Command and Scripting Interpreter |
| Medium | Likely True Positive | 1 | ET SCAN Suspicious inbound to mySQL port 3306 | T1046 Network Service Discovery |
| Medium | Likely True Positive | 1 | ET SCAN Suspicious inbound to Oracle SQL port 1521 | T1046 Network Service Discovery |
| Medium | Likely True Positive | 1 | ET SCAN Potential VNC Scan 5800-5820 | T1046 Network Service Discovery |
| Medium | Likely True Positive | 1 | ET SCAN Potential SSH Scan | T1046 Network Service Discovery |
| Low | Needs Investigation | 1 | ET INFO Possible Kali Linux hostname in DHCP Request Packet | N/A |
| Informational | Likely False Positive | 1 | SURICATA UDPv6 invalid checksum | N/A |

## Detail

### [High] LAB - Possible SSH brute force
- **Summary:** Repeated login attempts against a service - a brute-force attack.
- **Verdict:** Likely True Positive
- **MITRE:** T1110 Brute Force
- **Recommended action:** Block the source IP; confirm no successful login in host logs.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 22

### [High] LAB - Possible SQL Injection
- **Summary:** A SQL injection pattern was sent to a web application.
- **Verdict:** Likely True Positive
- **MITRE:** T1190 Exploit Public-Facing Application
- **Recommended action:** Review web/app logs for data access; patch and use parameterized queries.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 80

### [High] ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt
- **Summary:** A cross-site scripting (script-injection) attempt against a web app.
- **Verdict:** Likely True Positive
- **MITRE:** T1059 Command and Scripting Interpreter
- **Recommended action:** Check if input is reflected unencoded; add output encoding/WAF.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 80

### [Medium] ET SCAN Suspicious inbound to mySQL port 3306
- **Summary:** Reconnaissance - a host is probing ports/services.
- **Verdict:** Likely True Positive
- **MITRE:** T1046 Network Service Discovery
- **Recommended action:** Identify the source; if external/unexpected, block and watch for follow-up.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 3306

### [Medium] ET SCAN Suspicious inbound to Oracle SQL port 1521
- **Summary:** Reconnaissance - a host is probing ports/services.
- **Verdict:** Likely True Positive
- **MITRE:** T1046 Network Service Discovery
- **Recommended action:** Identify the source; if external/unexpected, block and watch for follow-up.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 1521

### [Medium] ET SCAN Potential VNC Scan 5800-5820
- **Summary:** Reconnaissance - a host is probing ports/services.
- **Verdict:** Likely True Positive
- **MITRE:** T1046 Network Service Discovery
- **Recommended action:** Identify the source; if external/unexpected, block and watch for follow-up.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 5801

### [Medium] ET SCAN Potential SSH Scan
- **Summary:** Reconnaissance - a host is probing ports/services.
- **Verdict:** Likely True Positive
- **MITRE:** T1046 Network Service Discovery
- **Recommended action:** Identify the source; if external/unexpected, block and watch for follow-up.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.102 port(s): 22

### [Low] ET INFO Possible Kali Linux hostname in DHCP Request Packet
- **Summary:** Informational - a device announced identifying info (e.g. a tool hostname) on the network.
- **Verdict:** Needs Investigation
- **MITRE:** N/A
- **Recommended action:** Confirm the device is authorized; low priority on its own.
- **Seen:** 1 time(s) | source(s): 192.168.56.101 -> dest(s): 192.168.56.100 port(s): 67

### [Informational] SURICATA UDPv6 invalid checksum
- **Summary:** Protocol decode/checksum event - almost always benign (checksum offloading).
- **Verdict:** Likely False Positive
- **MITRE:** N/A
- **Recommended action:** Suppress this signature if it is confirmed lab/offload noise.
- **Seen:** 1 time(s) | source(s): fe80::1 -> dest(s): ff02::1:2 port(s): 547
