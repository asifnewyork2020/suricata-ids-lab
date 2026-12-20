# Network Intrusion Detection Lab — Suricata IDS

A home lab where I built a network intrusion detection system (IDS) with **Suricata**, wrote custom detection rules, and simulated attacker activity from **Kali Linux** to test what gets detected.

**Tools:** Suricata 7.0.3 · Ubuntu Server 24.04 · Kali Linux · Wazuh SIEM · VirtualBox
**Skills shown:** IDS deployment · detection engineering · Linux administration · network troubleshooting · alert analysis

---

## Lab Architecture

```mermaid
flowchart LR
    K["Kali Linux<br/>Attacker<br/>192.168.56.101"] -->|test traffic| S["Ubuntu + Suricata<br/>Sensor<br/>192.168.56.102"]
    S -->|eve.json via Wazuh agent| W["Wazuh SIEM<br/>192.168.56.103"]
    H["Windows host<br/>192.168.56.1"] -.SSH admin.-> S
```

| VM | Role | Lab IP | Resources |
|---|---|---|---|
| suricata-sensor | IDS sensor (Ubuntu Server 24.04 + Suricata 7.0.3) | 192.168.56.102 | 2 GB RAM, 2 CPU, 25 GB |
| Kali Linux | Simulated attacker | 192.168.56.101 | default |
| Wazuh | SIEM / alert dashboard | 192.168.56.103 | 8 GB RAM, 4 CPU |

**Network design:** every VM has a second adapter on an isolated VirtualBox **host-only network** (192.168.56.0/24). All test traffic stays on this private network and never reaches my home LAN. The sensor's lab adapter runs in **promiscuous mode** so Suricata can see traffic between other VMs, the home-lab equivalent of a SPAN/mirror port.

---

## Exercise 1: Custom Detection Rule (ICMP)

### Objective
Prove that the sensor is working end to end by writing my own Suricata rule, generating matching traffic, and confirming the alert fires.

### The rule
Source file: [`rules/local.rules`](rules/local.rules)

```
alert icmp any any -> $HOME_NET any (msg:"LAB - ICMP ping to sensor"; itype:8; sid:1000001; rev:1;)
```

| Part | Meaning |
|---|---|
| `alert` | Generate an alert (IDS mode, nothing is blocked) |
| `icmp any any -> $HOME_NET any` | ICMP from any source to my protected network |
| `itype:8` | ICMP Echo Request only (a ping, not the reply) |
| `msg` | Human-readable alert name |
| `sid:1000001` | Unique rule ID; 1,000,000+ is reserved for local rules |

### Steps
1. Saved the rule to `/etc/suricata/rules/local.rules`
2. Added `local.rules` to `rule-files` in `suricata.yaml`
3. Validated the config: `suricata -T -c /etc/suricata/suricata.yaml -v` (53,608 rules loaded, 0 failed)
4. Restarted the service and watched alerts live: `tail -f /var/log/suricata/fast.log`
5. From Kali: `ping -c 3 192.168.56.102`

### Result
All **3 of 3** ping requests from Kali (192.168.56.101) to the sensor (192.168.56.102) were detected by rule `1000001`.

![Custom rule alerts](screenshots/Lab01-custom-icmp-rule.png)

**Unplanned detection:** the Emerging Threats rule `2022973` *"ET INFO Possible Kali Linux hostname in DHCP Request Packet"* also fired when Kali joined the network. Suricata identified an attack-tool distribution from its DHCP hostname without any tuning, a good example of how default hostnames leak information to defenders.

### MITRE ATT&CK mapping
| Technique | ID | Relevance |
|---|---|---|
| Remote System Discovery | T1018 | Attackers use ping to find live hosts |

---

## Exercise 2: Detecting Reconnaissance (Port Scanning)

### Objective
Find out whether Suricata detects a port scan from Kali out of the box, explain any gaps, and tune the sensor to close them.

### Attack simulated
From Kali: `sudo nmap -sS 192.168.56.102`, a TCP SYN ("half-open") scan of the 1,000 most common ports. Nmap found **22/tcp (SSH)** open and finished in about 1 second.

### Finding 1: The first scan was not detected
The initial scan produced **zero scan alerts**.

**Root cause:** most Emerging Threats scan rules only fire on traffic from `$EXTERNAL_NET` to `$HOME_NET`. Suricata's default `HOME_NET` covered all private ranges (`192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12`), so Kali (192.168.56.101) was treated as a **trusted internal host** and the scan rules ignored it.

**Fix:** narrowed `HOME_NET` in `suricata.yaml` to the asset being protected:
```yaml
HOME_NET: "[192.168.56.102/32]"
```
Kali now falls under `EXTERNAL_NET`, the way a real outside attacker would. I validated the change with `suricata -T` before restarting the service.

### Finding 2: After tuning, 5 of ~1,000 probes alerted
Re-running the same scan triggered five Emerging Threats alerts within one second:

| ET rule (SID) | Port probed | Service normally there |
|---|---|---|
| Suspicious inbound to mySQL (2010937) | 3306 | MySQL |
| Suspicious inbound to PostgreSQL (2010939) | 5432 | PostgreSQL |
| Suspicious inbound to MSSQL (2010935) | 1433 | Microsoft SQL Server |
| Potential VNC Scan 5800-5820 (2002910) | 5801 | VNC remote desktop |
| Suspicious inbound to Oracle SQL (2010936) | 1521 | Oracle |

![ET SCAN alerts](screenshots/02-et-scan-alerts.png)

**Analysis:**
- These rules detect probes to specific **high-value ports** (databases, remote access), not the scanning *behavior*. A scan limited to common ports such as 22, 80 and 443 would likely produce **no alerts**. That is a detection gap.
- Every probe came from the same source port (**62113**). Nmap's SYN scan reuses a single source port, which is itself a tool fingerprint.

### Closing the gap: behavior-based rule (validation pending)
I wrote a threshold rule that detects the scan *pattern* regardless of which ports are targeted:
```
alert tcp any any -> $HOME_NET any (msg:"LAB - Possible TCP SYN port scan"; flags:S,12; threshold:type both, track by_src, count 20, seconds 5; classtype:attempted-recon; sid:1000002; rev:1;)
```

| Part | Meaning |
|---|---|
| `flags:S,12` | Packets with only the SYN flag set (new connection attempts), ignoring the two ECN bits |
| `threshold:type both` | Alert once the threshold is reached, then at most once per time window, to avoid alert floods |
| `track by_src, count 20, seconds 5` | 20+ SYNs from one source IP within 5 seconds |
| `classtype:attempted-recon` | Categorizes the alert as reconnaissance |

**Status:** the rule loaded successfully (`suricata -T`: 53,609 rules, 0 failed). End-to-end validation against a live scan is the next step; the sensor's SSH session dropped during that test run.

### Observation: alert noise
The `ET INFO Possible Kali Linux hostname in DHCP Request` rule fired **every ~5 minutes** as Kali renewed its DHCP lease. In a production SOC, a recurring low-value alert like this would be tuned (suppressed or thresholded) to prevent alert fatigue.

### MITRE ATT&CK mapping
| Technique | ID | Relevance |
|---|---|---|
| Network Service Discovery | T1046 | Port scanning to find open services |

---

## Exercise 3: Detecting an SSH Brute-Force Attack

### Objective
Simulate a password-guessing attack against SSH, detect it from **both** the network and the host, and write a custom rule to catch the behavior.

### Attack simulated
From Kali, using **Hydra** against the sensor's own SSH service:
```
hydra -l asif -P passwords.txt ssh://192.168.56.102 -t 4
```
A small password list drove repeated login attempts for user `asif`. All testing was against my own sensor on the isolated lab network.

### Two views of the same attack
A real investigation correlates the network and the host. Both pointed to the same source, 192.168.56.101.

| Source | What it showed |
|---|---|
| **Network (Suricata)** | One alert: `ET SCAN Potential SSH Scan` (SID 2001219). Tells you *that* an SSH attack is happening and from where. |
| **Host (`/var/log/auth.log`)** | Every individual attempt: `Failed password for asif from 192.168.56.101`, `authentication failure`, `Connection closed ... [preauth]`. Tells you *exactly what* was tried and against which account. |

```
sudo grep "Failed password" /var/log/auth.log
```

![auth.log failures](screenshots/03-auth-log-failures.png)

**Takeaway:** network detection and host logs are complementary. The IDS flags the threat and the source; the host log provides the per-attempt evidence. An analyst needs both, and they corroborate each other.

### Custom rule (confirmed firing)
```
alert tcp any any -> $HOME_NET 22 (msg:"LAB - Possible SSH brute force"; flags:S; threshold:type both, track by_src, count 5, seconds 20; classtype:attempted-admin; sid:1000003; rev:1;)
```

| Part | Meaning |
|---|---|
| `-> $HOME_NET 22` | New connections aimed at SSH |
| `flags:S` | SYN packets (connection attempts) |
| `threshold: count 5, seconds 20, track by_src` | 5+ attempts from one source in 20s |
| `classtype:attempted-admin` | Classifies it as an attempt to gain admin access → Priority 1 |

During the attack, this rule (SID 1000003) fired at the same instant and from the same source port as the Emerging Threats rule 2001219 — two independent detections agreeing on one event. `threshold:type both` meant it alerted once on the burst rather than flooding.

![Custom SSH brute-force rule](screenshots/03b-custom-ssh-brute-force.png)

### MITRE ATT&CK mapping
| Technique | ID | Relevance |
|---|---|---|
| Brute Force | T1110 | Repeated password guessing against a login service |

---

## Exercise 4: Centralizing Detection in a Wazuh SIEM

### Objective
Connect the Suricata sensor to a **Wazuh SIEM** so all detections land in one searchable, enriched dashboard — and investigate the earlier attacks there.

### What I built
```
Suricata detects  →  writes /var/log/suricata/eve.json  →  Wazuh agent ships it
   →  Wazuh manager (192.168.56.103)  →  dashboard (search, MITRE & compliance mapping)
```

### Steps
1. Brought up the Wazuh manager; its API first showed **Offline** (startup timed out on a resource-limited VM) — restarted `wazuh-manager` and confirmed `active (running)`, which brought the dashboard API online.
2. Installed the **Wazuh agent** on the sensor, pointed at the manager over the isolated lab network (`WAZUH_MANAGER=192.168.56.103`); confirmed the agent showed **Active** in the dashboard.
3. Added a `localfile` block to `/var/ossec/etc/ossec.conf` so the agent reads Suricata's `eve.json`:
   ```xml
   <localfile>
     <log_format>json</log_format>
     <location>/var/log/suricata/eve.json</location>
   </localfile>
   ```
4. Re-ran the Nmap scan and Hydra brute force from Kali, then searched the SIEM.

### Results in the SIEM
Searching `rule.groups: ids` surfaced the Suricata engine alerts inside Wazuh, including **my own custom rule**:

```
data.alert.signature: LAB - Possible SSH brute force
data.alert.signature_id: 1000003
data.alert.category: Attempted Administrator Privilege Gain
data.src_ip: 192.168.56.101  ->  data.dest_port: 22
```

![Suricata alerts in Wazuh](screenshots/04-suricata-alerts-in-wazuh.png)

Wazuh also detected the SSH brute force from the host's own `sshd` logs and **auto-enriched** each event:

| Enrichment | Example value |
|---|---|
| MITRE ATT&CK | `T1110.001` Password Guessing |
| Compliance | PCI DSS 10.2.4/10.2.5, HIPAA 164.312.b, NIST 800-53 AU.14/AC.7, GDPR |
| Source / target | `data.srcip: 192.168.56.101`, `data.dstuser: asif` |

![Wazuh MITRE & compliance enrichment](screenshots/04-wazuh-mitre-enrichment.png)

**Takeaway:** a SIEM turns raw detections into enriched, categorized, searchable events. The same SSH attack was caught two independent ways — the Suricata network rule and the host `sshd` log — and Wazuh unified them, tagged them with MITRE techniques, and mapped them to compliance frameworks automatically.

### MITRE ATT&CK mapping
| Technique | ID | Relevance |
|---|---|---|
| Brute Force: Password Guessing | T1110.001 | Confirmed and auto-tagged by Wazuh |

---

## Exercise 5: Tuning Against Real Traffic (Capstone)

### Objective
Move from clean lab attacks to **real-world traffic**, where the skill isn't catching an obvious attack — it's separating genuine threats from everyday noise, then tuning the sensor.

### Method
1. Captured ~5 minutes of my own real browsing with `tcpdump` (599 packets), then copied the pcap to the sensor with `scp`.
2. Ran Suricata in **offline mode** against the capture, overriding HOME_NET for the run so rules applied to the real subnet:
   ```
   sudo suricata -r homecap.pcap -c /etc/suricata/suricata.yaml -l ex5 \
     --set vars.address-groups.HOME_NET="[192.168.0.0/16]"
   ```

### Analysis: all alerts were false positives
599 packets produced **4 alerts**, all identical: `SURICATA UDPv6 invalid checksum` (sig 2200078). **Zero real threats.** I determined all four were false positives for two reasons:

1. **Checksum offloading** — modern NICs compute checksums in hardware *after* capture, so the captured copy looks "invalid" while the real packet is fine. This is the most common false positive in packet analysis.
2. **The traffic was benign anyway** — `fe80::...` → `ff02::1:2` on ports 546/547 is **DHCPv6**, normal IPv6 address autoconfiguration, not an attack.

![Real-traffic alerts (all false positives)](screenshots/05-real-traffic-alerts.png)

### Tuning: suppressed the noise, kept the detections
Added a suppression rule to `/etc/suricata/threshold.config`:
```
suppress gen_id 1, sig_id 2200078
```
Re-running against the same capture produced **0 alerts** — the known noise is gone, while every real detection rule (ICMP, port scan, SSH brute force) stays active.

![Tuned to zero false positives](screenshots/05-tuned-to-zero.png)

### Takeaway
A sensor that cries wolf gets ignored. The analyst's job is to investigate each alert, decide real-vs-noise, and tune — **without** suppressing genuine threats. Here: 4 noise alerts → investigated → 1 suppression rule → 0 false positives, detections intact.

---

## Exercise 6: Web Application Attacks — SQL Injection & XSS

### Objective
Extend detection from the network layer to the **application layer** (OWASP Top 10). Attack a deliberately vulnerable web app, detect the attacks, and identify the gaps in default coverage.

### Setup
Ran **DVWA** (Damn Vulnerable Web Application) in a Docker container on the sensor (`docker run -d -p 80:80 vulnerables/web-dvwa`), set to "Low" security. Attacked it from Kali's browser over the isolated lab network so Suricata could inspect the plaintext HTTP.

### Attack 1: SQL Injection (OWASP A03 / MITRE T1190)
Submitted `1' OR '1'='1` in DVWA's User ID field. The app's query became `...WHERE user_id = '1' OR '1'='1'` — always true — so it returned the **entire user table** instead of one record.

**Finding:** the default Emerging Threats ruleset **did not flag** this payload. I wrote a custom rule (**SID 1000004**) matching the `' OR '1`-style pattern in the HTTP URI, reloaded, and confirmed it fired:
```
[1:1000004:1] LAB - Possible SQL Injection [Web Application Attack] 192.168.56.101 -> 192.168.56.102:80
```

![SQL injection detected](screenshots/06-sqli-detected.png)

### Attack 2: Reflected XSS (OWASP A03 / MITRE T1059)
Submitted `<script>alert('XSS')</script>` in DVWA's reflected-XSS field; the browser executed the injected script (pop-up), confirming the app renders user input as HTML.

**Finding:** this one the default ruleset **did** catch — `ET WEB_SERVER Script tag in URI` (SID 2009714). I added a custom rule (**SID 1000005**) as a labeled backup.

![XSS detected](screenshots/06-xss-detected.png)

### Key insight: coverage varies by attack type
| Attack | Default ET ruleset | Action |
|---|---|---|
| SQL injection (`' OR '1`) | Not detected | Wrote custom rule 1000004 |
| Reflected XSS (`<script>`) | Detected (ET 2009714) | Added backup rule 1000005 |

You only know your detection gaps by **testing**. The ruleset covered obvious script-tag XSS but missed this SQLi — a realistic reminder that a signature set is never "complete."

### Prevention (defender recommendations)
| Attack | Fix in the application |
|---|---|
| SQL injection | **Parameterized queries** — separate SQL code from user data |
| XSS | **Output encoding** + input validation — never render user input as HTML/script |
| Both | **WAF** (ModSecurity + OWASP CRS) as a safety net; IDS detection as monitoring |

This is the same vulnerability class (unpatched web-app injection) that caused the **Equifax breach** analyzed in my separate case study.

### MITRE ATT&CK mapping
| Technique | ID | Relevance |
|---|---|---|
| Exploit Public-Facing Application | T1190 | SQL injection against a web app |

---

## Troubleshooting Log

Real problems I hit and how I solved them:

| Problem | Root cause | Fix |
|---|---|---|
| Suricata service `failed` after install | Default config listens on `eth0`, which doesn't exist on this VM | Changed `af-packet` interface to `enp0s8` (the lab adapter) |
| Package downloads hung indefinitely | VM had a broken IPv6 route; Ubuntu tried IPv6 first | Confirmed with `ping` vs `ping -4`, then set IPv4 precedence in `/etc/gai.conf` |
| Second network adapter had no IP | Ubuntu only configures adapters present at install time | `netplan set ethernets.enp0s8.dhcp4=true` + `netplan apply` |
| Suricata PPA "not found" | Repository no longer available under that name | Used Ubuntu's packaged Suricata 7.0.3 instead |
| Port scan not detected | `HOME_NET` included the attacker's subnet, so `$EXTERNAL_NET` rules never matched | Narrowed `HOME_NET` to the protected host (192.168.56.102/32) |
| Config edit corrupted a YAML line | A `sed` backreference (`\1`) lost its backslash when pasted, writing a literal `1` and removing indentation | Caught it by checking with `grep` before restarting; restored from a backup and used a simpler `sed` pattern |
| SSH from the host timed out, but ping worked | ICMP succeeded while TCP/22 did not — SSH service hadn't finished starting after boot | Confirmed the listener on the sensor; SSH came up once the VM finished booting. Ping ≠ service reachable |
| Wazuh dashboard API "Offline" | `wazuh-manager` startup exceeded systemd's timeout on a resource-limited VM and was marked failed | Restarted the manager, confirmed `active (running)` and port 55000 listening, then reconnected the dashboard |

---

## Roadmap
- [x] **Exercise 1:** Custom ICMP detection rule
- [x] **Exercise 2:** Detect reconnaissance (port scanning), MITRE T1046
- [x] **Exercise 3:** Detect SSH brute force from network and host logs, MITRE T1110
- [x] **Exercise 4:** Forward Suricata alerts to Wazuh and investigate as a SOC analyst
- [x] **Exercise 5 (capstone):** Tune the sensor against real captured traffic — analyze, suppress noise, verify
- [x] **Exercise 6:** Web application attacks (SQL injection & XSS) with DVWA, MITRE T1190
- [x] **Incident report** summarizing findings and recommendations — [`reports/incident-report.md`](reports/incident-report.md)
