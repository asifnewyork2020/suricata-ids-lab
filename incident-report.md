# Incident Report — Simulated Network Intrusion

**Prepared by:** Asif Hossain
**Environment:** Isolated home detection lab (VirtualBox, host-only network 192.168.56.0/24)
**Classification:** Lab exercise / simulation — all activity was authorized and self-generated
**Detection stack:** Suricata 7.0.3 IDS + Wazuh 4.14 SIEM

> **Note:** This report documents controlled attacks I ran against my own sensor to validate detection. It is written in the format of a real SOC incident report as a demonstration of incident-analysis and reporting skills.

---

## 1. Executive summary

Over a series of test runs, a single host (**192.168.56.101**, a Kali Linux machine) conducted **reconnaissance** and a **credential-access** attack against a monitored Ubuntu server (**192.168.56.102**). The activity was detected on both the **network** (Suricata IDS) and the **host** (Linux authentication logs), and centralized in a **Wazuh SIEM**, which automatically mapped it to MITRE ATT&CK techniques and compliance frameworks.

All stages were detected. No data was exfiltrated. The exercise confirmed the sensor works end to end and surfaced concrete hardening recommendations (below).

| Metric | Value |
|---|---|
| Attacker | 192.168.56.101 (Kali Linux) |
| Target | 192.168.56.102 (Ubuntu / SSH) |
| Attack stages | Reconnaissance, Brute Force |
| Detection coverage | Network (Suricata) + Host (auth.log) + SIEM (Wazuh) |
| Data lost | None |

---

## 2. Scope and assets

| Asset | Role | Address |
|---|---|---|
| suricata-sensor | Monitored Ubuntu server + IDS | 192.168.56.102 |
| Kali Linux | Attacker (authorized tester) | 192.168.56.101 |
| Wazuh | SIEM / central logging | 192.168.56.103 |

All systems reside on an isolated host-only network with no route to the internet or the home LAN for attack traffic.

---

## 3. Timeline of events

| Stage | Activity | Detected by |
|---|---|---|
| Initial presence | Attacker host joined the network; leaked its hostname via DHCP | Suricata ET rule 2022973 ("Possible Kali Linux hostname in DHCP Request") |
| Reconnaissance | TCP SYN port scan of the target (Nmap `-sS`) | Suricata ET SCAN rules + custom rule 1000002 |
| Credential access | Repeated SSH login attempts for user `asif` (Hydra) | Suricata ET 2001219 + custom rule 1000003; host `auth.log`; Wazuh |

---

## 4. Detection details

### 4.1 Reconnaissance (MITRE ATT&CK T1046 — Network Service Discovery)
The attacker ran a SYN scan against the target. Suricata flagged probes to high-value service ports (MySQL 3306, PostgreSQL 5432, MSSQL 1433, Oracle 1521, VNC 5801) via Emerging Threats rules, and my custom behavior-based rule (**SID 1000002**) flagged the scan *pattern* — 20+ SYN packets from one source in 5 seconds — independent of the specific ports.

**Note on detection tuning:** the scan was initially missed because the default `HOME_NET` treated the attacker's subnet as internal. Narrowing `HOME_NET` to the protected host fixed this — a reminder that detection logic depends on correct network definitions.

### 4.2 Credential access (MITRE ATT&CK T1110 — Brute Force)
The attacker launched an SSH brute-force attack against user `asif`. This was detected three independent ways:

- **Network (Suricata):** ET rule 2001219 ("Potential SSH Scan") and my custom rule **SID 1000003** ("Possible SSH brute force"), both firing on the same source port in the same instant.
- **Host (`/var/log/auth.log`):** every individual `Failed password for asif from 192.168.56.101` entry.
- **SIEM (Wazuh):** parsed the host events and auto-tagged them `T1110.001 Password Guessing`, with PCI DSS, NIST 800-53, HIPAA, and GDPR mappings.

The network IDS told us *that* an attack was occurring and from where; the host logs showed *exactly what* was attempted and against which account. Correlating both is standard SOC practice and the two sources confirmed each other.

---

## 5. Indicators of Compromise (IOCs)

| Type | Indicator |
|---|---|
| Source IP | 192.168.56.101 |
| Targeted account | `asif` (SSH) |
| Targeted service / port | SSH / TCP 22 |
| Behavior | Rapid multi-port SYN scan; repeated SSH auth failures from one source |
| Tool fingerprint | Kali hostname in DHCP; single reused source port across scan probes (Nmap) |

---

## 6. Impact assessment

No successful compromise occurred in the detected runs (authentication attempts failed). Had this been a real attacker against an exposed server with a weak SSH password, the brute force could have led to unauthorized access and, from there, lateral movement (T1021). The exercise demonstrates why internet-facing SSH with password authentication is high risk.

---

## 7. Root cause / findings

1. **SSH exposed with password authentication** — the attackable surface that the brute force targeted.
2. **No automated response** — the attacker could keep guessing indefinitely; detection alone does not stop the attack.
3. **Default sensor tuning left gaps** — an overly broad `HOME_NET` initially hid the scan, and benign traffic produced false positives (see Exercise 5).

---

## 8. Recommendations

| Priority | Recommendation | Addresses |
|---|---|---|
| High | Disable SSH password auth; use key-based authentication + MFA | Brute force (T1110) |
| High | Deploy **fail2ban** or Wazuh active response to auto-block repeated failures | No automated response |
| Medium | Restrict SSH exposure (firewall, allow-list, non-standard port as defense-in-depth) | Attack surface |
| Medium | Continuously tune the sensor: suppress confirmed false positives, keep `HOME_NET` accurate | Alert fatigue, detection gaps |
| Low | Monitor for tool fingerprints (e.g., default attack-tool hostnames) as early-warning signals | Initial presence |

---

## 9. Lessons learned

- **Detect in layers.** The same attack was caught by the network IDS and the host logs; each adds context the other lacks.
- **A SIEM multiplies value.** Wazuh unified both sources and auto-enriched them with MITRE and compliance context — turning raw logs into actionable alerts.
- **Detection without tuning is noise.** Real traffic produced only false positives; investigating and suppressing them (while preserving real rules) is as important as writing the rules.
- **Detection is not prevention.** The logical next step is automated response (active blocking).

---

## Appendix — Custom detection rules

```
# T1018 — ICMP host discovery
alert icmp any any -> $HOME_NET any (msg:"LAB - ICMP ping to sensor"; itype:8; sid:1000001; rev:1;)

# T1046 — TCP SYN port scan (behavior-based)
alert tcp any any -> $HOME_NET any (msg:"LAB - Possible TCP SYN port scan"; flags:S,12; threshold:type both, track by_src, count 20, seconds 5; classtype:attempted-recon; sid:1000002; rev:1;)

# T1110 — SSH brute force (behavior-based)
alert tcp any any -> $HOME_NET 22 (msg:"LAB - Possible SSH brute force"; flags:S; threshold:type both, track by_src, count 5, seconds 20; classtype:attempted-admin; sid:1000003; rev:1;)
```

*Full project, screenshots, and playbook: github.com/asifnewyork2020/suricata-ids-lab*
