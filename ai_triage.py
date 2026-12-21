#!/usr/bin/env python3
"""
AI-Assisted Alert Triage
------------------------
Reads Suricata eve.json alerts, groups duplicates, and produces a
Tier-1 "first pass" triage for each unique alert: a plain-English
summary, a severity, a true/false-positive verdict, a MITRE ATT&CK
technique, and a recommended action.

Two modes:
  * LLM mode   - uses an OpenAI-compatible API (OpenAI, or a local
                 Ollama server) when an API key / base URL is set.
  * Rules mode - a built-in keyword heuristic, no API or key needed,
                 so the script always runs out of the box.

Author: Asif Hossain  |  Part of the Suricata IDS + Wazuh SIEM lab
Dependencies: none (Python 3 standard library only)
"""

import argparse
import json
import os
import sys
import urllib.request
from collections import OrderedDict
from datetime import datetime


# ----------------------------------------------------------------------
# 1. Read and group alerts from eve.json
# ----------------------------------------------------------------------
def load_alerts(path):
    """Read a Suricata eve.json file and return only alert events."""
    alerts = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue  # skip malformed lines
            if event.get("event_type") == "alert":
                alerts.append(event)
    return alerts


def group_alerts(alerts):
    """Group identical signatures together so we triage each once."""
    groups = OrderedDict()
    for a in alerts:
        sig = a.get("alert", {}).get("signature", "Unknown")
        key = sig
        if key not in groups:
            groups[key] = {
                "signature": sig,
                "signature_id": a.get("alert", {}).get("signature_id"),
                "category": a.get("alert", {}).get("category", ""),
                "severity": a.get("alert", {}).get("severity"),
                "count": 0,
                "src_ips": set(),
                "dest_ips": set(),
                "dest_ports": set(),
                "first_seen": a.get("timestamp"),
                "last_seen": a.get("timestamp"),
            }
        g = groups[key]
        g["count"] += 1
        if a.get("src_ip"):
            g["src_ips"].add(a["src_ip"])
        if a.get("dest_ip"):
            g["dest_ips"].add(a["dest_ip"])
        if a.get("dest_port"):
            g["dest_ports"].add(str(a["dest_port"]))
        ts = a.get("timestamp")
        if ts:
            g["last_seen"] = max(g["last_seen"], ts)
            g["first_seen"] = min(g["first_seen"], ts)
    return list(groups.values())


# ----------------------------------------------------------------------
# 2. Triage - LLM mode
# ----------------------------------------------------------------------
SYSTEM_PROMPT = (
    "You are a Tier-1 SOC analyst assistant. You receive one network "
    "IDS alert (grouped, with a count) and return a concise first-pass "
    "triage. You never invent facts not in the alert. You always reply "
    "with a single JSON object and nothing else."
)

USER_TEMPLATE = """Triage this Suricata alert group and return JSON with exactly these keys:
- "summary": one sentence, plain English, what this alert means
- "priority": one of "Critical", "High", "Medium", "Low", "Informational"
- "verdict": one of "Likely True Positive", "Likely False Positive", "Needs Investigation"
- "mitre": the most relevant MITRE ATT&CK technique ID and name, or "N/A"
- "action": one short recommended next step for a Tier-1 analyst

Alert:
  signature:   {signature}
  category:    {category}
  suricata_severity: {severity}   (1=most severe)
  occurrences: {count}
  source_ips:  {src_ips}
  dest_ips:    {dest_ips}
  dest_ports:  {dest_ports}
"""


def triage_llm(group, api_key, base_url, model):
    """Call an OpenAI-compatible chat API to triage one alert group."""
    user = USER_TEMPLATE.format(
        signature=group["signature"],
        category=group["category"],
        severity=group["severity"],
        count=group["count"],
        src_ips=", ".join(sorted(group["src_ips"])) or "N/A",
        dest_ips=", ".join(sorted(group["dest_ips"])) or "N/A",
        dest_ports=", ".join(sorted(group["dest_ports"])) or "N/A",
    )
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
        "temperature": 0,
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + api_key,
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    content = body["choices"][0]["message"]["content"].strip()
    # The model may wrap JSON in ```json fences; strip them.
    if content.startswith("```"):
        content = content.split("```")[1]
        if content.startswith("json"):
            content = content[4:]
    return json.loads(content)


# ----------------------------------------------------------------------
# 3. Triage - rules mode (no API needed)
# ----------------------------------------------------------------------
def triage_rules(group):
    """Simple keyword heuristic so the tool runs without any API."""
    sig = group["signature"].lower()
    cat = group["category"].lower()

    def has(*words):
        return any(w in sig or w in cat for w in words)

    if has("brute force", "brute-force"):
        return dict(summary="Repeated login attempts against a service - a brute-force attack.",
                    priority="High", verdict="Likely True Positive",
                    mitre="T1110 Brute Force",
                    action="Block the source IP; confirm no successful login in host logs.")
    if has("sql injection", "sqli"):
        return dict(summary="A SQL injection pattern was sent to a web application.",
                    priority="High", verdict="Likely True Positive",
                    mitre="T1190 Exploit Public-Facing Application",
                    action="Review web/app logs for data access; patch and use parameterized queries.")
    if has("cross site scripting", "xss", "script tag"):
        return dict(summary="A cross-site scripting (script-injection) attempt against a web app.",
                    priority="High", verdict="Likely True Positive",
                    mitre="T1059 Command and Scripting Interpreter",
                    action="Check if input is reflected unencoded; add output encoding/WAF.")
    if has("scan", "sweep"):
        return dict(summary="Reconnaissance - a host is probing ports/services.",
                    priority="Medium", verdict="Likely True Positive",
                    mitre="T1046 Network Service Discovery",
                    action="Identify the source; if external/unexpected, block and watch for follow-up.")
    if has("invalid checksum", "decode"):
        return dict(summary="Protocol decode/checksum event - almost always benign (checksum offloading).",
                    priority="Informational", verdict="Likely False Positive",
                    mitre="N/A",
                    action="Suppress this signature if it is confirmed lab/offload noise.")
    if has("hostname", "dhcp", "privacy"):
        return dict(summary="Informational - a device announced identifying info (e.g. a tool hostname) on the network.",
                    priority="Low", verdict="Needs Investigation",
                    mitre="N/A",
                    action="Confirm the device is authorized; low priority on its own.")
    # Default
    sev = group.get("severity")
    pri = "High" if sev == 1 else "Medium" if sev == 2 else "Low"
    return dict(summary="Alert fired; no specific heuristic matched - review manually.",
                priority=pri, verdict="Needs Investigation", mitre="N/A",
                action="Review the signature and surrounding traffic.")


# ----------------------------------------------------------------------
# 4. Report
# ----------------------------------------------------------------------
def build_report(results, mode):
    lines = []
    lines.append("# AI-Assisted Alert Triage Report")
    lines.append("")
    lines.append(f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"- Triage engine: {mode}")
    lines.append(f"- Unique alerts triaged: {len(results)}")
    lines.append("")
    # Priority order for sorting
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    results = sorted(results, key=lambda r: order.get(r["triage"]["priority"], 9))

    lines.append("## Summary table")
    lines.append("")
    lines.append("| Priority | Verdict | Count | Signature | MITRE |")
    lines.append("|---|---|---|---|---|")
    for r in results:
        t = r["triage"]
        lines.append(f"| {t['priority']} | {t['verdict']} | {r['count']} | "
                     f"{r['signature']} | {t.get('mitre','N/A')} |")
    lines.append("")

    lines.append("## Detail")
    lines.append("")
    for r in results:
        t = r["triage"]
        lines.append(f"### [{t['priority']}] {r['signature']}")
        lines.append(f"- **Summary:** {t['summary']}")
        lines.append(f"- **Verdict:** {t['verdict']}")
        lines.append(f"- **MITRE:** {t.get('mitre','N/A')}")
        lines.append(f"- **Recommended action:** {t['action']}")
        lines.append(f"- **Seen:** {r['count']} time(s) | "
                     f"source(s): {', '.join(sorted(r['src_ips'])) or 'N/A'} "
                     f"-> dest(s): {', '.join(sorted(r['dest_ips'])) or 'N/A'} "
                     f"port(s): {', '.join(sorted(r['dest_ports'])) or 'N/A'}")
        lines.append("")
    return "\n".join(lines)


# ----------------------------------------------------------------------
# 5. Main
# ----------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="AI-assisted triage for Suricata eve.json alerts")
    ap.add_argument("eve", help="path to eve.json")
    ap.add_argument("-o", "--out", default="triage_report.md", help="output report file")
    ap.add_argument("--model", default=os.environ.get("TRIAGE_MODEL", "gpt-4o-mini"),
                    help="LLM model name (LLM mode)")
    ap.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"),
                    help="OpenAI-compatible base URL (use http://localhost:11434/v1 for Ollama)")
    ap.add_argument("--rules", action="store_true", help="force rules mode (no API)")
    args = ap.parse_args()

    api_key = os.environ.get("OPENAI_API_KEY")
    use_llm = bool(api_key) and not args.rules

    alerts = load_alerts(args.eve)
    if not alerts:
        print("No alert events found in", args.eve)
        sys.exit(1)
    groups = group_alerts(alerts)

    mode = f"LLM ({args.model})" if use_llm else "rule-based heuristic"
    print(f"Loaded {len(alerts)} alert events -> {len(groups)} unique signatures.")
    print(f"Triage engine: {mode}\n")

    results = []
    for g in groups:
        if use_llm:
            try:
                t = triage_llm(g, api_key, args.base_url, args.model)
            except Exception as e:
                print(f"  LLM failed on '{g['signature']}' ({e}); using rules.")
                t = triage_rules(g)
        else:
            t = triage_rules(g)
        # normalise missing keys
        for k in ("summary", "priority", "verdict", "mitre", "action"):
            t.setdefault(k, "N/A")
        g["triage"] = t
        results.append(g)
        print(f"  [{t['priority']:<13}] {g['signature']}")

    report = build_report(results, mode)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(report)
    print(f"\nReport written to {args.out}")


if __name__ == "__main__":
    main()
