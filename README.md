# AI-Assisted Alert Triage

A Python tool that reads **Suricata `eve.json`** alerts and produces a Tier-1 SOC
**first-pass triage** for each unique alert: a plain-English summary, a priority,
a true/false-positive verdict, a MITRE ATT&CK technique, and a recommended action.

It is the "AI analyst assistant" layer on top of my [Suricata IDS + Wazuh SIEM lab](https://github.com/asifnewyork2020/suricata-ids-lab):
the IDS/SIEM detect; this tool helps an analyst **prioritise and decide** faster.

---

## What it does

```
eve.json (alerts)  ->  group duplicates  ->  triage each  ->  triage_report.md
```

For every unique signature it outputs:

| Field | Example |
|---|---|
| Priority | High |
| Verdict | Likely True Positive |
| Summary | "Repeated login attempts against a service — a brute-force attack." |
| MITRE | T1110 Brute Force |
| Action | "Block the source IP; confirm no successful login in host logs." |

Sample output is in [`triage_report.md`](triage_report.md) (generated from [`sample_eve.json`](sample_eve.json)).

---

## Two modes

**Rules mode (default, no API, runs anywhere):**
```bash
python3 ai_triage.py /var/log/suricata/eve.json --rules
```
A built-in keyword heuristic. Good for a zero-cost demo and as a fallback.

**LLM mode (an AI model writes the triage):**
```bash
# Option A - a hosted API (OpenAI-compatible)
export OPENAI_API_KEY="sk-..."
python3 ai_triage.py /var/log/suricata/eve.json --model gpt-4o-mini

# Option B - a local model, free, no key (Ollama)
export OPENAI_API_KEY="ollama"            # any non-empty value
export OPENAI_BASE_URL="http://localhost:11434/v1"
python3 ai_triage.py /var/log/suricata/eve.json --model llama3
```
If the LLM call fails, the tool automatically falls back to rules mode for that alert.

No third-party packages are required — Python 3 standard library only.

---

## Running it on the lab

On the sensor, after generating some alerts:
```bash
python3 ai_triage.py /var/log/suricata/eve.json -o triage_report.md
cat triage_report.md
```
(If `eve.json` is large, copy out a recent slice first, e.g. `tail -n 500`.)

---

## Design notes

- **Grouping:** identical signatures are grouped and counted, so the analyst
  triages each *type* once (how a real console deduplicates).
- **Deterministic:** LLM calls use `temperature: 0` and demand a strict JSON
  response, so output is consistent and parseable.
- **Prioritised report:** results are sorted Critical → Informational.

## Honest limitations (important)
- This **augments** an analyst; it does not replace one. It drafts the first
  pass — a human verifies before acting.
- LLMs can be wrong or hallucinate. Treat every verdict as a suggestion.
- Only run it against data you are allowed to process. The lab data here is
  synthetic; do not send sensitive production logs to an external API.

## MITRE ATT&CK context
The tool labels alerts with techniques already exercised in the lab:
T1018, T1046, T1110, T1190, T1059.

---
*Built as part of the Suricata IDS + Wazuh SIEM home lab. Python 3, no dependencies.*
