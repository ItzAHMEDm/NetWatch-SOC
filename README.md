# NetWatch-SOC

[![CI](https://github.com/ItzAHMEDm/NetWatch-SOC/actions/workflows/ci.yml/badge.svg)](https://github.com/ItzAHMEDm/NetWatch-SOC/actions/workflows/ci.yml)

A zero-dependency Python SOC triage CLI that analyses Linux SSH authentication logs and CSV network-flow exports, mapping triggered alerts to **MITRE ATT&CK** techniques.

## Detections & Capabilities
- **SSH Brute-Force Bursts (`T1110`):** Two-pointer sliding-window detection of repeated authentication failures per source IP (default `>= 5` failures within 300 seconds, with dynamic year parsing).
- **Brute-Force to Compromise Correlation (`T1110` -> `T1078`):** Escalates to `CRITICAL` when a successful SSH login (`Accepted password` / `Accepted publickey`) follows repeated failed attempts from the same IP inside the window.
- **Port Scanning (`T1046`):** Flags sources probing `>= 8` distinct destination ports.
- **High-Risk Port / C2 Indicators (`T1571`):** Alerts on connections involving Telnet (`23`), RDP (`3389`), Metasploit (`4444`), `1337`, and IRC (`6667`).
- **Large Outbound Data Spike (`T1048`):** Flags abnormal outbound byte transfers (`>= 10 MB`).
- **False-Positive Suppression (`--allowlist`):** Comma-separated list of trusted scanner or bastion IPs to exclude from alerts.

## Quick Start
Requires Python 3.11+ (standard library only; `pytest` for running unit tests).

```bash
# Analyse sample SSH auth logs and network flow CSV
python netwatch.py --auth-log sample_logs/auth_sample.log --flows sample_logs/flows_sample.csv --out soc_alerts.json

# Suppress known trusted hosts
python netwatch.py --auth-log sample_logs/auth_sample.log --flows sample_logs/flows_sample.csv --allowlist 10.0.0.25 --out soc_alerts.json

# Run unit tests
pytest -v
```

## Example Output (Sample Dataset)
```json
{
  "alert_count": 3,
  "alerts": [
    {
      "severity": "HIGH",
      "rule": "SSH Brute-Force Burst",
      "mitre_attack": "T1110 (Brute Force)",
      "source_ip": "198.51.100.12",
      "count": 5,
      "detail": "5 failed logins within 300s window."
    },
    {
      "severity": "HIGH",
      "rule": "Port Scan / Reconnaissance",
      "mitre_attack": "T1046 (Network Service Discovery)",
      "source_ip": "10.0.0.25",
      "distinct_ports": 8,
      "detail": "Probed 8 distinct destination ports."
    },
    {
      "severity": "HIGH",
      "rule": "High-Risk Port Traffic (Metasploit/Reverse Shell)",
      "mitre_attack": "T1571 (Non-Standard Port)",
      "source_ip": "10.0.0.40",
      "dst_port": 4444,
      "count": 1,
      "detail": "1 connection(s) observed on port 4444 (Metasploit/Reverse Shell)."
    }
  ]
}
```

## Repository Structure
- `netwatch.py` — Core CLI, sliding-window auth-log correlator, CSV network-flow detector, and JSON reporter.
- `test_netwatch.py` — `pytest` unit tests covering `T1110`, `T1078` escalation, `--allowlist`, port scans, C2 ports, and data spikes.
- `sample_logs/` — Synthetic syslog and CSV flow datasets for offline testing.
- `.github/workflows/ci.yml` — Automated CI running `pytest` across Python 3.11 and 3.12.

## License & Scope
Released under the [MIT License](LICENSE). Tested exclusively on synthetic lab logs in isolated environments.

Built by **Muhammad Ahmed** — BSc (Hons) Cyber Security & Digital Forensics, Leeds Beckett University ([ahmedmuhammad.me](https://ahmedmuhammad.me)).
