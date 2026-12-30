# SOC Investigations & Threat Hunting

Hands-on SOC investigations, KQL threat-hunting incident reports, and defanged IoCs.

## Completed Investigations

| # | Scenario | Platform | Key Skills | Score | Status | Write-Up |
|---|---|---|---|---|---|---|
| 01 | A Rap Beef | KC7 Cyber (Security Analyst I) | KQL, Passive DNS, Email Triage, Auth Logs | 950 pts | Completed | [View Report](./01-kc7-a-rap-beef/README.md) |
| 02 | KQL 101 | KC7 Cyber (Security Analyst I) | KQL Fundamentals, Pivoting, `distinct`, Counting | 1645 pts (30/30) | Completed | [View Notes](./02-kc7-kql-101/README.md) |
| 03 | CloutHaus | KC7 Cyber (Security Analyst I) | KQL, BEC Triage, Passive DNS, Email Exfiltration | Completed | Completed | [View Report](./03-kc7-clouthaus/README.md) |
| 04 | VirusTotal Fundamentals | KC7 Cyber (Security Analyst I) | Hash/Domain Triage, YARA Rules, Indicator Pivoting | 2620 pts (43/43) | Completed | [View Notes](./04-kc7-virustotal-fundamentals/README.md) |
| 05 | A Scandal in Valdoria | KC7 Cyber (Security Analyst I) | KQL, `plink.exe` Tunneling, `.ps1` Persistence, `7z` Staging, `curl` Exfil | 2470 pts (80/80) | Completed | [View Report](./05-kc7-a-scandal-in-valdoria/README.md) |
| 06 | Jojo's Hospital | KC7 Cyber (Security Analyst I) | KQL, Ransomware Triage, Cobalt Strike C2, `curl -T` Exfil | 610 pts (61/61) | Completed | [View Report](./06-kc7-jojos-hospital/README.md) |


## Detection Engineering
- [**Sigma Rules (`./sigma-rules/`)**](./sigma-rules/README.md) — Vendor-agnostic YAML detections written from the *CloutHaus*, *A Scandal in Valdoria*, and *Jojo's Hospital* investigations.
