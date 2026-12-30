# Sigma Detection Rules

Custom **Sigma** (YAML) detection rules developed directly from attacker behaviors, persistence mechanisms, and exfiltration techniques investigated across the KC7 modules in this repository.

## Why Sigma?
Sigma is a generic, vendor-agnostic signature format for SIEM systems. Writing detection logic once in YAML allows teams to version-control detections in Git and translate them into platform-specific queries (Microsoft Sentinel **KQL**, Splunk **SPL**, Elastic **EQL**, etc.) without vendor lock-in.

## Rules Index

| Rule File | Source Investigation | Technique Detected | MITRE ATT&CK | Severity |
|---|---|---|---|---|
| [`clouthaus_financial_email_forwarding.yml`](./clouthaus_financial_email_forwarding.yml) | *CloutHaus* | Forwarded emails referencing sensitive financial terms (`bank statement`, `tax`) | Exfiltration | Medium |
| [`valdoria_plink_reverse_ssh.yml`](./valdoria_plink_reverse_ssh.yml) | *A Scandal in Valdoria* | `plink.exe` establishing a reverse SSH tunnel (`-R`, `-ssh`) | Command & Control | High |
| [`valdoria_7z_archive_staging.yml`](./valdoria_7z_archive_staging.yml) | *A Scandal in Valdoria* | Command-line `.7z` archive creation via `7z.exe` (`a`, `-t7z`) | Collection | Medium |
| [`jojos_curl_upload_exfil.yml`](./jojos_curl_upload_exfil.yml) | *Jojo's Hospital* | File upload exfiltration via `curl -T` | Exfiltration | High |
| [`jojos_winword_programdata_exec.yml`](./jojos_winword_programdata_exec.yml) | *Jojo's Hospital* | `WINWORD.EXE` spawning an executable from `C:\ProgramData\` | Execution | Critical |

## How These Rules Were Developed
1. **Investigation:** Identified suspicious process chains, command-line arguments, and network/email telemetry using KQL during each KC7 lab.
2. **Abstraction:** Stripped out lab-specific indicators (hostnames, usernames, one-off IPs) and generalized the core *behavior*.
3. **Rule Authoring:** Mapped each rule to standard Windows/email log sources, added false-positive considerations for Tier 1 triage, and tagged the relevant MITRE ATT&CK tactic.

## Note on Deployment
These rules are written as portfolio/detection-engineering templates (`status: test`) based on simulated KC7 telemetry. Before deploying into a production SIEM, validate field names against your environment's schema (e.g., Sysmon Event ID 1 or `DeviceProcessEvents`) and tune exclusions for known legitimate admin tools.
