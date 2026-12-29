# SOC Investigation: A Scandal in Valdoria (KC7)

![A Scandal in Valdoria Completion Badge](screenshots/valdoria-completion-badge.png)

> **Note:** Contains spoilers and KQL queries from the KC7 *A Scandal in Valdoria: A Political Mystery* training scenario (fictional dataset: Valdorian Times).

**Module Details**
- **Platform:** KC7 Cyber (Security Analyst I)
- **Score:** 2,470 pts (80/80 solved)[cite: 48]
- **Time:** 3h 14m[cite: 48]
- **Focus:** Spear-phishing, `.ps1` persistence, `plink.exe` reverse SSH tunnels, host discovery, document tampering, `7z.exe` staging, and `curl` exfiltration.

## Executive Summary
Investigated a multi-host intrusion at **Valdorian Times** (`valdoriantimes[.]news`) targeting Senior Editor **Sonia Gose** (`UL0M-MACHINE`, `10.10.0.3`) and Editorial Intern **Ronnie McLovin** (`A37A-DESKTOP`, `10.10.0.19`). Attackers delivered malicious recruitment-themed lures (`newspaper_jobs[@]gmail[.]com` and `valdorias_best_recruiter[@]gmail[.]com`), leading to weaponized `.docx` downloads, `hacktivist_manifesto.ps1` dropped in `C:\ProgramData\`, and reverse SSH tunnels established via `plink.exe` to external IPs (`136.130.190[.]181` and `168.57.191[.]100`). On `A37A-DESKTOP`, the attacker downloaded `fakestory.docx` from `hire-recruit[.]org`, moved/renamed it before it was emailed to **Clark Kent** (`URGENT: Final OpEd...`), and later staged data with `7z.exe` before exfiltrating via `curl`.

---

## 1. Environment Scoping & Initial Pivots

### 01. Employee Roster Sample
![Employees Sample](screenshots/01-employees-sample.png)

### 02. Total Employee Count (100)[cite: 20]
![Employees Count](screenshots/02-employees-count.png)

### 03. Editorial Director — Nene Leaks (`10.10.0.17`)[cite: 21]
![Editorial Director Nene Leaks](screenshots/03-editorial-director-nene-leaks.png)

### 04. Emails Received by Nene Leaks (18)[cite: 22]
![Nene Leaks Email Count](screenshots/04-nene-leaks-email-count.png)

### 05. Distinct Senders from `weprinturstuff.com` (100)[cite: 23]
![WePrintUrStuff Senders Count](screenshots/05-weprinturstuff-senders-count.png)

### 06. Distinct Outbound URLs — Lois (`10.10.0.22`) (62)[cite: 24]
![Lois Outbound URLs Count](screenshots/06-lois-outbound-urls-count.png)

### 07. Passive DNS Domains Containing `hire` (6)[cite: 25]
![Passive DNS Hire Domains Count](screenshots/07-passivedns-hire-domains-count.png)

### 08. Passive DNS Resolution for `jobhire[.]org` (`191.7.248[.]112`)[cite: 26]
![Passive DNS Jobhire IP](screenshots/08-passivedns-jobhire-org-ip.png)

### 09. Outbound Network Events — Employees Named Mary (58)[cite: 27]
![Mary Outbound Network Count](screenshots/09-mary-outbound-network-count.png)

### 10. Authentication Events — Employees Named Mary (70)[cite: 18]
![Mary Auth Events Count](screenshots/10-mary-auth-events-count.png)

### 11. Editorial Intern — Ronnie McLovin (`romclovin`, `A37A-DESKTOP`)[cite: 29]
![Editorial Intern Ronnie McLovin](screenshots/11-editorial-intern-ronnie-mclovin.png)

### 12. Emails Received by Clark Kent (21)[cite: 30]
![Clark Kent Email Count](screenshots/12-clark-kent-email-count.png)

### 13. Clark Kent Inbox — `URGENT: Final OpEd...` from Ronnie McLovin[cite: 31]
![Clark Kent Emails Ronnie OpEd](screenshots/13-clark-kent-emails-ronnie-oped.png)

### 14. Sonia Gose Role — Senior Editor[cite: 32]
![Sonia Gose Role](screenshots/14-sonia-gose-role.png)

---

## 2. Compromise of Sonia Gose (`UL0M-MACHINE`)

### 15. Phishing Email from `newspaper_jobs[@]gmail[.]com`[cite: 33]
![Sonia Phishing Email](screenshots/15-sonia-phishing-email.png)

### 16. Outbound Click to `promotionrecruit[.]com` (`10.10.0.3`)[cite: 34]
![Sonia Outbound Click](screenshots/16-sonia-outbound-click.png)

### 17. Weaponized Document Download (`Valdorian_Times_Editorial_Offer_Letter.docx`)[cite: 36]
![Sonia Docx Download](screenshots/17-sonia-docx-download.png)

### 18. PowerShell Script Dropped (`hacktivist_manifesto.ps1`)[cite: 37]
![Sonia PS1 Dropped](screenshots/18-sonia-ps1-dropped.png)

### 19. `ProcessEvents` Hits for `hacktivist_manifesto.ps1` (3)[cite: 28]
![Sonia PS1 Process Count](screenshots/19-sonia-ps1-process-count.png)

### 20. `plink.exe` Reverse SSH Tunnel to `136.130.190[.]181`[cite: 39]
![Sonia Plink Reverse Tunnel](screenshots/20-sonia-plink-reverse-tunnel.png)

### 21. Discovery Commands Executed on `UL0M-MACHINE` (5)[cite: 40]
![Sonia Discovery Commands Count](screenshots/21-sonia-discovery-commands-count.png)

---

## 3. Compromise of Ronnie McLovin (`A37A-DESKTOP`)

### 22. Emails Sent by `valdorias_best_recruiter[@]gmail[.]com` (18)[cite: 41]
![Recruiter Phishing Email Count](screenshots/22-recruiter-phishing-email-count.png)

### 23. Phishing Email to `ronnie_mclovin[@]valdoriantimes[.]news`[cite: 42]
![Ronnie Phishing Email](screenshots/23-ronnie-phishing-email.png)

### 24. Outbound Click to `promotionrecruit[.]org` (`10.10.0.19`)[cite: 43]
![Ronnie Outbound Click](screenshots/24-ronnie-outbound-click.png)

### 25. `WINWORD.EXE` Opening `Editorial_J0b_Openings_2024.docx`[cite: 44]
![Ronnie Winword Open Docx](screenshots/25-ronnie-winword-open-docx.png)

### 26. Document Download via `firefox.exe` (`Editorial_J0b_Openings_2024.docx`)[cite: 45]
![Ronnie Docx Download](screenshots/26-ronnie-docx-download.png)

### 27. `.ps1` Scripts Dropped on `A37A-DESKTOP` (2)[cite: 46]
![Ronnie PS1 Dropped](screenshots/27-ronnie-ps1-dropped.png)

### 28. `plink.exe` Reverse SSH Tunnel to `168.57.191[.]100`[cite: 47]
![Ronnie Plink Reverse Tunnel](screenshots/28-ronnie-plink-reverse-tunnel.png)

### 29. Discovery Commands Executed on `A37A-DESKTOP` (5)[cite: 38]
![Ronnie Discovery Commands Count](screenshots/29-ronnie-discovery-commands-count.png)

---

## 4. Story Tampering, Persistence & Data Exfiltration

### 30. Outbound Download of `fakestory.docx` from `hire-recruit[.]org`[cite: 49]
![Ronnie Fakestory Download URL](screenshots/30-ronnie-fakestory-download-url.png)

### 31. `fakestory.docx` File Creation on `A37A-DESKTOP`[cite: 50]
![Ronnie Fakestory File Creation](screenshots/31-ronnie-fakestory-file-creation.png)

### 32. `cmd.exe` Moving `fakestory.docx` (`2024-01-31 10:26:20`)[cite: 51]
![Ronnie Fakestory Move Cmd](screenshots/32-ronnie-fakestory-move-cmd.png)

### 33. Email Sent to Clark Kent (`URGENT: Final OpEd Dra...`, `2024-01-31 11:11:12`)[cite: 52]
![Ronnie Email Clark Kent OpEd](screenshots/33-ronnie-email-clark-kent-oped.png)

### 34. Persistence Processes Spawned on `2024-01-21` (`svchost.exe`, `powershell.exe`)[cite: 53]
![Ronnie Jan 21 Persistence Processes](screenshots/34-ronnie-jan21-persistence-processes.png)

### 35. `7z.exe` Archive Staging & `curl -F` Exfiltration[cite: 54]
![Ronnie 7z Staging Curl Exfil](screenshots/35-ronnie-7z-staging-curl-exfil.png)

---

## Indicators of Compromise (IoCs)
| Type | Value (Defanged) | Context |
|---|---|---|
| IP | `136.130.190[.]181` | `plink.exe` reverse SSH tunnel C2 from `UL0M-MACHINE`[cite: 39] |
| IP | `168.57.191[.]100` | `plink.exe` reverse SSH tunnel C2 from `A37A-DESKTOP`[cite: 47] |
| IP | `191.7.248[.]112` | Resolved IP for `jobhire[.]org`[cite: 26] |
| Domain | `promotionrecruit[.]com` / `promotionrecruit[.]org` | Hosted malicious `.docx` lures[cite: 34, 43] |
| Domain | `hire-recruit[.]org` | Hosted `fakestory.docx`[cite: 49] |
| Email | `newspaper_jobs[@]gmail[.]com` | Phishing sender targeting Sonia Gose[cite: 33] |
| Email | `valdorias_best_recruiter[@]gmail[.]com` | Phishing sender targeting Ronnie McLovin (18 total emails)[cite: 41, 42] |
| File | `hacktivist_manifesto.ps1` | Dropped in `C:\ProgramData\` on both hosts[cite: 37, 46] |
| File | `Valdorian_Times_Editorial_Offer_Letter.docx` | Initial lure downloaded on `UL0M-MACHINE`[cite: 36] |
| File | `Editorial_J0b_Openings_2024.docx` | Initial lure downloaded on `A37A-DESKTOP`[cite: 45] |
| File | `fakestory.docx` | Disinformation document moved and emailed internally[cite: 50, 51, 52] |
