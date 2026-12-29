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

### 11. Editorial Intern — Ronnie McLovin (`romclovin`, `A37A-DESKTOP`)
