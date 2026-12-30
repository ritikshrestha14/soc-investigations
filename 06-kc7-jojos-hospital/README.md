# SOC Investigation: Jojo's Hospital — A Ransomware Investigation (KC7)

![Jojo's Hospital Completion Badge](screenshots/jojos-hospital-completion-badge.png)

> **Note:** Contains spoilers and KQL queries from the KC7 *Jojo's Hospital: A Ransomware Investigation* training scenario (fictional dataset: Jojo's Hospital).

**Module Details**
- **Platform:** KC7 Cyber (Security Analyst I)
- **Score:** 610 pts (61/61 solved)
- **Time:** 2h 45m
- **Focus:** Ransomware triage, initial access via phishing (`.docx`), Cobalt Strike C2 beaconing, internal discovery, data staging & exfiltration (`patient_data_exporter.exe`, `curl -T`), and Passive DNS pivoting.

## Executive Summary
Investigated a ransomware and data extortion incident at **Jojo's Hospital** (`jojoshospital[.]org`) that resulted in **6,420 `.encrypted` files** across **321 hosts**. Traced the initial intrusion to a phishing campaign using `raisinkanes[.]com` delivering **`Raisin_Kane_Promo_Offer.docx`** (downloaded 24 times across the network). On **`RQJQ-MACHINE`** (`evbrowne`), opening the document in `WINWORD.EXE` dropped **`C:\ProgramData\cobaltstrike.exe`**, which beaconed to **`93.238.22[.]122:50050`** and executed discovery commands (`systeminfo`, `ipconfig /all`, `netstat -an`, `net user`, `net view`). The attacker later pivoted to Senior IT Administrator **Anthony Davis** (`andavis`, **`AMFB-MACHINE`**, `10.10.0.1`), established a Cobalt Strike beacon to **`93.238.22[.]123:50050`**, ran **`advanced-ip-scanner.exe /silent`**, exported patient data with **`patient_data_exporter.exe`**, exfiltrated `.zip` archives via **`curl -T`** to **`secure-health-access[.]com`**, and dropped the ransom note **`We_Have_Your_Data_Pay_Up.txt`**.

---

## 1. Ransomware Impact Scoping & Patient Zero Host (`AMFB-MACHINE`)

### 01. Total Encrypted Files (6,420)
![Encrypted Files Count](screenshots/01-encrypted-files-count.png)

### 02. Total Affected Hosts (321)
![Encrypted Hosts Count](screenshots/02-encrypted-hosts-count.png)

### 03. Ransom Note Creation (`We_Have_Your_Data_Pay_Up.txt`)
![Ransom Note Creation](screenshots/03-ransom-note-creation.png)

### 04. Ransom Note File Count (1)
![Ransom Note Count](screenshots/04-ransom-note-count.png)

### 05. Host Containing Ransom Note (`AMFB-MACHINE`)
![Ransom Note Host](screenshots/05-ransom-note-host.png)

### 06. Employee Lookup — Anthony Davis (`andavis`, `10.10.0.1`)
![Employee Anthony Davis](screenshots/06-employee-anthony-davis.png)

### 07. `AMFB-MACHINE` Process Events Timeline (June 17, 2024)
![AMFB Process Events Timeline](screenshots/07-amfb-process-events-timeline.png)

### 08. `AMFB-MACHINE` Process Events Count (14)
![AMFB Process Events Count](screenshots/08-amfb-process-events-count.png)

---

## 2. Data Staging, Exfiltration & Attacker Infrastructure

### 09. `cmd.exe /c copy` Command Matching `"ransomer"`
![AMFB Ransomer Copy Cmd](screenshots/09-amfb-ransomer-copy-cmd.png)

### 10. `patient_data_exporter.exe` Exporting Patient Data Archive
![Patient Data Exporter Execution](screenshots/10-patient-data-exporter-execution.png)

### 11. `curl -T` Exfiltration Commands on `AMFB-MACHINE` (3)
![AMFB Curl Exfil Count](screenshots/11-amfb-curl-exfil-count.png)

### 12. Upload of `patient_data_1.zip` to `secure-health-access[.]com`
![Curl Upload Secure Health Access](screenshots/12-curl-upload-secure-health-access.png)

### 13. Outbound Download of `patient_data_exporter.exe` (`10.10.0.1`)
![Outbound Download Exporter](screenshots/13-outbound-download-exporter.png)

### 14. Passive DNS Record Count — `secure-health-access[.]com` (8)
![Passive DNS Secure Health Count](screenshots/14-passivedns-secure-health-count.png)

### 15. Distinct IPs Resolving `secure-health-access[.]com` (2)
![Passive DNS Secure Health IP Count](screenshots/15-passivedns-secure-health-ip-count.png)

### 16. Resolved IPs (`203.0.113[.]1`, `203.0.113[.]2`)
![Passive DNS Secure Health IPs](screenshots/16-passivedns-secure-health-ips.png)

### 17. IP Pivot — Related Domains (`secure-health-access[.]com`, `emr-help[.]net`)
![Passive DNS IP Pivot Domains](screenshots/17-passivedns-ip-pivot-domains.png)

### 18. Inbound Traffic from Attacker IPs (37 Records)
![Inbound Attacker IPs Count](screenshots/18-inbound-attacker-ips-count.png)

### 19. Inbound Request Containing `"bypass"` from `203.0.113[.]2`
![Inbound Bypass URL](screenshots/19-inbound-bypass-url.png)

### 20. Unauthorized `MAIL-SERVER01` Login for `andavis` (`203.0.113[.]1`)
![Auth Andavis Mail Server01](screenshots/20-auth-andavis-mail-server01.png)

### 21. Employee Verification — `andavis` (Senior IT Administrator)
![Employee Andavis Lookup](screenshots/21-employee-andavis-lookup.png)

---

## 3. Initial Access (`raisinkanes[.]com` & `RQJQ-MACHINE`)

### 22. Outbound Requests to `raisinkanes[.]com` (26)
![Outbound RaisinKanes Count](screenshots/22-outbound-raisinkanes-count.png)

### 23. Unique Internal IPs Visiting `raisinkanes[.]com` (24)
![Outbound RaisinKanes Unique IPs](screenshots/23-outbound-raisinkanes-unique-ips.png)

### 24. Suspicious Lure URLs (`raisinkanes[.]com` & `nothing-to-see-here`)
![Outbound RaisinKanes URLs](screenshots/24-outbound-raisinkanes-urls.png)

### 25. Downloads of `Raisin_Kane_Promo_Offer.docx` (24 Records)
![Raisin Kane Docx Downloads](screenshots/25-raisin-kane-docx-downloads.png)

### 26. `FileCreationEvents` on `RQJQ-MACHINE` (65 Records)
![RQJQ Machine File Creations](screenshots/26-rqjq-machine-file-creations.png)

### 27. Initial Lure Download on `RQJQ-MACHINE` (`evbrowne`)
![RQJQ Machine Docx Creation](screenshots/27-rqjq-machine-docx-creation.png)

---

## 4. Cobalt Strike Execution, Discovery & Lateral Pivot

### 28. `cobaltstrike.exe` Dropped in `C:\ProgramData\` (`RQJQ-MACHINE`)
![RQJQ Cobalt Strike Dropped](screenshots/28-rqjq-cobaltstrike-dropped.png)

### 29. `WINWORD.EXE` Opening `Raisin_Kane_Promo_Offer.docx`
![RQJQ Winword Open Docx](screenshots/29-rqjq-winword-open-docx.png)

### 30. Cobalt Strike C2 Beacon (`93.238.22[.]122:50050`)
![RQJQ Cobalt Strike C2 Connect](screenshots/30-rqjq-cobaltstrike-c2-connect.png)

### 31. Host & Network Discovery Commands on `RQJQ-MACHINE`
![RQJQ Discovery Commands](screenshots/31-rqjq-discovery-commands.png)

### 32. Cobalt Strike C2 Beacon on `AMFB-MACHINE` (`93.238.22[.]123:50050`)
![AMFB Cobalt Strike C2 Connect](screenshots/32-amfb-cobaltstrike-c2-connect.png)

### 33. Internal Scanning via `advanced-ip-scanner.exe /silent`
![AMFB Advanced IP Scanner](screenshots/33-amfb-advanced-ip-scanner.png)

---

## Indicators of Compromise (IoCs)
| Type | Value (Defanged) | Context |
|---|---|---|
| IP | `93.238.22[.]122:50050` | Cobalt Strike C2 from `RQJQ-MACHINE` |
| IP | `93.238.22[.]123:50050` | Cobalt Strike C2 from `AMFB-MACHINE` |
| IP | `203.0.113[.]1` / `203.0.113[.]2` | Attacker hosting, `MAIL-SERVER01` login, & inbound `bypass` request |
| Domain | `secure-health-access[.]com` | Exfiltration upload destination & `patient_data_exporter.exe` host |
| Domain | `emr-help[.]net` | Related attacker infrastructure on `203.0.113[.]1` / `.2` |
| Domain | `raisinkanes[.]com` | Phishing domain hosting `Raisin_Kane_Promo_Offer.docx` |
| File | `Raisin_Kane_Promo_Offer.docx` | Initial phishing lure downloaded across 24 hosts |
| File | `C:\ProgramData\cobaltstrike.exe` | Post-exploitation beacon dropped by `WINWORD.EXE` / `explorer.exe` |
| File | `patient_data_exporter.exe` | Custom staging utility exporting `\\jojos-hospital-server\important_data\old-patient-data` |
| File | `advanced-ip-scanner.exe` | Silent internal network scanner run on `AMFB-MACHINE` |
| File | `We_Have_Your_Data_Pay_Up.txt` | Ransom note dropped on `AMFB-MACHINE` |
