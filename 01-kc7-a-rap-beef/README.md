# SOC Investigation: A Rap Beef (KC7)

> **Note:** Contains spoilers and KQL queries from the KC7 *A Rap Beef* training scenario (fictional dataset: Owl Records).

**Module Details**
- **Platform:** KC7 Cyber (Security Analyst I)
- **Score:** 950 pts (36 questions)
- **Tools:** KQL (Azure Data Explorer / KC7)

## Executive Summary
Investigated unauthorized access targeting **Owl Records** (`owl-records[.]com`). Using KQL across employee, network, passive DNS, email, and authentication logs, I traced an attacker operating from `18.66.52[.]227` who bypassed security questions for employee **Dwake Audrey** (`dwaudrey`), operated phishing infrastructure at `betterlyrics4u[.]com`, compromised `dwaudrey` on `MAIL-SERVER01`, and searched internal mail for sensitive information.

## Investigation Queries & Findings

### 1. Identifying the CEO
*Why:* Establish the executive target profile in the `Employees` table.

```kql
Employees
| where role == "CEO"
```

*Finding:* CEO is **Sean Crater** (`sean_crater[@]owl-records[.]com`, internal IP `10.10.0.2`, username `secrater`).

![CEO Lookup](screenshots/01-ceo-lookup.png)

### 2. Inbound Attacker Timeline
*Why:* Review all inbound requests from suspicious IP `18.66.52[.]227` on `2024-04-10`.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where src_ip has "18.66.52.227"
```

*Finding:* Identified 19 `GET` requests from `18.66.52[.]227` returning HTTP `200`.

![Inbound Attacker Timeline](screenshots/02-inbound-attacker-timeline.png)

### 3. Inspecting Requested URLs
*Why:* Enumerate what pages and endpoints the attacker accessed.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where src_ip has "18.66.52.227"
| project url
```

*Finding:* Observed searches for artist contact info, a password-reset request for `dwaubrey`, and a security-questions submission URL.

![Inbound Attacker URLs](screenshots/03-inbound-attacker-urls.png)

### 4. Security Questions Bypass
*Why:* Isolate the exact request containing the security question answers.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where url has_any("washington", "fluffy")
| where src_ip has "18.66.52.227"
```

*Finding:* Confirmed a successful (`200`) `GET` request at `2024-04-10 13:02:47` submitting `Washington` and `Fluffy`.

![Security Questions Bypass](screenshots/04-security-questions-bypass.png)

### 5. Passive DNS Pivot on Attacker IP
*Why:* Find domains resolving to `18.66.52[.]227`.

```kql
PassiveDns
| where ip == "18.66.52.227"
```

*Finding:* `18.66.52[.]227` resolved to **`betterlyrics4u[.]com`** across 10 records (April 7–9, 2024).

![Passive DNS IP Pivot](screenshots/05-passivedns-ip-pivot.png)

### 6. Identifying Phishing Emails
*Why:* Search inbound email logs for the attacker's domain.

```kql
Email
| where link has "betterlyrics4u.com"
```

*Finding:* Found 13 emails containing `betterlyrics4u[.]com` links (including messages sent from `wemakebeatz[@]gmail[.]com` and `ghostwritersanonymous...`).

![Phishing Emails](screenshots/06-phishing-emails-betterlyrics4u.png)

### 7. Mapping Targeted Employees
*Why:* Match phishing recipients to internal employee records and IP addresses.

```kql
let _targets = Email
| where link has "betterlyrics4u.com"
| distinct recipient;
Employees
| where email_addr in (_targets)
```

*Finding:* Identified 10 targeted employees, including **Dwake Audrey** (`dwake_audrey[@]owl-records[.]com`, internal IP `10.10.0.5`).

![Targeted Employees](screenshots/07-targeted-employees.png)

### 8. Confirming Phishing Link Click
*Why:* Check outbound network traffic to see if Dwake Audrey clicked the link.

```kql
OutboundNetworkEvents
| where url == "[http://betterlyrics4u.com/share/online/published/enter](http://betterlyrics4u.com/share/online/published/enter)"
| where src_ip == "10.10.0.5"
```

*Finding:* Confirmed `10.10.0.5` sent a `GET` request to the phishing URL on `2024-04-15 12:03:12`.

![Outbound Phishing Click](screenshots/08-outbound-phishing-click.png)

### 9. Confirming Compromised Account Login
*Why:* Check if the attacker IP authenticated as `dwaudrey`.

```kql
AuthenticationEvents
| where username == "dwaudrey"
| where src_ip == "18.66.52.227"
```

*Finding:* Confirmed **Successful Login** for `dwaudrey` on **`MAIL-SERVER01`** from `18.66.52[.]227` at `2024-04-15 13:03:12` (1 hour after the click).

![Auth Compromised Login](screenshots/09-auth-compromised-login.png)

### 10. Post-Compromise Mail Access
*Why:* Determine what actions the attacker performed after accessing `dwaudrey`'s mailbox.

```kql
InboundNetworkEvents
| where timestamp between (datetime("2024-04-12T00:00:00") .. datetime("2024-05-01T00:00:00"))
| where url has "dwaudrey"
| where src_ip has "18.66.52.227"
```

*Finding:* Attacker searched `dwaudrey`'s mailbox for `scandal`, `confidential`, `leak`, `secret`, and `sensitive`, browsed `drafts/` and `internal_communications/`, and accessed `/mail/readmail`.

![Post-Compromise Mail Access](screenshots/10-post-compromise-mail-access.png)

## Indicators of Compromise (IoCs)
| Type | Value (Defanged) | Context |
|---|---|---|
| IP | `18.66.52[.]227` | Attacker IP (recon, hosting, unauthorized login) |
| Domain | `betterlyrics4u[.]com` | Phishing domain linked to attacker IP |
| Email | `wemakebeatz[@]gmail[.]com` | Phishing email sender (blocked) |
| Host | `MAIL-SERVER01` | Target mail server accessed by attacker |
| Account | `dwaudrey` (`10.10.0.5`) | Compromised employee account |

## Recommended Remediation
1. Reset credentials, revoke active sessions, and enforce MFA for `dwaudrey` and all 10 targeted employees.
2. Block `18.66.52[.]227` and `betterlyrics4u[.]com` at the firewall, DNS, and email gateway levels.
3. Replace knowledge-based security questions with phishing-resistant MFA and alert on impossible-travel/external logins to `MAIL-SERVER01`.
