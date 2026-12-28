# SOC Investigation: CloutHaus (KC7)

> **Note:** Contains spoilers and KQL queries from the KC7 *CloutHaus* training scenario (fictional dataset: CloutHaus).

**Module Details**
- **Platform:** KC7 Cyber (Security Analyst I)
- **Focus:** Spear-phishing, MFA gaps, Account Takeover (ATO), Business Email Compromise (BEC), & Email Exfiltration
- **Tools:** KQL (Azure Data Explorer / KC7)

## Executive Summary
Investigated a Business Email Compromise (BEC) and data exfiltration incident targeting **CloutHaus** (`clouthaus[.]com`). An attacker masquerading as a brand partner (`collabs[@]dior-partners[.]com`) sent a phishing email to **Afomiya Storm** (`afomiya_storm[@]clouthaus[.]com`), who did not have MFA enabled. After she clicked `super-brand-offer[.]com/login`, the attacker logged into `MAIL-SERVER01` from `182.45.67[.]89`, performed reconnaissance on `clouthaus[.]com`, and exfiltrated 21 forwarded emails—including payment details, a passport, a bank statement, and tax documents—to `noreply[@]influencer-deals[.]net`.

## Investigation Queries & Findings

### 1. Checking Employee MFA Status
*Why:* Verify whether the targeted employee had multi-factor authentication enabled.

```kql
Employees
| where name contains "Storm"
| distinct mfa_enabled
```

*Finding:* Confirmed **`mfa_enabled` is `False`** for Afomiya Storm[cite: 15].

![Employee MFA Check](screenshots/01-employee-mfa-check.png)

### 2. Identifying the Phishing Email
*Why:* Locate the initial spear-phishing lure sent to Afomiya Storm.

```kql
Email
| where recipient == "afomiya_storm@clouthaus.com"
| where subject contains "exclusive" or links contains "exclusive"
```

*Finding:* Identified `[EXTERNAL] Exclusive Pa...` sent from `collabs[@]dior-partners[.]com` on `2025-04-03 10:41:00` (marked `CLEAN` by email filtering)[cite: 16].

![Phishing Email](screenshots/02-phishing-email.png)

### 3. Confirming Phishing Link Click
*Why:* Check outbound network traffic to verify if the user visited the credential-harvesting URL.

```kql
OutboundNetworkEvents
| where url contains "[https://super-brand-offer.com/login](https://super-brand-offer.com/login)"
```

*Finding:* Confirmed two `GET` requests from internal IP `10.10.0.3` to `super-brand-offer[.]com/login` on `2025-04-03 11:20:00` and `11:20:02`[cite: 17].

![Outbound Phishing Click](screenshots/03-outbound-phishing-click.png)

### 4. Passive DNS Lookup on Phishing Domain
*Why:* Resolve the IP address hosting `super-brand-offer[.]com`.

```kql
PassiveDns
| where domain contains "super-brand-offer.com"
```

*Finding:* `super-brand-offer[.]com` resolved to **`198.51.100[.]12`**[cite: 18].

![Passive DNS Phishing Domain](screenshots/04-passivedns-phishing-domain.png)

### 5. Pivoting on Infrastructure IP (`198.51.100[.]12`)
*Why:* Identify other attacker-controlled domains hosted on the same IP.

```kql
PassiveDns
| where ip contains "198.51.100.12"
| distinct domain
```

*Finding:* Discovered three related domains: **`super-brand-offer[.]com`**, **`dior-partners[.]com`**, and **`influencer-deals[.]net`**[cite: 20].

![Passive DNS IP Pivot](screenshots/05-passivedns-ip-198-51-100-12.png)

### 6. Identifying Compromised Account Login
*Why:* Review authentication events for Afomiya Storm (`afstorm`).

```kql
Employees
| where username contains "storm"

AuthenticationEvents
| where username == "afstorm"
```

*Finding:* Confirmed a **Successful Login** for `afstorm` on **`MAIL-SERVER01`** from external IP **`182.45.67[.]89`** on `2025-04-03 12:20:00` (one hour after the phishing click)[cite: 21].

![Auth Compromised Login](screenshots/06-auth-compromised-login.png)

### 7. Passive DNS Pivot on Attacker Login IP (`182.45.67[.]89`)
*Why:* Link the unauthorized login IP back to the phishing infrastructure.

```kql
PassiveDns
| where ip == "182.45.67.89"
| distinct domain
```

*Finding:* `182.45.67[.]89` also resolved to **`influencer-deals[.]net`** and **`dior-partners[.]com`**[cite: 22].

![Passive DNS Attacker IP](screenshots/07-passivedns-attacker-ip.png)

### 8. Inbound Attacker Reconnaissance
*Why:* Inspect inbound web traffic originating from `182.45.67[.]89`.

```kql
InboundNetworkEvents
| where src_ip == "182.45.67.89"
```

*Finding:* Observed 27 `GET` requests (all HTTP `200`) targeting `clouthaus[.]com` across April 3–7, 2025[cite: 23].

![Inbound Attacker Activity](screenshots/08-inbound-attacker-activity.png)

### 9. Checking Targeted URL Searches
*Why:* Filter inbound requests for specific OSINT/search keywords used by the attacker.

```kql
InboundNetworkEvents
| where url contains "friend"
```

*Finding:* Identified 5 records matching `friend`, including 3 requests from `182.45.67[.]89`[cite: 24].

![Inbound Search Friend](screenshots/09-inbound-search-friend.png)

### 10. Identifying Forwarded Exfiltration Emails
*Why:* Detect outbound/forwarded emails sent from the compromised mailbox.

```kql
Email
| where sender == "afomiya_storm@clouthaus.com"
| where subject contains "Forward"
```

*Finding:* Discovered **21 emails** forwarded from `afomiya_storm[@]clouthaus[.]com` to **`noreply[@]influencer-deals[.]net`** on `2025-04-08` (`[EXTERNAL] [FORWARD]`, verdict `CLEAN`)[cite: 26].

![Forwarded Emails Overview](screenshots/10-forwarded-emails-overview.png)

### 11. Exfiltrated Payment Details
*Why:* Isolate forwarded emails containing payment information.

```kql
Email
| where sender == "afomiya_storm@clouthaus.com"
| where subject contains "payment detail"
```

*Finding:* Confirmed **2 forwarded emails** containing `payment detail`[cite: 27].

![Exfil Payment Details](screenshots/11-exfil-payment-details.png)

### 12. Exfiltrated Passport Document
*Why:* Isolate forwarded emails containing passport data.

```kql
Email
| where sender == "afomiya_storm@clouthaus.com"
| where subject contains "Forward" and subject contains "Passport"
```

*Finding:* Confirmed **1 forwarded email** containing `Passport`[cite: 28].

![Exfil Passport](screenshots/12-exfil-passport.png)

### 13. Exfiltrated Bank Statement & Tax Documents
*Why:* Isolate forwarded emails containing financial and tax records.

```kql
Email
| where sender == "afomiya_storm@clouthaus.com"
| where subject has "Forward" and subject has_any ("bank statement", "tax")
```

*Finding:* Confirmed **2 forwarded emails** matching `bank statement` or `tax`[cite: 25].

![Exfil Bank and Tax](screenshots/13-exfil-bank-and-tax.png)

## Indicators of Compromise (IoCs)
| Type | Value (Defanged) | Context |
|---|---|---|
| IP | `198.51.100[.]12` | Hosting IP for phishing/attacker domains |
| IP | `182.45.67[.]89` | Attacker IP (unauthorized login & web recon) |
| Domain | `super-brand-offer[.]com` | Credential-harvesting phishing URL |
| Domain | `dior-partners[.]com` | Spoofed brand partner domain |
| Domain | `influencer-deals[.]net` | Exfiltration destination domain |
| Email | `collabs[@]dior-partners[.]com` | Initial phishing sender |
| Email | `noreply[@]influencer-deals[.]net` | Recipient of 21 forwarded emails |
| Host | `MAIL-SERVER01` | Target mail server accessed by attacker |
| Account | `afstorm` (`10.10.0.3`) | Compromised employee account (MFA disabled) |

## Recommended Remediation
1. **Enforce MFA** across all employee accounts, especially high-profile targets like `afstorm`.
2. **Reset credentials & revoke sessions** for `afstorm` and remove any unauthorized inbox forwarding rules.
3. **Block IoCs** (`198.51.100[.]12`, `182.45.67[.]89`, `super-brand-offer[.]com`, `dior-partners[.]com`, `influencer-deals[.]net`) at DNS, firewall, and email gateway levels.
4. **Alert on external auto-forwarding** and impossible-travel logins to `MAIL-SERVER01`, and initiate identity/financial protection steps for the exposed passport, bank statement, payment, and tax records.
