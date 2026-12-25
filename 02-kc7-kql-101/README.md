# KC7 KQL 101: Introduction to Kusto Query Language

![KQL 101 Completion Badge](kql-101-badge.png)

**Module Details**
- **Platform:** KC7 Cyber (Security Analyst I)
- **Dataset:** JoJo's Hospital (`JoJosHospital`)
- **Score:** 1,645 pts (30/30 solved)
- **Time:** 59m 50s

## What I Learned
- **Core KQL Syntax & Filtering:** Using `where`, `project`, `distinct`, and `count` to slice large log tables down to relevant events.
- **Cross-Table Pivoting (Shared Identifiers):** Learned how different log sources track the same user with different keys—e.g., mapping an employee's name to their **device IP** for web/browsing logs and to their **username** for authentication logs.
- **Distinguishing Event Volume vs. Unique Values:** Practiced measuring total activity vs. unique indicators (for example, comparing 668 total browsing records against 594 distinct URLs, and separating URL visits from 810 authentication attempts).
- **Scoping Investigations to the Question:** Choosing the exact metric a triage question requires (total hits, unique domains/URLs, or login attempts) instead of dumping raw tables.

## Key KQL Patterns Practiced
```kql
// Count total records vs. distinct values
OutboundNetworkEvents
| summarize TotalVisits = count(), UniqueURLs = dcount(url)

// Pivot from employee directory to authentication logs
let _users = Employees | where name has "Mary" | distinct username;
AuthenticationEvents
| where username in (_users)
| count
```
