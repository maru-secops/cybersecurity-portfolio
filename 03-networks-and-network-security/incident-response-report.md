# Network Security Incident Response Report (NIST CSF Analysis)

**Course:** Google Cybersecurity Professional Certificate — Course 3 (*Connect and Protect: Networks and Network Security*)  
**Framework Alignment:** NIST Cybersecurity Framework (CSF — Identify, Protect, Detect, Respond, Recover)  
**Incident Scenario:** Credential Phishing, Unauthorized Internal Network Access & Customer Database Manipulation *(Fictional Coursera Case Study)*  
**Assessor Role:** Entry-Level Security Analyst (`maru-secops`)  
**Compliance Check:** Sanitized for public release (NDA & OpSec verified)

---

## 1. Incident Summary

An intern reported to the IT department that she was locked out of her internal network account. Review of authentication and database access logs revealed that her account remained actively querying and modifying records in the customer database despite her being locked out.

Further investigation confirmed that the intern had received a phishing email earlier that morning directing her to an external website to enter her internal network credentials in order to retrieve a message. Multiple employees subsequently observed that several customer records were missing or contained altered data — indicating a **Confidentiality** (unauthorized data exposure) and **Integrity** (unauthorized deletion/modification) breach.

---

## 2. NIST Cybersecurity Framework (CSF) Analysis

| NIST CSF Function | Incident Response Actions & Security Measures |
| :--- | :--- |
| **Identify** | Audited affected systems, endpoints, access logs, and authentication policies to map the attack vector and security gaps. Confirmed that compromised intern credentials were used to access the internal network and customer database, resulting in unauthorized deletion and modification of customer records. |
| **Protect** | Enforced stronger authentication and perimeter safeguards to prevent recurrence: **Multi-Factor Authentication (MFA)**, account lockout after **3 failed login attempts**, mandatory security awareness training on phishing and credential hygiene, hardened **firewall rules**, and deployment of an **Intrusion Prevention System (IPS)**. |
| **Detect** | Implemented centralized **firewall logging** and deployed an **Intrusion Detection System (IDS)** to continuously monitor incoming internet traffic and flag anomalous authentication or database access patterns early. |
| **Respond** | Immediately **disabled the compromised intern account** to contain the intrusion. Delivered targeted credential-protection training to interns and staff. Escalated the incident to upper management to coordinate customer breach notifications and mandatory reporting to law enforcement / regulatory authorities under applicable data protection laws. |
| **Recover** | Restored the affected customer database from the previous night's verified **full backup** to recover deleted and altered records. Communicated clearly with staff that records entered or updated after the backup window needed to be re-entered to restore full data integrity. |

---

## 3. Technical Hardening & Defense-in-Depth Takeaways

1. **Identity & Access Hardening:** Enforcing **MFA**, **Least Privilege** (restricting intern accounts from broad read/write access to production customer databases), and strict login-attempt thresholds eliminates single-factor credential takeover.
2. **Network Segmentation & Perimeter Controls:** Separating internal user workstations from restricted database zones (DMZ / Internal / Restricted) paired with **Stateful Firewall Rules**, **IDS/IPS**, and **Email Proxy / Phishing Filtering** limits lateral movement even if an endpoint credential is compromised.
3. **Resilience & Backup Hygiene:** Verified daily **3-2-1 backups** directly enable fast recovery of **Integrity** and **Availability** after destructive database tampering.
4. **Incident Communication (3Cs Framework):** Structured **Communication, Coordination, and Cooperation** across IT, Security, Management, and Legal ensures timely containment and compliant stakeholder notification.
