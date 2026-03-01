# 📊 A09:2025 — Security Logging & Alerting Failures

> **OWASP Top 10 Rank:** #9 (Community survey voted; renamed to emphasize alerting)
> **Key CWEs:** CWE-117 (Log Output Encoding), CWE-532 (Sensitive Data in Logs), CWE-778 (Insufficient Logging)
> **CVE Count:** Only 723 CVEs (underrepresented in data, high real-world impact)

---

## 📋 Table of Contents

1. [What Are Logging & Alerting Failures?](#-what-are-logging--alerting-failures)
2. [Why It Matters](#-why-it-matters)
3. [Core Concepts Explained](#-core-concepts-explained)
4. [Common Vulnerability Types](#-common-vulnerability-types)
5. [Practical Attack Scenarios](#-practical-attack-scenarios)
6. [How to Detect (VAPT Approach)](#-how-to-detect-vapt-approach)
7. [How to Prevent](#-how-to-prevent)
8. [Interview Q&A](#-interview-qa)
9. [Tools & Resources](#-tools--resources)
10. [Quick Reference Cheat Sheet](#-quick-reference-cheat-sheet)

---

## 🧠 What Are Logging & Alerting Failures?

**Security Logging & Alerting Failures** occur when an application doesn't adequately **log** security-relevant events, **monitor** for suspicious activity, or **alert** when attacks are detected. Without these capabilities, breaches go undetected — sometimes for months or years.

### Simple Analogy

Imagine a bank with:

- ❌ **No security cameras** → Can't see what happened (no logging)
- ❌ **Cameras but no one watches** → Evidence exists, but no one reviews it (no monitoring)
- ❌ **Cameras + monitoring but no alarm** → Guards can see the robbery but can't respond quickly (no alerting)
- ✅ **Cameras + 24/7 monitoring + alarm system + response team** → Detect, alert, and respond to threats

```
┌─────────────────────────────────────────────────────────────────┐
│         SECURITY LOGGING & ALERTING PIPELINE                    │
│                                                                 │
│  Security Event ──► Log It ──► Monitor It ──► Alert ──► Respond │
│                       │           │             │          │    │
│  FAILURE POINTS:      │           │             │          │    │
│  ❌ Not logged        │  ❌ Not   │  ❌ No      │  ❌ No   │    │
│  ❌ Insufficient      │  monitored│  threshold  │  playbook│    │
│     detail            │  ❌ Not   │  ❌ No      │  ❌ Slow │    │
│  ❌ Logs tampered     │  correlated  escalation │  response│    │
│  ❌ Only stored       │           │             │          │    │
│     locally           │           │             │          │    │
│                                                                 │
│  If ANY link breaks, attacks go undetected! 🚨                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Why It Matters

| Metric                     | Value                                                                |
| -------------------------- | -------------------------------------------------------------------- |
| **OWASP Rank**             | #9                                                                   |
| **Average Detection Time** | ~200+ days for breaches (IBM Cost of a Data Breach Report)           |
| **Impact**                 | Undetected breaches, no forensic evidence, regulatory non-compliance |
| **Challenge**              | Difficult to test; underrepresented in CVE data                      |

### Real-World Impact

| Incident                            | Logging Failure                                                                     |
| ----------------------------------- | ----------------------------------------------------------------------------------- |
| **Anthem Health (2015)**            | Breach lasted 1+ year undetected — 78.8M records stolen                             |
| **Equifax (2017)**                  | Attackers present for 76 days before detection                                      |
| **Children's health plan provider** | Breach potentially active since 2013 — 7+ years undetected, 3.5M children's records |
| **Major Indian airline**            | 10+ years of passenger data (including passports) breached at third-party provider  |
| **British Airways**                 | GDPR breach undetected → 400K payment records harvested → £20M fine                 |

---

## 📚 Core Concepts Explained

### 1. What Should Be Logged?

```
MUST LOG (High-Value Security Events):
─────────────────────────────────────────────────────
✅ Authentication events (login success AND failure)
✅ Authorization failures (access denied events)
✅ Input validation failures (rejected inputs)
✅ High-value transactions (payments, transfers, admin actions)
✅ Session management events (creation, timeout, logout)
✅ Access to sensitive data (PII, financial, health records)
✅ Configuration changes (security settings, user privileges)
✅ Account changes (password reset, MFA changes, role changes)
✅ Error & exception handling events

MUST NOT LOG (Sensitive Data):
─────────────────────────────────────────────────────
❌ Passwords (even failed ones!)
❌ Session tokens/API keys
❌ Credit card numbers (PCI DSS)
❌ Social Security Numbers
❌ Health information (HIPAA)
❌ Personal data beyond what's needed (GDPR)
```

### 2. Log Format Best Practices

```json
// ✅ GOOD: Structured, parseable log entry
{
  "timestamp": "2025-03-01T16:45:30.123Z",
  "level": "WARN",
  "event": "authentication.failed",
  "source": "login-service",
  "user_id": "john@example.com",
  "ip_address": "192.168.1.100",
  "user_agent": "Mozilla/5.0...",
  "details": "Invalid password attempt",
  "request_id": "req-abc123",
  "severity": "medium",
  "action_taken": "attempt_logged"
}

// ❌ BAD: Unstructured, hard to parse
"ERROR: Login failed for user john with password 'secret123' from IP 192.168.1.100"
//       ↑ Contains the actual password! Never do this!
```

### 3. Log Injection

```
ATTACK: Log Injection / Log Forging
─────────────────────────────────────────────────────

User input:  admin\n[2025-03-01] INFO: User admin logged in successfully

Log entry becomes:
[2025-03-01] WARN: Failed login for user admin
[2025-03-01] INFO: User admin logged in successfully  ← FAKE!

The attacker injected a newline + fake log entry!
This can confuse forensic analysis and mask attacks.

PREVENTION:
✅ Encode log output (replace \n, \r, special chars)
✅ Use structured logging (JSON) — prevents injection
✅ Validate and sanitize all data before logging
```

### 4. SIEM & SOC Concepts

```
SIEM (Security Information and Event Management):
─────────────────────────────────────────────────────
Aggregates logs from multiple sources, correlates events,
detects patterns, and triggers alerts.

Examples: Splunk, Elastic SIEM, Microsoft Sentinel, IBM QRadar

SOC (Security Operations Center):
─────────────────────────────────────────────────────
Team + tools that monitor, detect, analyze, and respond
to security incidents 24/7.

KEY CONCEPTS:
  Use Case: A defined pattern that should trigger an alert
  Playbook: Step-by-step response procedure for an alert
  MTTD: Mean Time To Detect (how fast you find threats)
  MTTR: Mean Time To Respond (how fast you respond)
  False Positive: Alert that is NOT a real threat
  Honeytokens: Fake data that generates alerts when accessed
```

---

## 🔍 Common Vulnerability Types

### Type 1: Insufficient Logging

```
❌ Only logging successful events:
  [INFO] User admin logged in at 14:30:00
  [INFO] User admin logged in at 14:35:00

  Missing: The 500 failed attempts between 14:30 and 14:35
  that indicate a brute force attack!

✅ Log success AND failures:
  [WARN] Failed login: user=admin ip=1.2.3.4 attempt=1
  [WARN] Failed login: user=admin ip=1.2.3.4 attempt=2
  ... (498 more)
  [ALERT] Brute force detected: user=admin ip=1.2.3.4 attempts=500
  [INFO] User admin logged in at 14:35:00
```

### Type 2: Logs Only Stored Locally

```
❌ PROBLEM: Logs only on the server
  - Attacker compromises server
  - First action: delete logs → rm -rf /var/log/
  - No evidence of the attack exists! 🚨

✅ FIX: Ship logs to external, write-protected storage
  Server ──► Log Aggregator (Elastic, Splunk)
         ──► Append-only storage (S3 with Object Lock)
         ──► Backup system (different network/account)
```

### Type 3: No Alerting on Security Events

```
❌ PROBLEM: Logs exist but no one reviews them
  - 10,000 failed login attempts logged... but no alert
  - Attacker succeeds on attempt 10,001
  - Discovered 6 months later during annual audit

✅ FIX: Define alert use cases
  USE CASE: Brute Force Detection
  CONDITION: >10 failed logins from same IP in 5 minutes
  ACTION: Block IP, alert SOC, notify account owner

  USE CASE: Privilege Escalation
  CONDITION: User role changed to admin
  ACTION: Alert SOC, require confirmation from admin
```

### Type 4: Sensitive Data in Logs

```typescript
import winston from "winston";

const logger = winston.createLogger({
  /* ... */
});

// ❌ TERRIBLE: Logging sensitive data
logger.info(`Login attempt: user=${username}, password=${password}`);
logger.info(`Payment processed for CC: ${creditCardNumber}`);
logger.info(`User SSN verified: ${ssn}`);

// ✅ CORRECT: Mask sensitive data
logger.info(`Login attempt: user=${username}`); // No password!
logger.info(`Payment processed for CC: ****${cc.slice(-4)}`);
logger.info(`User SSN verified: ***-**-${ssn.slice(-4)}`);

// ✅ BEST: Use structured logging with auto-masking
logger.info("login_attempt", {
  user: username,
  // password is NEVER included in the log call
  ip: req.ip,
});
```

---

## 💣 Practical Attack Scenarios

### Scenario 1: Breach Undetected for 7 Years

```
TIMELINE:
─────────────────────────────────────────────────────
2013: Attacker breaches children's health plan website
2014-2019: Attacker continues accessing and modifying records
           → No logging of data access patterns
           → No monitoring for unusual queries
           → No alerting on bulk data access
2020: External party discovers breach and notifies provider

Result: 3.5M children's health records compromised
Root cause: No logging or monitoring of the system

IF PROPER LOGGING EXISTED:
  [2013] ALERT: Unusual bulk data export - 50K records
  [2013] Response: Investigate → Block → Reset credentials
  Impact: Limited to initial breach, not 7 years of exposure
```

### Scenario 2: Log Injection Cover-Up

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker performs SQL injection to access admin
2. Attacker injects fake log entries via user-agent header:

   User-Agent: Mozilla/5.0\n[2025-03-01 16:00:00] INFO: Scheduled
   maintenance performed by admin - all clear

3. Log file shows:
   [2025-03-01 15:59:58] WARN: SQL injection attempt from 1.2.3.4
   [2025-03-01 16:00:00] INFO: Scheduled maintenance performed by admin
   - all clear    ← FAKE! Injected by attacker

4. SOC analyst sees "maintenance" log and ignores the alert 🚨

PREVENTION:
  ✅ Encode all data before writing to logs
  ✅ Use structured logging (JSON format)
  ✅ Integrity protection on log files (append-only, checksums)
```

---

## 🔬 How to Detect (VAPT Approach)

```
TESTING METHODOLOGY:
─────────────────────────────────────────────────────
□ Attempt failed logins → Check if logged
□ Attempt unauthorized access → Check if logged
□ Submit invalid input → Check if logged
□ Access sensitive resources → Check if logged
□ Run a port scan → Check if alerts triggered
□ Perform common attacks → Check if detected
□ Check if logs contain sensitive data
□ Test log injection with \n, \r, special chars
□ Verify logs are stored externally (not just locally)
□ Check for alerting on repeated failures
□ Verify log format is parseable by SIEM tools
□ Check if pen test scans trigger alerts
```

---

## 🛡️ How to Prevent

### 1. Comprehensive Logging

```typescript
import winston from "winston";

const securityLogger = winston.createLogger({
  level: "info",
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json(),
  ),
  transports: [new winston.transports.File({ filename: "security.log" })],
});

// ✅ Log all security-relevant events
function logSecurityEvent(
  eventType: string,
  userId: string,
  ip: string,
  details: string,
  severity: string = "info",
) {
  // JSON format prevents log injection automatically
  securityLogger.log({
    level: severity,
    timestamp: new Date().toISOString(),
    eventType,
    userId,
    ip,
    details,
    service: "auth-service",
  });
}

// Usage:
logSecurityEvent(
  "login.failed",
  "admin",
  "1.2.3.4",
  "Invalid password",
  "warn",
);
logSecurityEvent(
  "access.denied",
  "user123",
  "5.6.7.8",
  "Attempted admin access",
  "warn",
);
```

### 2. Alerting & Monitoring

```yaml
# Example: Elastic SIEM alert rule
- name: "Brute Force Detection"
  type: "threshold"
  query: "event.type: authentication_failure"
  threshold: 10
  timeframe: "5m"
  group_by: "source.ip"
  actions:
    - type: "email"
      to: "security@company.com"
      subject: "Brute Force Alert"
    - type: "slack"
      channel: "#security-alerts"
    - type: "firewall_block"
      duration: "1h"

- name: "Privilege Escalation"
  type: "change"
  query: "event.type: role_change AND new_role: admin"
  actions:
    - type: "email"
      to: "security@company.com"
    - type: "ticket"
      system: "jira"
      priority: "high"
```

### 3. Honeytokens

```typescript
// ✅ Add honeytokens — fake data that triggers alerts
// In database: Add fake admin account
// Username: "admin_backup_DO_NOT_USE"
// Any login attempt = IMMEDIATE alert

const HONEYTOKENS = ["admin_backup", "test_admin", "api_service_old"];

app.post("/login", (req: Request, res: Response) => {
  const { username } = req.body;

  // Honeytoken check
  if (HONEYTOKENS.includes(username)) {
    alertSecurityTeam(`HONEYTOKEN ACCESSED: ${username} from ${req.ip}`);
    // Still return normal error (don't reveal the trap!)
    return res.status(401).json({ error: "Invalid credentials" });
  }

  // Normal login flow...
});
```

### Prevention Summary Checklist

```
✅ Log ALL login attempts (success + failure)
✅ Log ALL authorization failures
✅ Log ALL input validation failures
✅ Log ALL security control actions (success + failure)
✅ Use structured logging (JSON) with proper encoding
✅ Never log sensitive data (passwords, tokens, PII)
✅ Ship logs to external, tamper-proof storage
✅ Implement real-time alerting with defined use cases
✅ Create incident response playbooks for each alert type
✅ Deploy honeytokens as early warning traps
✅ Ensure transactions roll back on errors (fail closed)
✅ Rate-limit repeated error output to statistics
```

---

## 💬 Interview Q&A

### Q1: Why is logging important for security?

**A:** Without logging, you can't detect attacks, investigate incidents, or provide forensic evidence. The average breach takes 200+ days to detect without proper logging. Logging enables: real-time threat detection, incident response, forensic analysis after breaches, compliance with regulations (GDPR, PCI DSS, HIPAA), and continuous improvement of security posture.

### Q2: What events should always be logged?

**A:** Authentication events (success and failure), authorization failures, input validation failures, high-value transactions, session management events, configuration changes, account modifications, errors and exceptions, and access to sensitive data. Never log passwords, tokens, or PII.

### Q3: What is log injection and how do you prevent it?

**A:** Log injection occurs when user-controlled data containing special characters (newlines, control characters) is written to logs, allowing attackers to forge fake log entries or corrupt log files. Prevention: use structured logging (JSON format), encode all user input before logging, validate and sanitize data, and use logging frameworks that handle encoding automatically.

### Q4: What is a honeytoken?

**A:** A honeytoken is fake, planted data (accounts, files, database records, API keys) that has no legitimate use. Any access to a honeytoken indicates unauthorized activity and generates an immediate alert with near-zero false positives. Examples: fake admin accounts, fake database records, canary tokens in documents.

### Q5: What is a SIEM and how does it help?

**A:** A Security Information and Event Management (SIEM) system collects logs from multiple sources, correlates events across systems, applies detection rules, and generates alerts. It helps by: centralizing logs, detecting attack patterns that span multiple systems, providing dashboard visibility, and enabling rapid incident response. Examples: Splunk, Elastic SIEM, Microsoft Sentinel.

---

## 🛠️ Tools & Resources

| Tool                                            | Purpose                         |
| ----------------------------------------------- | ------------------------------- |
| **ELK Stack** (Elasticsearch, Logstash, Kibana) | Open-source log management      |
| **Splunk**                                      | Enterprise SIEM                 |
| **Wazuh**                                       | Open-source security monitoring |
| **OWASP ModSecurity CRS**                       | Web application firewall rules  |
| **Graylog**                                     | Open-source log management      |
| **Canary Tokens**                               | Free honeytoken generation      |

### References

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [NIST 800-61r2: Incident Response](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)

---

## 📌 Quick Reference Cheat Sheet

```
┌─────────────────────────────────────────────────────────────────┐
│      SECURITY LOGGING & ALERTING — QUICK REFERENCE              │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  MUST LOG             │  MUST NOT LOG                           │
│  ───────────────────  │  ─────────────────────────────────────  │
│  Login success/fail   │  Passwords                              │
│  Auth denied events   │  Session tokens / API keys              │
│  Validation failures  │  Credit card numbers                    │
│  High-value actions   │  Social Security Numbers                │
│  Config changes       │  Health information                     │
│  Account changes      │  Personal data (beyond needed)          │
│                                                                 │
│  ALERT USE CASES:                                               │
│  • >10 failed logins in 5min → Block IP + Alert                │
│  • Role changed to admin → Alert + Confirm                     │
│  • Honeytoken accessed → IMMEDIATE alert                       │
│  • Bulk data export → Alert + Investigate                      │
│  • Pen test scans detected → Alert SOC                         │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

> **Previous:** [← A08:2025 — Software or Data Integrity Failures](./8-software_data_integrity_failures.md)
> **Next:** [A10:2025 — Mishandling of Exceptional Conditions →](./10-mishandling_exceptional_conditions.md)
