# 🏗️ A06:2025 — Insecure Design

> **OWASP Top 10 Rank:** #6 (Down from #4 in 2021)
> **Key CWEs:** CWE-256 (Unprotected Credentials Storage), CWE-269 (Improper Privilege Management), CWE-434 (Unrestricted Upload), CWE-501 (Trust Boundary Violation), CWE-522 (Insufficiently Protected Credentials)

---

## 📋 Table of Contents

1. [What Is Insecure Design?](#-what-is-insecure-design)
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

## 🧠 What Is Insecure Design?

**Insecure Design** represents a fundamental flaw in the **architecture or design** of an application, where needed security controls were **never created** in the first place. This is different from implementation bugs — an insecure design **cannot** be fixed by a perfect implementation.

### Simple Analogy

Imagine building a house:

- **Insecure Design** = The architect forgot to include locks on the doors in the blueprints. No matter how well the builder follows the plans, the house will never be secure.
- **Insecure Implementation** = The architect designed locks, but the builder installed them incorrectly. Fixing the installation can solve the problem.

```
┌─────────────────────────────────────────────────────────────────┐
│         INSECURE DESIGN vs INSECURE IMPLEMENTATION              │
│                                                                 │
│  INSECURE DESIGN:                                               │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │ "We didn't think about rate limiting for the password reset │ │
│  │  flow. There's no security control to add — it was never    │ │
│  │  part of the design."                                       │ │
│  │                                                              │ │
│  │  FIX: Go back to design phase. Add the missing control.     │ │
│  └─────────────────────────────────────────────────────────────┘ │
│                                                                 │
│  INSECURE IMPLEMENTATION:                                       │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │ "We have rate limiting, but the developer used client-side  │ │
│  │  JavaScript instead of server-side enforcement."            │ │
│  │                                                              │ │
│  │  FIX: Fix the implementation. Move the check server-side.   │ │
│  └─────────────────────────────────────────────────────────────┘ │
│                                                                 │
│  KEY INSIGHT: Perfect code cannot fix a broken design.          │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Why It Matters

| Metric             | Value                                                                  |
| ------------------ | ---------------------------------------------------------------------- |
| **OWASP Rank**     | #6                                                                     |
| **Category Focus** | Architecture and design flaws, missing controls                        |
| **Root Cause**     | Lack of threat modeling, security requirements, secure design patterns |
| **Impact**         | Business logic bypass, unauthorized actions, financial fraud           |

### Key Differentiator

> **"A secure design can still have implementation defects. An insecure design cannot be fixed by a perfect implementation."**
> — OWASP Top 10

---

## 📚 Core Concepts Explained

### 1. Three Pillars of Secure Design

```
PILLAR 1: REQUIREMENTS & RESOURCE MANAGEMENT
─────────────────────────────────────────────────────
• Gather business requirements INCLUDING security requirements
• Define protection needs (Confidentiality, Integrity, Availability)
• Budget for security activities (design, testing, operations)
• Determine data classification and compliance needs
• Consider tenant separation and access models

PILLAR 2: SECURE DESIGN
─────────────────────────────────────────────────────
• Threat modeling during design reviews
• Define correct flow AND failure states
• Analyze assumptions and edge cases
• Document security decisions in user stories
• Use secure design patterns and reference architectures

PILLAR 3: SECURE DEVELOPMENT LIFECYCLE (SDL)
─────────────────────────────────────────────────────
• Use secure design patterns and component libraries
• Integrate threat modeling throughout the project
• Code review and static analysis
• Dynamic testing and penetration testing
• Incident post-mortems to improve process
• Reference: OWASP SAMM (Software Assurance Maturity Model)
```

### 2. Threat Modeling

```
WHAT IS THREAT MODELING?
─────────────────────────────────────────────────────
A structured approach to identify, quantify, and address
security threats to a system BEFORE code is written.

POPULAR FRAMEWORKS:
1. STRIDE (Microsoft):
   S - Spoofing identity
   T - Tampering with data
   R - Repudiation
   I - Information disclosure
   D - Denial of service
   E - Elevation of privilege

2. DREAD (Risk Rating):
   D - Damage potential
   R - Reproducibility
   E - Exploitability
   A - Affected users
   D - Discoverability

THREAT MODELING PROCESS:
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│ 1. MODEL     │───►│ 2. IDENTIFY  │───►│ 3. MITIGATE  │
│ Draw data    │    │ Find threats │    │ Add controls │
│ flow diagram │    │ using STRIDE │    │ for each     │
└──────────────┘    └──────────────┘    └──────────────┘
        │                                       │
        ▼                                       ▼
┌──────────────┐                        ┌──────────────┐
│ 4. VALIDATE  │◄───────────────────────│ 5. ITERATE   │
│ Verify fixes │                        │ Repeat for   │
│ work         │                        │ each feature │
└──────────────┘                        └──────────────┘
```

### 3. Business Logic Flaws

```
WHAT ARE BUSINESS LOGIC FLAWS?
─────────────────────────────────────────────────────
Vulnerabilities in the application's intended workflow
that allow attackers to abuse legitimate features in
unintended ways.

EXAMPLE — E-commerce Coupon Abuse:
─────────────────────────────────────────────────────
Design: Users can apply a coupon code for 10% discount
Flaw:   No check for applying the coupon multiple times

Normal:   $100 - 10% coupon = $90
Attack:   Apply coupon 10 times → $100 - 100% = $0 🚨

This is NOT a code bug — the code works exactly as written.
The DESIGN never considered this abuse scenario.
```

---

## 🔍 Common Vulnerability Types

### Type 1: Missing Rate Limiting / Anti-Automation

```
SCENARIO: Password Reset via OTP
─────────────────────────────────────────────────────
Design (insecure):
  1. User enters email
  2. System sends 4-digit OTP
  3. User enters OTP → Password reset

Attack:
  Attacker tries all 10,000 combinations (0000-9999)
  with no rate limiting → Account takeover in minutes!

  for otp in range(10000):
      response = requests.post('/reset-password',
          data={'email': 'victim@email.com', 'otp': f'{otp:04d}'})
      if 'success' in response.text:
          print(f'OTP found: {otp:04d}')
          break

Fix (secure design):
  ✅ Use 6-8 digit OTP (1M+ combinations)
  ✅ Rate limit: 5 attempts per OTP, then invalidate
  ✅ OTP expires after 5 minutes
  ✅ Account lockout after 10 failed attempts
  ✅ CAPTCHA after 3 failed attempts
```

### Type 2: Insecure Credential Recovery

```
SCENARIO: Security Questions for Password Recovery
─────────────────────────────────────────────────────
Design (insecure):
  Q: "What is your mother's maiden name?"
  Q: "What city were you born in?"

  These are NOT secure because:
  ❌ Answers are publicly available (social media, records)
  ❌ Multiple people know the answers
  ❌ Answers don't change (static facts)
  ❌ Prohibited by NIST 800-63b

Fix (secure design):
  ✅ Email-based password reset flow
  ✅ SMS/Authenticator-based MFA verification
  ✅ Time-limited, single-use reset tokens
  ✅ Notify user of password change via secondary channel
```

### Type 3: Missing Bot Protection

```
SCENARIO: Limited-Edition Product Launch
─────────────────────────────────────────────────────
Design (insecure):
  No protection against automated purchases

Attack:
  Scalper bots buy all inventory in seconds
  → Real customers can't buy anything
  → Products resold at 400% markup
  → Company reputation damaged

Fix (secure design):
  ✅ CAPTCHA on purchase flow
  ✅ Rate limiting per user/IP
  ✅ Queue-based purchase system
  ✅ Proof-of-work challenges
  ✅ Device fingerprinting
  ✅ Purchase delay after availability (e.g., 1-minute window)
```

### Type 4: Missing Trust Boundaries

```
SCENARIO: Microservices without internal authentication
─────────────────────────────────────────────────────
Design (insecure):
  External API ──► Gateway ──► Service A ──► Service B
                     ✅                ❌
                   Auth check        No auth check!

Attack:
  If attacker reaches Service B directly (via SSRF, network pivot):
  → Full access to internal data with no authentication!

Fix (secure design):
  ✅ Zero-trust architecture: verify at every boundary
  ✅ Service-to-service authentication (mTLS, JWT)
  ✅ Network segmentation + internal firewalls
  ✅ Each service validates its own authorization
```

---

## 💣 Practical Attack Scenarios

### Scenario 1: Cinema Booking Abuse

```
ATTACK FLOW:
─────────────────────────────────────────────────────
Business rule: Group discount for ≤15 attendees, deposit for >15

1. Attacker discovers the booking API:
   POST /api/booking
   { "movie": "Avengers", "seats": 15, "showtime": "7pm" }

2. No server-side limit on total bookings:
   - Attacker makes 40 requests × 15 seats = 600 seats booked
   - All seats for ALL showtimes reserved
   - No deposit required (each booking is ≤15)

3. Cinema loses all revenue for that movie 🚨

FIX:
  ✅ Limit bookings per user/session
  ✅ Require deposit above X total seats per account
  ✅ Implement booking timeout / expiry
  ✅ Rate limit the booking API
```

### Scenario 2: Unrestricted File Upload

```
ATTACK FLOW:
─────────────────────────────────────────────────────
Design flaw: File upload has no type/size restrictions

1. Application allows profile picture upload
2. Attacker uploads a PHP web shell:
   Filename: shell.php
   Content: <?php system($_GET['cmd']); ?>

3. If stored in web-accessible directory:
   https://target.com/uploads/shell.php?cmd=whoami
   → Response: www-data

4. Full server compromise! 🚨

FIX:
  ✅ Validate file type (magic bytes, not just extension)
  ✅ Rename uploaded files (remove user-controlled names)
  ✅ Store outside web root or on external storage (S3)
  ✅ Limit file size
  ✅ Scan for malware
  ✅ Set Content-Disposition: attachment on downloads
```

---

## 🔬 How to Detect (VAPT Approach)

### Testing Methodology

```
PHASE 1: DESIGN REVIEW
─────────────────────────────────────────────────────
□ Review application architecture documentation
□ Identify trust boundaries and missing security controls
□ Check for threat models (do they exist?)
□ Review security requirements against implementation

PHASE 2: BUSINESS LOGIC TESTING
─────────────────────────────────────────────────────
□ Identify all business workflows
□ Test for missing rate limits on critical flows
□ Test for sequence/order bypass (skip steps)
□ Test for parameter manipulation in business flows
□ Test data validation at each workflow step
□ Test for privilege escalation in multi-step processes

PHASE 3: ANTI-AUTOMATION TESTING
─────────────────────────────────────────────────────
□ Test OTP/verification code brute-forcing
□ Test login/registration for rate limiting
□ Test for CAPTCHA bypass
□ Test purchase/booking flows for bot protection
□ Test for account enumeration

PHASE 4: TRUST BOUNDARY TESTING
─────────────────────────────────────────────────────
□ Test internal service access controls
□ Test for SSRF to internal services
□ Test multi-tier authorization enforcement
□ Test for missing auth on internal APIs
```

---

## 🛡️ How to Prevent

### 1. Threat Modeling in Design Phase

```
FOR EVERY NEW FEATURE:
─────────────────────────────────────────────────────
1. Draw a data flow diagram
2. Identify assets (what are we protecting?)
3. Identify threats using STRIDE
4. For each threat, define a mitigation
5. Add mitigations as security requirements
6. Test mitigations in QA

EXAMPLE: User Registration Flow
─────────────────────────────────────────────────────
Asset: User accounts, personal data
Threats identified:
  S: Attacker creates accounts with others' emails
  T: Attacker modifies registration data in transit
  R: User denies creating account
  I: Personal data exposed in errors
  D: Mass registration floods server
  E: Bypass email verification to become admin

Mitigations:
  S: Email verification required ✅
  T: HTTPS + CSRF tokens ✅
  R: Audit logging of registrations ✅
  I: Custom error pages, no PII in errors ✅
  D: Rate limiting + CAPTCHA ✅
  E: Role assignment in database, not user-controlled ✅
```

### 2. Secure Design Patterns

```
PATTERN: FAIL SECURE (Deny by Default)
─────────────────────────────────────────────────────
❌ Fail Open: If auth check fails → grant access
✅ Fail Secure: If auth check fails → deny access

PATTERN: DEFENSE IN DEPTH
─────────────────────────────────────────────────────
Never rely on a single security control:
  Layer 1: Input validation
  Layer 2: Parameterized queries
  Layer 3: Least privilege DB account
  Layer 4: WAF rules
  Layer 5: Monitoring and alerting

PATTERN: TRUST NO ONE
─────────────────────────────────────────────────────
Validate at every boundary, even between internal services.
Never trust data from the client, other services, or databases
without verification.

PATTERN: SEPARATION OF DUTIES
─────────────────────────────────────────────────────
Critical actions require multiple people:
  Developer ≠ Reviewer ≠ Deployer
  No single person can modify and approve their own changes.
```

### Prevention Summary Checklist

```
✅ Use threat modeling for all critical features
✅ Integrate security into user stories ("As an attacker...")
✅ Create a library of secure design patterns
✅ Use plausibility checks at frontend AND backend
✅ Write tests for abuse/misuse cases (not just happy path)
✅ Segregate tenants robustly across all tiers
✅ Apply rate limiting everywhere
✅ Validate all business logic server-side
✅ Include SDLC with security at every phase
✅ Budget explicitly for security design & testing
```

---

## 💬 Interview Q&A

### Q1: What is insecure design and how is it different from implementation vulnerabilities?

**A:** Insecure design is a flaw in the application's architecture where needed security controls were never created. An implementation vulnerability is when a correctly designed control is coded incorrectly. Example: An application with no rate limiting (design flaw) vs. a rate limiter that can be bypassed via header manipulation (implementation bug). The key difference is that you cannot fix an insecure design with perfect code — you need to redesign.

### Q2: What is threat modeling?

**A:** Threat modeling is a structured process to identify potential threats during the design phase before code is written. Common frameworks include STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, DoS, Elevation of Privilege) and DREAD (for risk rating). The process involves: modeling the system (data flow diagrams), identifying threats, defining mitigations, and validating them through testing.

### Q3: Give an example of a business logic vulnerability.

**A:** A cinema booking system offers group discounts for ≤15 attendees with no deposit. An attacker could make multiple 15-person bookings through automated requests, reserving all seats in every theater without paying a deposit. The code works correctly, it just wasn't designed to handle this abuse scenario. Prevention requires rate limiting, per-account limits, and deposit requirements designed into the flow.

### Q4: What is the difference between a secure design pattern and a security control?

**A:** A **security control** is a specific technical mechanism (like input validation, encryption, or access control). A **secure design pattern** is a broader architectural approach that incorporates security principles (like defense in depth, fail-secure, separation of duties). Design patterns guide how controls are organized and interconnected within the system architecture.

### Q5: How do you add security to the SDLC?

**A:** Integrate security at every phase: Requirements (security requirements, compliance), Design (threat modeling, secure architecture review), Implementation (secure coding standards, code review), Testing (SAST/DAST, penetration testing, misuse-case testing), Deployment (configuration hardening, security scanning), Operations (monitoring, incident response, post-mortems). Reference frameworks: OWASP SAMM, Microsoft SDL, BSIMM.

---

## 🛠️ Tools & Resources

| Tool / Resource                    | Purpose                               |
| ---------------------------------- | ------------------------------------- |
| **Microsoft Threat Modeling Tool** | Visual threat modeling                |
| **OWASP Threat Dragon**            | Open-source threat modeling           |
| **OWASP SAMM**                     | Maturity model for secure development |
| **IriusRisk**                      | Automated threat modeling platform    |

### References

- [OWASP Cheat Sheet: Secure Product Design](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html)
- [OWASP SAMM](https://owaspsamm.org/)
- [The Threat Modeling Manifesto](https://threatmodelingmanifesto.org/)
- [Awesome Threat Modeling](https://github.com/hysnsec/awesome-threat-modelling)

---

## 📌 Quick Reference Cheat Sheet

```
┌─────────────────────────────────────────────────────────────────┐
│            INSECURE DESIGN — QUICK REFERENCE                    │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  DESIGN FLAW              │  SECURE DESIGN SOLUTION             │
│  ──────────────────────── │  ──────────────────────────────── │
│  No rate limiting          │  Rate limit all sensitive flows    │
│  Security questions        │  Email/MFA-based recovery          │
│  No bot protection         │  CAPTCHA, device fingerprinting    │
│  Frontend-only validation  │  Validate at every tier            │
│  No threat model           │  STRIDE for every feature          │
│  Missing trust boundaries  │  Zero-trust, mTLS internally      │
│  Unrestricted uploads      │  Type check, rename, store safely  │
│  No abuse-case testing     │  Write misuse-case tests           │
│                                                                 │
│  KEY PRINCIPLE:                                                 │
│  "Perfect code cannot fix a broken design."                     │
│  Security must be designed in, not bolted on.                   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

> **Previous:** [← A05:2025 — Injection](./5-injection.md)
> **Next:** [A07:2025 — Authentication Failures →](./7-authentication_failures.md)
