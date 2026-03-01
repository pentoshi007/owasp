# ⚙️ A02:2025 — Security Misconfiguration

> **OWASP Top 10 Rank:** #2 (Up from #5 in 2021)
> **Incidence Rate:** 100% of applications tested; average 3.00% incidence; 719k+ CWE occurrences
> **Key CWEs:** CWE-16 (Configuration), CWE-611 (XXE)

---

## 📋 Table of Contents

1. [What Is Security Misconfiguration?](#-what-is-security-misconfiguration)
2. [Why It Matters](#-why-it-matters)
3. [Core Concepts Explained](#-core-concepts-explained)
4. [Common Vulnerability Types](#-common-vulnerability-types)
5. [Practical Attack Scenarios](#-practical-attack-scenarios)
6. [How to Detect (VAPT Approach)](#-how-to-detect-vapt-approach)
7. [How to Prevent](#-how-to-prevent)
8. [Hands-On Lab Walkthroughs](#-hands-on-lab-walkthroughs)
9. [Interview Q&A](#-interview-qa)
10. [Tools & Resources](#-tools--resources)
11. [Quick Reference Cheat Sheet](#-quick-reference-cheat-sheet)

---

## 🧠 What Is Security Misconfiguration?

**Security Misconfiguration** occurs when a system, application, framework, or cloud service is set up incorrectly from a security perspective — creating vulnerabilities that attackers can exploit.

### Simple Analogy

Imagine buying a brand-new house with a state-of-the-art alarm system... but you **never change the default code** (0000), you leave the **back door unlocked**, and there's a **sign outside saying which model of alarm you use**. The security system exists, but it's misconfigured.

```
┌─────────────────────────────────────────────────────────────────┐
│               SECURITY MISCONFIGURATION                         │
│                                                                 │
│  Application Stack:                                             │
│  ┌──────────────────────────┐                                   │
│  │     Web Application      │ ← Verbose error messages          │
│  ├──────────────────────────┤                                   │
│  │   Application Framework  │ ← Default settings, debug mode    │
│  ├──────────────────────────┤                                   │
│  │     Web Server           │ ← Directory listing enabled       │
│  ├──────────────────────────┤                                   │
│  │   Database Server        │ ← Default credentials             │
│  ├──────────────────────────┤                                   │
│  │   Operating System       │ ← Unnecessary services running    │
│  ├──────────────────────────┤                                   │
│  │   Cloud Infrastructure   │ ← Open S3 buckets, weak ACLs     │
│  └──────────────────────────┘                                   │
│                                                                 │
│  ANY layer can be misconfigured = Security Misconfiguration     │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Why It Matters

| Metric                 | Value                                                      |
| ---------------------- | ---------------------------------------------------------- |
| **OWASP Rank**         | #2 (moved up from #5)                                      |
| **% of Apps Affected** | 100%                                                       |
| **CWE Occurrences**    | 719,000+                                                   |
| **Root Cause**         | Highly configurable modern software with insecure defaults |
| **Impact**             | Information disclosure, full system compromise, data theft |

### Real-World Breaches

- **Microsoft Power Apps (2021):** Default settings left 38M records public (including COVID contact tracing data)
- **Uber (2016):** Exposed AWS credentials in GitHub repo → 57M user records leaked
- **Firebase misconfiguration (2020):** 4,282 apps exposed user data due to default open database rules

---

## 📚 Core Concepts Explained

### 1. The Application Stack

Every web application sits on multiple layers, and **each layer must be hardened**:

```
Layer 7 (Application): Your code, framework settings, API configs
Layer 6 (Presentation): SSL/TLS, content encoding
Layer 5 (Session):      Session management configs
Layer 4 (Transport):    TCP/port configs, firewall rules
Layer 3 (Network):      Network segmentation, VPNs
Layer 2 (Data Link):    VLAN configurations
Layer 1 (Physical):     Physical access controls

MISCONFIGURATION CAN HAPPEN AT ANY LAYER!
```

### 2. Security Hardening

```
HARDENING = The process of securing a system by:

1. REMOVING what you don't need:
   ❌ Sample applications
   ❌ Default accounts
   ❌ Unnecessary ports/services
   ❌ Debug features in production
   ❌ Unused frameworks/libraries

2. CONFIGURING what you do need:
   ✅ Strong passwords for all accounts
   ✅ Secure HTTP headers
   ✅ Least privilege permissions
   ✅ Encrypted communications
   ✅ Proper error handling

3. AUTOMATING the process:
   ✅ Configuration templates (Ansible, Terraform)
   ✅ CI/CD security scans
   ✅ Regular baseline checks
```

### 3. Security Headers

Security headers tell the browser how to behave securely:

```http
# ✅ ESSENTIAL SECURITY HEADERS

# Prevent clickjacking
X-Frame-Options: DENY

# Prevent MIME-type sniffing
X-Content-Type-Options: nosniff

# Enable XSS filter (legacy but still useful)
X-XSS-Protection: 1; mode=block

# Content Security Policy (powerful XSS prevention)
Content-Security-Policy: default-src 'self'; script-src 'self'

# Force HTTPS
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload

# Control referrer information
Referrer-Policy: strict-origin-when-cross-origin

# Control browser features
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

### 4. Default Credentials

```
COMMON DEFAULT CREDENTIALS (NEVER USE THESE IN PRODUCTION):

┌──────────────────────┬──────────────┬──────────────┐
│ Application          │ Username     │ Password     │
├──────────────────────┼──────────────┼──────────────┤
│ Tomcat Manager       │ tomcat       │ tomcat       │
│ Jenkins              │ admin        │ admin        │
│ phpMyAdmin           │ root         │ (blank)      │
│ WordPress            │ admin        │ admin        │
│ MongoDB              │ (no auth)    │ (no auth)    │
│ Redis                │ (no auth)    │ (no auth)    │
│ Elasticsearch        │ (no auth)    │ (no auth)    │
│ Router/Switch        │ admin        │ admin        │
│ Spring Boot Actuator │ (open)       │ (open)       │
└──────────────────────┴──────────────┴──────────────┘

Resource: https://cirt.net/passwords (default password database)
```

---

## 🔍 Common Vulnerability Types

### Type 1: Unnecessary Features Enabled

```
EXAMPLES:
─────────────────────────────────────────────────────
□ Directory listing on web server
□ Debug/development mode in production
□ Sample/test applications left on server
□ TRACE/TRACK HTTP methods enabled
□ Unnecessary ports open (FTP, Telnet, SNMP)
□ Admin consoles publicly accessible
□ PHP info page exposed (phpinfo.php)
□ Spring Boot Actuator endpoints open
```

### Type 2: Verbose Error Messages

```
❌ BAD — Exposes internal details:
─────────────────────────────────────────────────────
HTTP 500 Internal Server Error

java.sql.SQLException: ORA-01756: quoted string not properly terminated
  at oracle.jdbc.driver.T4CTTIoer.processError(T4CTTIoer.java:450)
  at oracle.jdbc.driver.T4CTTIoer.processError(T4CTTIoer.java:399)
  Table: USERS
  Database: Oracle 19c
  Server: Apache Tomcat/9.0.50

↑ This tells the attacker:
  • Database type (Oracle 19c)
  • Table name (USERS)
  • Server software (Tomcat 9.0.50)
  • Potentially vulnerable to SQL injection

✅ GOOD — Generic error:
─────────────────────────────────────────────────────
HTTP 500 Internal Server Error

{
  "error": "An unexpected error occurred. Please try again later.",
  "reference": "ERR-20250301-ABC123"
}
```

### Type 3: Missing Security Headers

```http
# ❌ NO SECURITY HEADERS — default response
HTTP/1.1 200 OK
Content-Type: text/html
Server: Apache/2.4.52 (Ubuntu)
# ↑ Exposes server version!
# ↑ No protection against clickjacking, XSS, etc.

# ✅ WITH SECURITY HEADERS
HTTP/1.1 200 OK
Content-Type: text/html
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'self'
Strict-Transport-Security: max-age=31536000
Referrer-Policy: strict-origin-when-cross-origin
# ↑ No Server header exposed
```

### Type 4: Cloud Misconfiguration

```
COMMON CLOUD MISCONFIGURATIONS:
─────────────────────────────────────────────────────

AWS S3 Bucket:
  ❌ Public read/write access
  ❌ No encryption at rest
  ❌ No access logging

AWS IAM:
  ❌ Overly permissive policies (Action: "*")
  ❌ Access keys in source code
  ❌ No MFA for root account

Azure:
  ❌ Storage accounts with public access
  ❌ Network Security Groups too permissive

GCP:
  ❌ Firebase with open rules
  ❌ Compute instances with service account key exposure
```

### Type 5: XML External Entity (XXE)

```xml
<!-- ❌ XXE Attack: Malicious XML payload -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<userInfo>
  <name>&xxe;</name>    <!-- Reads /etc/passwd! -->
</userInfo>

<!-- ❌ SSRF via XXE -->
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">
]>

<!-- ✅ PREVENTION: Disable DTD processing entirely -->
<!-- Java: -->
<!-- factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true) -->
```

---

## 💣 Practical Attack Scenarios

### Scenario 1: Default Credentials on Admin Console

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker discovers Tomcat is running on the server
2. Navigates to: https://target.com:8080/manager/html
3. Tries default credentials: tomcat/tomcat → SUCCESS ✅
4. Uploads a WAR file containing a web shell
5. Gets remote code execution on the server 🚨

DETECTION:
$ nmap -sV target.com
Port 8080: Apache Tomcat/9.0.50

$ curl -u tomcat:tomcat https://target.com:8080/manager/html
→ 200 OK = Vulnerable!
```

### Scenario 2: Directory Listing Exposes Source Code

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker visits: https://target.com/backup/
2. Server responds with directory listing:

   Index of /backup/
   Name              Last modified      Size
   ─────────────────────────────────────────
   database.sql      2025-01-15 14:30   52M    ← DB dump!
   config.php        2025-01-15 14:30   2K     ← Credentials!
   app-v1.zip        2025-01-15 14:30   150M   ← Source code!

3. Attacker downloads config.php → Gets DB credentials
4. Connects to database remotely → Full data access

PREVENTION:
# Apache: Add to .htaccess or httpd.conf
Options -Indexes

# Nginx: Remove autoindex
autoindex off;
```

### Scenario 3: Verbose Error Messages Leak Database Info

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker submits: ' OR 1=1--  in login form
2. Application returns:

   ERROR: You have an error in your SQL syntax;
   check the manual that corresponds to your MySQL server version
   Query: SELECT * FROM users WHERE username='' OR 1=1--'
   AND password='test123'
   File: /var/www/html/includes/db_connect.php (line 42)

3. Attacker now knows:
   ✓ Database = MySQL
   ✓ Table = users
   ✓ Column = username, password
   ✓ File path structure
   ✓ Vulnerable to SQL injection

4. Crafts targeted SQL injection attack
```

### Scenario 4: Open cloud storage

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Find company's S3 bucket:
   $ aws s3 ls s3://company-backup-data/ --no-sign-request

   2025-01-15 14:30:00    52MB   customer-data.csv
   2025-01-15 14:30:00    12MB   financial-reports.xlsx
   2025-01-15 14:30:00     2MB   api-keys.json

2. Download everything:
   $ aws s3 cp s3://company-backup-data/ ./stolen/ \
     --recursive --no-sign-request

3. Millions of customer records exposed 🚨

TOOLS FOR DISCOVERY:
  - S3Scanner: https://github.com/sa7mon/S3Scanner
  - CloudEnum: https://github.com/initstring/cloud_enum
  - GrayhatWarfare: https://buckets.grayhatwarfare.com/
```

---

## 🔬 How to Detect (VAPT Approach)

### Testing Methodology

```
PHASE 1: FINGERPRINT THE STACK
─────────────────────────────────────────────────────
□ Identify web server (Apache, Nginx, IIS) and version
□ Identify application framework (Spring, Django, Rails)
□ Identify database server (MySQL, PostgreSQL, MongoDB)
□ Identify cloud provider (AWS, Azure, GCP)
□ Check for exposed server headers

PHASE 2: CHECK DEFAULT CONFIGURATIONS
─────────────────────────────────────────────────────
□ Try default credentials on all admin panels
□ Check for sample/test applications
□ Look for debug/development mode indicators
□ Check for exposed configuration files
□ Test for unnecessary HTTP methods (TRACE, OPTIONS)

PHASE 3: CHECK SECURITY HEADERS
─────────────────────────────────────────────────────
□ Check all security headers present
□ Verify HSTS, CSP, X-Frame-Options, etc.
□ Test cookie flags (Secure, HttpOnly, SameSite)
□ Check for server version disclosure

PHASE 4: CHECK ERROR HANDLING
─────────────────────────────────────────────────────
□ Trigger errors with malformed input
□ Check for stack traces in responses
□ Verify custom error pages for 4xx/5xx
□ Test for information leakage in errors

PHASE 5: CHECK CLOUD CONFIGURATION
─────────────────────────────────────────────────────
□ Check S3/Blob storage permissions
□ Check IAM policies and roles
□ Verify network security groups
□ Test for exposed metadata endpoints
```

### Nmap Service Detection

```bash
# Scan for open ports and service versions
$ nmap -sV -sC -O target.com

# Scan for specific misconfigurations
$ nmap --script http-default-accounts target.com
$ nmap --script http-enum target.com
$ nmap --script http-methods target.com
$ nmap --script http-server-header target.com
```

### Nikto Web Server Scanner

```bash
# Full web server misconfiguration scan
$ nikto -h https://target.com

# Output example:
+ Server: Apache/2.4.52 (Ubuntu)
+ /robots.txt: Robots file found
+ /: Directory listing enabled!
+ /phpinfo.php: PHP info file found
+ /manager/html: Tomcat manager found (default creds!)
+ /server-status: Server status page accessible
+ X-Frame-Options header not set
+ X-Content-Type-Options header not set
```

### Security Header Check

```bash
# Quick header check with curl
$ curl -I https://target.com

# Automated check with securityheaders.com
# Visit: https://securityheaders.com/?q=target.com

# Or use Mozilla Observatory:
# Visit: https://observatory.mozilla.org/
```

---

## 🛡️ How to Prevent

### 1. Automated Hardening Process

```yaml
# Example: Ansible playbook for web server hardening
---
- name: Harden Apache Web Server
  hosts: webservers
  tasks:
    - name: Disable directory listing
      lineinfile:
        path: /etc/apache2/apache2.conf
        regexp: "Options Indexes"
        line: "Options -Indexes"

    - name: Remove server version from headers
      lineinfile:
        path: /etc/apache2/conf-available/security.conf
        regexp: "ServerTokens"
        line: "ServerTokens Prod"

    - name: Disable TRACE method
      lineinfile:
        path: /etc/apache2/apache2.conf
        line: "TraceEnable Off"

    - name: Add security headers
      blockinfile:
        path: /etc/apache2/conf-available/security.conf
        block: |
          Header always set X-Frame-Options "DENY"
          Header always set X-Content-Type-Options "nosniff"
          Header always set X-XSS-Protection "1; mode=block"
          Header always set Strict-Transport-Security "max-age=31536000"
          Header always set Content-Security-Policy "default-src 'self'"
```

### 2. Remove Unnecessary Features

```bash
# Remove sample applications (Tomcat)
$ rm -rf /opt/tomcat/webapps/docs
$ rm -rf /opt/tomcat/webapps/examples
$ rm -rf /opt/tomcat/webapps/manager  # Or restrict access

# Disable unnecessary Apache modules
$ a2dismod status
$ a2dismod info
$ a2dismod autoindex

# Close unnecessary ports
$ ufw allow 80/tcp
$ ufw allow 443/tcp
$ ufw deny 21/tcp   # FTP
$ ufw deny 23/tcp   # Telnet
$ ufw enable
```

### 3. Environment-Specific Configuration

```typescript
// ✅ CORRECT: Different configs per environment
interface AppConfig {
  secretKey: string;
  debug: boolean;
  sessionCookie: { secure: boolean; httpOnly: boolean };
}

const baseConfig = {
  secretKey: process.env.SECRET_KEY!, // From env vars, not code!
};

const productionConfig: AppConfig = {
  ...baseConfig,
  debug: false, // NEVER true in production
  sessionCookie: { secure: true, httpOnly: true },
};

const developmentConfig: AppConfig = {
  ...baseConfig,
  debug: true, // OK in development only
  sessionCookie: { secure: false, httpOnly: true },
};

// Load based on environment
const config =
  process.env.NODE_ENV === "production" ? productionConfig : developmentConfig;
```

### 4. Centralized Error Handling

```typescript
import express, { Request, Response, NextFunction } from "express";
import winston from "winston";

const app = express();
const logger = winston.createLogger({
  /* ... */
});

// ✅ CORRECT: Custom error handlers that hide details

// 404 handler
app.use((req: Request, res: Response) => {
  res.status(404).json({ error: "Resource not found" });
});

// Global error handler
app.use((err: Error, req: Request, res: Response, _next: NextFunction) => {
  // Log full error details internally
  logger.error(`Internal error: ${err.message}`, { stack: err.stack });
  // Return generic message to user
  res.status(500).json({ error: "Something went wrong" });
});
```

### 5. Cloud Security Configuration

```hcl
# ✅ CORRECT: Terraform for secure S3 bucket
resource "aws_s3_bucket" "private_bucket" {
  bucket = "my-company-data"
}

# Block all public access
resource "aws_s3_bucket_public_access_block" "block" {
  bucket = aws_s3_bucket.private_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enable encryption
resource "aws_s3_bucket_server_side_encryption_configuration" "encrypt" {
  bucket = aws_s3_bucket.private_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

# Enable versioning for data recovery
resource "aws_s3_bucket_versioning" "versioning" {
  bucket = aws_s3_bucket.private_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}
```

### Prevention Summary Checklist

```
✅ Implement repeatable hardening process (automated)
✅ Remove all unnecessary features, samples, and documentation
✅ Use identical configs across dev/qa/prod (with different credentials)
✅ Review and update configurations with every patch cycle
✅ Implement application architecture segmentation
✅ Set all security headers correctly
✅ Disable directory listing and remove metadata files
✅ Use custom generic error pages (no stack traces!)
✅ Automate configuration verification
✅ Use identity federation / short-lived credentials (no static keys)
✅ Regularly scan with tools (Nikto, ScoutSuite, Prowler)
```

---

## 🧪 Hands-On Lab Walkthroughs

### Lab 1: PortSwigger — Information Disclosure

```
LAB: Information disclosure in error messages
URL: https://portswigger.net/web-security/information-disclosure/exploiting/lab-infoleak-in-error-messages

STEPS:
1. Click on a product
2. Modify the productId parameter to a non-integer: ?productId=test
3. Server returns a full stack trace including:
   - Apache Struts 2.3.31
4. Submit the framework version → Lab solved!
```

### Lab 2: DVWA — Security Misconfiguration

```
SETUP:
docker run -d -p 80:80 vulnerables/web-dvwa

EXERCISES:
1. Check for exposed phpinfo() → /phpinfo.php
2. Check for directory listing → /config/
3. Look at error messages with SQL injection attempts
4. Examine HTTP headers → Missing security headers
```

### Lab 3: AWS Misconfiguration Testing

```
# Use flaws.cloud for practice
URL: http://flaws.cloud/

# Level 1: Find open S3 bucket
$ aws s3 ls s3://flaws.cloud/ --no-sign-request

# Level 2: Access S3 bucket with any AWS account
$ aws s3 ls s3://level2-c8b217a33fcf1f839f6f1f73a00a9ae7.flaws.cloud \
  --profile any_aws_account
```

---

## 💬 Interview Q&A

### Q1: What is Security Misconfiguration?

**A:** Security Misconfiguration occurs when any part of the application stack — from OS to cloud services — is set up incorrectly, leaving security gaps. This includes default credentials, unnecessary features, verbose error messages, missing security headers, and overly permissive cloud configurations.

### Q2: Why did this move up to #2 in 2025?

**A:** The shift to highly configurable software (cloud-native, microservices, containerization) has dramatically increased the number of configuration points. Each new configuration option is a potential misconfiguration. 100% of tested applications had some form of misconfiguration.

### Q3: What are the most common security headers and what do they do?

**A:**

- **Strict-Transport-Security (HSTS):** Forces HTTPS connections
- **Content-Security-Policy (CSP):** Prevents XSS by controlling allowed sources
- **X-Frame-Options:** Prevents clickjacking by blocking framing
- **X-Content-Type-Options:** Prevents MIME-type sniffing attacks
- **Referrer-Policy:** Controls referrer information sharing
- **Permissions-Policy:** Controls browser feature access

### Q4: How do you test for XXE vulnerabilities?

**A:** Submit XML payloads with external entity declarations (like `<!ENTITY xxe SYSTEM "file:///etc/passwd">`) in any XML-accepting endpoint. If the server processes the entity and returns file contents or makes outbound connections (SSRF via XXE), it's vulnerable. Prevention: disable DTD processing entirely.

### Q5: What is the risk of exposing stack traces in production?

**A:** Stack traces reveal internal details like framework versions (enabling targeted CVE exploitation), database types and table names (useful for SQL injection), file paths (useful for path traversal), and technology stack details. This is reconnaissance gold for attackers.

### Q6: How do you secure cloud storage (S3 buckets)?

**A:** Block all public access using bucket policies, enable server-side encryption (SSE-KMS or SSE-S3), enable access logging and versioning, use IAM policies with least privilege, use bucket policies to restrict access by VPC or IP, and regularly audit with tools like AWS Config, Prowler, or ScoutSuite.

### Q7: What is the difference between hardening and patching?

**A:**

- **Hardening:** Configuring existing software securely (removing defaults, enabling protections, setting headers)
- **Patching:** Updating software to fix known vulnerabilities (applying security updates)
- Both are essential — a fully patched but unhardened system is still vulnerable.

### Q8: How would you automate security configuration checks?

**A:** Use Infrastructure as Code (Terraform, CloudFormation) for consistent deployments, configuration management tools (Ansible, Chef, Puppet) for hardening, CI/CD pipeline scans (Trivy, ScoutSuite, checkov), automated compliance checks (CIS Benchmarks), and regular scans with tools like Nikto, Mozilla Observatory, and SecurityHeaders.com.

---

## 🛠️ Tools & Resources

### Testing Tools

| Tool                    | Purpose                             | Type |
| ----------------------- | ----------------------------------- | ---- |
| **Nikto**               | Web server misconfiguration scanner | CLI  |
| **Nmap + NSE scripts**  | Port/service/misconfig scanning     | CLI  |
| **Mozilla Observatory** | Security header analysis            | Web  |
| **SecurityHeaders.com** | Quick header check                  | Web  |
| **ScoutSuite**          | Multi-cloud security auditing       | CLI  |
| **Prowler**             | AWS security best practices         | CLI  |
| **Checkov**             | Infrastructure as Code scanning     | CLI  |
| **testssl.sh**          | SSL/TLS configuration testing       | CLI  |
| **CIS-CAT**             | CIS Benchmark compliance            | CLI  |

### References

- [OWASP Testing Guide: Configuration Management](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/README)
- [OWASP ASVS V13: Configuration](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x22-V13-Configuration.md)
- [NIST Guide to General Server Hardening (SP 800-123)](https://csrc.nist.gov/publications/detail/sp/800-123/final)
- [CIS Security Configuration Benchmarks](https://www.cisecurity.org/cis-benchmarks/)

---

## 📌 Quick Reference Cheat Sheet

```
┌─────────────────────────────────────────────────────────────────┐
│          SECURITY MISCONFIGURATION — QUICK REFERENCE            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  MISCONFIG TYPE          │  HOW TO CHECK                        │
│  ─────────────────────── │  ─────────────────────────────────── │
│  Default credentials     │  Try admin/admin, root/(blank)       │
│  Directory listing       │  Browse directories in URL           │
│  Verbose errors          │  Submit malformed input, check resp  │
│  Missing headers         │  curl -I URL, securityheaders.com   │
│  Unnecessary services    │  nmap port scan                      │
│  Open cloud storage      │  aws s3 ls --no-sign-request        │
│  XXE                     │  Submit entity declaration in XML    │
│  Debug mode              │  Check for debug pages/endpoints     │
│  Server version exposed  │  Check Server: header in response    │
│                                                                 │
│  KEY PREVENTION:                                                │
│  ✅ Automated hardening (Ansible/Terraform)                     │
│  ✅ Remove ALL defaults & unnecessary features                  │
│  ✅ Custom error pages (no stack traces)                        │
│  ✅ All security headers set                                    │
│  ✅ Regular automated scans (Nikto, Prowler)                    │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

> **Previous:** [← A01:2025 — Broken Access Control](./1-broken_access_control.md)
> **Next:** [A03:2025 — Software Supply Chain Failures →](./3-software_supply_chain_failures.md)
