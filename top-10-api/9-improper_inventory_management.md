# 📋 API9:2023 – Improper Inventory Management

> **OWASP API Security Top 10 – 2023 Edition**
> **Risk Rating:** 🟠 High | **Prevalence:** Widespread | **Exploitability:** Medium

---

## 📑 Table of Contents

1. [What is Improper Inventory Management?](#what-is-improper-inventory-management)
2. [Why is it #9?](#why-is-it-9)
3. [How Does It Work?](#how-does-it-work)
4. [Attack Flow Diagram](#attack-flow-diagram)
5. [Vulnerable vs Secure Code](#vulnerable-vs-secure-code)
6. [Real-World Attack Scenarios](#real-world-attack-scenarios)
7. [VAPT Testing Guide](#vapt-testing-guide)
8. [Tools & Techniques](#tools--techniques)
9. [Prevention & Mitigation](#prevention--mitigation)
10. [Interview Q&A](#interview-qa)
11. [Quick Reference Card](#quick-reference-card)
12. [References](#references)

---

## What is Improper Inventory Management?

**Improper Inventory Management** occurs when organizations fail to maintain proper documentation and oversight of their APIs – including which versions are running, which environments are exposed, and how data flows to third parties.

### 💡 In Simple Terms

Imagine a big warehouse with no inventory system:

- You don't know what's in the building (unknown API endpoints)
- Old expired products are still on the shelves (deprecated API versions)
- Side doors are left unlocked (exposed dev/staging environments)
- You're sharing products with others but don't track what goes where (unmonitored data flows)

### 🧩 Key Concepts

| Term                | Meaning                                                                        |
| ------------------- | ------------------------------------------------------------------------------ |
| **API Inventory**   | A complete list of all API endpoints, versions, and environments               |
| **Shadow API**      | An API endpoint that exists but isn't documented or known to the security team |
| **Zombie API**      | An old/deprecated API that's still running but forgotten                       |
| **API Version**     | Different iterations of the API (v1, v2, beta)                                 |
| **API Environment** | Where the API runs (production, staging, dev, test)                            |
| **Data Flow**       | How data moves between your API and third-party services                       |
| **API Gateway**     | A managed entry point for all API traffic                                      |

### ⚠️ Two Types of Blindspots

```
┌──────────────────────────────────────────────────────────┐
│              API Inventory Blindspots                     │
├───────────────────────────┬──────────────────────────────┤
│   DOCUMENTATION BLINDSPOT │     DATA FLOW BLINDSPOT      │
├───────────────────────────┼──────────────────────────────┤
│                           │                               │
│ ❓ Which environment is   │ ❓ What data goes to third    │
│   this API running in?    │   parties?                    │
│                           │                               │
│ ❓ Who has network access? │ ❓ Is there business          │
│   (public, internal,      │   justification?              │
│    partners)              │                               │
│                           │ ❓ What type of sensitive      │
│ ❓ Which API version?      │   data is shared?             │
│                           │                               │
│ ❓ Is documentation        │ ❓ Is there visibility        │
│   up to date?             │   into the flow?              │
│                           │                               │
│ ❓ Is there a retirement   │ ❓ What happens if the        │
│   plan?                   │   third party is breached?    │
│                           │                               │
└───────────────────────────┴──────────────────────────────┘
```

---

## Why is it #9?

1. **API sprawl** – Organizations have hundreds of APIs, many undocumented.
2. **Old versions linger** – Deprecated APIs continue running without security updates.
3. **Dev/staging exposure** – Non-production environments accessible from the internet.
4. **Third-party data sharing** – Data flows to partners/vendors without proper tracking.
5. **Shadow APIs** – New endpoints created by developers without security review.

---

## How Does It Work?

### 🎯 Attack Vectors

#### 1. **Old API Version Exploitation**

```
Production (v3): Has rate limiting, 2FA, CSRF protection ✅
Old version (v1): Still running, NO rate limiting, NO 2FA ❌

Attacker targets v1 to bypass v3's security controls
```

#### 2. **Exposed Beta/Dev Environment**

```
Production:   api.socialnetwork.owasp.org       → Has WAF, rate limiting ✅
Beta:         beta.api.socialnetwork.owasp.org  → No WAF, no rate limiting ❌

Same code, same data, but beta has weaker security controls
```

#### 3. **Shadow API Discovery**

```
Documented endpoints:          Real endpoints (via scanning):
├─ /api/v2/users              ├─ /api/v2/users
├─ /api/v2/products           ├─ /api/v2/products
├─ /api/v2/orders             ├─ /api/v2/orders
└─ /api/v2/auth               ├─ /api/v2/auth
                               ├─ /api/v1/users        ← Zombie API!
                               ├─ /api/internal/debug   ← Shadow API!
                               ├─ /api/admin/export     ← Shadow API!
                               └─ /api/test/users       ← Dev endpoint!
```

#### 4. **Uncontrolled Data Flow to Third Parties**

```
Your API → Third-Party Analytics (shares user behavior data)
Your API → Partner API (shares user PII)
Your API → Ad Network (shares browsing data)

If the third party is breached, YOUR users' data is exposed.
```

---

## Attack Flow Diagram

### Beta Environment Exploitation

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────────┐
│   Attacker   │     │  Beta API Server  │     │  Same Database   │
│  (Researcher)│     │  (No Rate Limit)  │     │  (Prod Data!)    │
└──────┬───────┘     └────────┬─────────┘     └────────┬─────────┘
       │                      │                         │
       │  1. Discovers beta   │                         │
       │  subdomain via DNS   │                         │
       │  recon               │                         │
       │                      │                         │
       │  2. POST /forgot     │                         │
       │  {"email":"victim"}  │                         │
       │─────────────────────►│  3. Generate reset     │
       │                      │  token (6 digits)      │
       │  ◄── 200 OK ────────│────────────────────────►│
       │                      │                         │
       │  4. Brute force      │                         │
       │  all 6-digit tokens  │                         │
       │  (000000 → 999999)   │                         │
       │                      │  ⚠️ No rate limiting   │
       │  POST /reset_pass    │  on beta!              │
       │  {"token":"000001"}  │                         │
       │─────────────────────►│                         │
       │  ◄── 401 ───────────│                         │
       │                      │                         │
       │  POST /reset_pass    │                         │
       │  {"token":"482937"}  │                         │
       │─────────────────────►│                         │
       │  ◄── 200 OK ────────│  🚨 PASSWORD RESET!    │
       │                      │                         │
       │  Token found!        │  Using PRODUCTION      │
       │  Reset any user's    │  database via BETA     │
       │  password 🚨        │  environment            │
```

### Data Flow Breach (Facebook-Cambridge Analytica Pattern)

```
┌──────────────────────────────────────────────────────────────┐
│              Uncontrolled Data Flow Attack                     │
├──────────────────────────────────────────────────────────────┤
│                                                               │
│  Social Network API                                          │
│  ├─ Users consent to share: name, email                      │
│  ├─ API also shares: friends list, interests, photos         │
│  └─ No monitoring of what data actually flows out            │
│                                                               │
│  Third-Party App                                              │
│  ├─ Gets consent from 270,000 users                          │
│  ├─ But accesses data of 50,000,000 users (friends of users) │
│  └─ Sells data for targeted manipulation                     │
│                                                               │
│  Result: 50M users' data compromised                         │
│  Root Cause: No data flow monitoring or restrictions 🚨      │
│                                                               │
└──────────────────────────────────────────────────────────────┘
```

---

## Vulnerable vs Secure Code

### ❌ Vulnerable: Old API Version Still Active

```typescript
// ❌ VULNERABLE – Old API v1 still running without security controls

// routes/v1.ts (DEPRECATED but still accessible!)
v1Router.post("/reset_password", async (req: Request, res: Response) => {
  const { token, password } = req.body;

  // ⚠️ No rate limiting
  // ⚠️ No CAPTCHA
  // ⚠️ Simple 6-digit token → brute forceable
  const user = await User.findOne({ resetToken: token });
  if (user) {
    user.password = await hashPassword(password);
    await user.save();
    return res.json({ message: "Password reset" });
  }
  res.status(401).json({ error: "Invalid token" });
});

// routes/v2.ts (CURRENT - secure)
v2Router.post(
  "/reset_password",
  rateLimit({ windowMs: 3600000, max: 3 }), // ✅ Rate limited
  async (req: Request, res: Response) => {
    // ✅ Strong token (UUID), rate limited, CAPTCHA
    // ... secure implementation
  },
);
```

### ✅ Secure: API Version Management

```typescript
import { Router, Request, Response, NextFunction } from "express";

// ✅ SECURE – Proper API version management
interface VersionConfig {
  status: "deprecated" | "current" | "beta";
  sunsetDate: string | null;
  active: boolean;
  internalOnly?: boolean;
}

const API_VERSIONS: Record<string, VersionConfig> = {
  v1: { status: "deprecated", sunsetDate: "2024-01-01", active: false },
  v2: { status: "current", sunsetDate: null, active: true },
  v3: { status: "beta", sunsetDate: null, active: true, internalOnly: true },
};

// Middleware to block deprecated versions and enforce security
function versionCheck(req: Request, res: Response, next: NextFunction) {
  const version = req.path.split("/")[2]; // /api/v1/...

  const config = API_VERSIONS[version];
  if (!config) {
    return res.status(404).json({ error: "Unknown API version" });
  }

  if (!config.active) {
    return res.status(410).json({
      // 410 Gone
      error: "This API version is deprecated",
      message: `Please migrate to v2. Sunset date was ${config.sunsetDate}`,
      documentation: "https://docs.api.com/migration",
    });
  }

  if (config.internalOnly && !isInternalRequest(req)) {
    return res.status(403).json({ error: "This version is internal only" });
  }

  next();
}

app.use("/api", versionCheck);
```

### ❌ Vulnerable: No API Documentation/Registry

```typescript
// ❌ VULNERABLE – Endpoints scattered with no central registry
// Nobody knows all the endpoints that exist

// teamA/routes.ts
app.get('/api/team_a/export_users', ...);     // Forgotten endpoint
// teamB/routes.ts
app.get('/api/internal/debug', ...);           // Debug endpoint in production!
// legacy/routes.ts
app.get('/api/v0/admin', ...);                // Ancient admin panel still running
```

### ✅ Secure: Centralized API Registry

```typescript
// ✅ SECURE – Centralized API endpoint registry

interface EndpointEntry {
  path: string;
  method: string;
  version: string;
  owner: string;
  authRequired: boolean;
  rateLimit?: string;
  dataClassification: string;
  registeredAt: Date;
  lastReviewed: Date;
}

class APIRegistry {
  private static endpoints: Map<string, EndpointEntry> = new Map();

  static register(
    path: string,
    method: string,
    version: string,
    owner: string,
    options: Partial<EndpointEntry> = {},
  ): void {
    const key = `${method}:${path}`;
    this.endpoints.set(key, {
      path,
      method,
      version,
      owner,
      authRequired: options.authRequired ?? true,
      rateLimit: options.rateLimit,
      dataClassification: options.dataClassification ?? "internal",
      registeredAt: new Date(),
      lastReviewed: new Date(),
    });
  }

  static audit(): string[] {
    const issues: string[] = [];
    for (const [key, endpoint] of this.endpoints) {
      const ageDays = Math.floor(
        (Date.now() - endpoint.lastReviewed.getTime()) / (1000 * 60 * 60 * 24),
      );
      if (ageDays > 90) {
        issues.push(`⚠️ ${key}: Not reviewed in ${ageDays} days`);
      }
    }
    return issues;
  }
}

// Registration
APIRegistry.register("/api/v2/users", "GET", "v2", "team-auth", {
  dataClassification: "pii",
});
APIRegistry.register("/api/v2/products", "GET", "v2", "team-catalog", {
  authRequired: false,
  dataClassification: "public",
});
```

---

## Real-World Attack Scenarios

### 📌 Scenario 1: Beta API Bypasses Rate Limiting

**Setup:** Social network has production API with rate limiting and a beta API without it.

```
Production: api.socialnetwork.owasp.org (✅ rate limited)
Beta:       beta.api.socialnetwork.owasp.org (❌ no rate limit)
```

**Attack:** Researcher brute-forces 6-digit password reset token on beta:

```bash
for token in $(seq -w 000000 999999); do
    response=$(curl -s -w "%{http_code}" -o /dev/null \
        "https://beta.api.socialnetwork.owasp.org/reset_password" \
        -d "{\"token\":\"$token\",\"password\":\"hacked123\"}")
    if [ "$response" = "200" ]; then
        echo "Token found: $token"
        break
    fi
done
```

**Impact:** Can reset any user's password via the unprotected beta endpoint.

---

### 📌 Scenario 2: Cambridge Analytica-Style Data Leak

**Setup:** Social network API allows third-party apps to access user data through consent.

**Issue:** API shares not just the user's data but also their friends' data, without proper restrictions or monitoring.

**Impact:**

- 270,000 users consent → 50,000,000 users' data exposed
- No data flow monitoring → breach not detected until the media reports it

---

## VAPT Testing Guide

### 🔍 Step-by-Step Testing

#### Step 1: Discover API Endpoints and Versions

```bash
# DNS enumeration for API hosts
subfinder -d target.com | grep api
amass enum -d target.com | grep api

# Common API subdomains
api.target.com
api-dev.target.com
api-staging.target.com
api-beta.target.com
api-v1.target.com
dev.api.target.com
staging.api.target.com
internal-api.target.com
```

#### Step 2: Find Old API Versions

```bash
# Try different version paths
for v in v0 v1 v2 v3 v4 beta alpha internal; do
    status=$(curl -s -o /dev/null -w "%{http_code}" \
        "https://api.target.com/api/$v/users")
    echo "Version $v: $status"
done
```

#### Step 3: Compare Security Controls

```bash
# Test rate limiting on each version
for version in v1 v2; do
    echo "Testing $version rate limiting..."
    for i in $(seq 1 20); do
        status=$(curl -s -o /dev/null -w "%{http_code}" \
            "https://api.target.com/api/$version/login" \
            -X POST -d '{"user":"test","pass":"test"}')
        echo "  Attempt $i: $status"
    done
done
# v1 should show 429 at same threshold as v2
```

#### Step 4: Check API Documentation Exposure

```bash
# Common API documentation paths
curl -s https://api.target.com/swagger.json
curl -s https://api.target.com/openapi.json
curl -s https://api.target.com/api-docs
curl -s https://api.target.com/docs
curl -s https://api.target.com/graphql?query={__schema{types{name}}}
```

### 📋 Testing Checklist

| #   | Test Case                                         | Status |
| --- | ------------------------------------------------- | ------ |
| 1   | All API versions have same security controls?     | ☐      |
| 2   | Deprecated versions are decommissioned?           | ☐      |
| 3   | Dev/staging environments not publicly accessible? | ☐      |
| 4   | API documentation accurate and up-to-date?        | ☐      |
| 5   | Non-production environments use test data?        | ☐      |
| 6   | All API endpoints documented in registry?         | ☐      |
| 7   | Third-party data flows inventoried?               | ☐      |
| 8   | Shadow APIs discovered and documented?            | ☐      |
| 9   | API gateway tracks all endpoints?                 | ☐      |
| 10  | Retirement plan exists for each version?          | ☐      |

---

## Tools & Techniques

### 🛠️ API Discovery

```bash
# Kiterunner – API endpoint discovery
kr scan https://api.target.com -w routes-large.kite

# GAU (GetAllURLs) – Historical URL discovery
gau api.target.com | grep -i "/api/"

# Wayback Machine – Find old API endpoints
waybackurls api.target.com | grep -i "v1\|beta\|staging"
```

### 🛠️ Amass (Subdomain Discovery)

```bash
amass enum -d target.com -o subdomains.txt
grep -i api subdomains.txt
```

---

## Prevention & Mitigation

### ✅ Best Practices

| #   | Strategy                    | Details                                              |
| --- | --------------------------- | ---------------------------------------------------- |
| 1   | **Inventory all API hosts** | Document environment, access level, version for each |
| 2   | **Document data flows**     | Track sensitive data to/from third parties           |
| 3   | **Auto-generate docs**      | Use OpenAPI/Swagger, build docs in CI/CD             |
| 4   | **API version retirement**  | Set sunset dates, enforce migration                  |
| 5   | **Equal security**          | All versions/environments get same security controls |
| 6   | **API gateway**             | Route all traffic through a managed gateway          |
| 7   | **No prod data in dev**     | Use synthetic data for non-production environments   |
| 8   | **Regular audits**          | Scan for shadow/zombie APIs quarterly                |

---

## Interview Q&A

### ❓ Q1: What is a "Shadow API" and why is it dangerous?

**A:** A Shadow API is an endpoint that exists in production but isn't documented or known to the security team. It's dangerous because: (1) It bypasses security reviews. (2) It may lack proper authentication/authorization. (3) It can't be monitored if no one knows it exists. (4) It may expose sensitive data. Common causes: developer testing endpoints left in production, auto-generated endpoints by frameworks, forgotten microservices.

---

### ❓ Q2: What is a "Zombie API"?

**A:** A Zombie API is an old, deprecated version of an API that's still accessible. It typically has weaker security controls (no rate limiting, weaker auth) because security improvements were only applied to newer versions. Attackers target zombie APIs to bypass modern security controls while accessing the same backend data.

---

### ❓ Q3: Why is API versioning a security concern?

**A:** When you release v2 with better security, v1 often stays running. If v1 lacks improvements like rate limiting, stronger auth, or input validation, attackers simply target v1 instead. All active API versions must have equivalent security controls, or deprecated versions must be decommissioned.

---

### ❓ Q4: How do you discover shadow APIs in an organization?

**A:**

1. **Traffic analysis** – Monitor API gateway logs for undocumented endpoints.
2. **DNS enumeration** – Discover API-related subdomains.
3. **Source code scanning** – Grep for route definitions across all repositories.
4. **Network scanning** – Scan internal networks for HTTP services.
5. **API documentation comparison** – Compare documented vs actual endpoints.
6. **Web archive** – Check Wayback Machine for historical API endpoints.

---

## Quick Reference Card

```
╔══════════════════════════════════════════════════════════╗
║      API9:2023 – Improper Inventory Management           ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  WHAT:  Unknown/unmanaged API endpoints, versions, data  ║
║  WHERE: Old versions, beta environments, shadow APIs     ║
║  HOW:   DNS recon, version fuzzing, doc comparison       ║
║  RISK:  Bypass security via old versions, data leaks     ║
║                                                          ║
║  KEY TERMS:                                              ║
║    Shadow API: Exists but undocumented                   ║
║    Zombie API: Deprecated but still running              ║
║    Data Flow:  Untracked data to third parties           ║
║                                                          ║
║  FIX:   ✅ Maintain complete API inventory               ║
║         ✅ Decommission deprecated versions              ║
║         ✅ Auto-generate API documentation               ║
║         ✅ Equal security across all versions            ║
║         ✅ Track third-party data flows                   ║
║         ✅ No production data in dev/staging              ║
║                                                          ║
║  CWE:   CWE-1059                                       ║
╚══════════════════════════════════════════════════════════╝
```

---

## References

| Resource                                       | Link                                                                                |
| ---------------------------------------------- | ----------------------------------------------------------------------------------- |
| OWASP API9:2023                                | https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/ |
| CWE-1059: Insufficient Technical Documentation | https://cwe.mitre.org/data/definitions/1059.html                                    |
| OWASP API Security Testing Guide               | https://owasp.org/www-project-web-security-testing-guide/                           |

---

> 📝 **Author's Note:** You can't protect what you don't know exists. API inventory management isn't glamorous, but failing to track your APIs is like having an alarm system but leaving random doors unlocked. Scan for shadow APIs regularly and decommission zombie APIs immediately!
