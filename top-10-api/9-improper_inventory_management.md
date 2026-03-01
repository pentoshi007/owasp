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

```python
# ❌ VULNERABLE – Old API v1 still running without security controls

# api/v1/routes.py (DEPRECATED but still accessible!)
@app_v1.route('/reset_password', methods=['POST'])
def reset_password_v1():
    token = request.json.get('token')
    new_password = request.json.get('password')

    # ⚠️ No rate limiting
    # ⚠️ No CAPTCHA
    # ⚠️ Simple 6-digit token → brute forceable
    user = User.query.filter_by(reset_token=token).first()
    if user:
        user.password = hash_password(new_password)
        db.session.commit()
        return jsonify({"message": "Password reset"}), 200
    return jsonify({"error": "Invalid token"}), 401

# api/v2/routes.py (CURRENT - secure)
@app_v2.route('/reset_password', methods=['POST'])
@limiter.limit("3 per hour")  # ✅ Rate limited
def reset_password_v2():
    # ✅ Strong token (UUID), rate limited, CAPTCHA
    # ... secure implementation
    pass
```

### ✅ Secure: API Version Management

```python
# ✅ SECURE – Proper API version management

# config.py
API_VERSIONS = {
    'v1': {'status': 'deprecated', 'sunset_date': '2024-01-01', 'active': False},
    'v2': {'status': 'current', 'sunset_date': None, 'active': True},
    'v3': {'status': 'beta', 'sunset_date': None, 'active': True, 'internal_only': True},
}

# middleware.py
def version_check_middleware():
    """Block deprecated versions and enforce security."""
    version = request.path.split('/')[2]  # /api/v1/...

    config = API_VERSIONS.get(version)
    if not config:
        return jsonify({"error": "Unknown API version"}), 404

    if not config['active']:
        return jsonify({
            "error": "This API version is deprecated",
            "message": f"Please migrate to v2. Sunset date was {config['sunset_date']}",
            "documentation": "https://docs.api.com/migration"
        }), 410  # 410 Gone

    if config.get('internal_only') and not is_internal_request(request):
        return jsonify({"error": "This version is internal only"}), 403
```

### ❌ Vulnerable: No API Documentation/Registry

```python
# ❌ VULNERABLE – Endpoints scattered with no central registry
# Nobody knows all the endpoints that exist

# team_a/routes.py
@app.route('/api/team_a/export_users')    # Forgotten endpoint
# team_b/routes.py
@app.route('/api/internal/debug')          # Debug endpoint in production!
# legacy/routes.py
@app.route('/api/v0/admin')               # Ancient admin panel still running
```

### ✅ Secure: Centralized API Registry

```python
# ✅ SECURE – Centralized API endpoint registry

class APIRegistry:
    """Central registry of all API endpoints."""

    _endpoints = {}

    @classmethod
    def register(cls, path, method, version, owner, auth_required=True,
                 rate_limit=None, data_classification='internal'):
        cls._endpoints[f"{method}:{path}"] = {
            'path': path,
            'method': method,
            'version': version,
            'owner': owner,
            'auth_required': auth_required,
            'rate_limit': rate_limit,
            'data_classification': data_classification,
            'registered_at': datetime.utcnow(),
            'last_reviewed': datetime.utcnow()
        }

    @classmethod
    def audit(cls):
        """Find unregistered or stale endpoints."""
        issues = []
        for key, endpoint in cls._endpoints.items():
            age = (datetime.utcnow() - endpoint['last_reviewed']).days
            if age > 90:
                issues.append(f"⚠️ {key}: Not reviewed in {age} days")
        return issues

# Registration
APIRegistry.register('/api/v2/users', 'GET', 'v2', 'team-auth',
                      data_classification='pii')
APIRegistry.register('/api/v2/products', 'GET', 'v2', 'team-catalog',
                      auth_required=False, data_classification='public')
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
