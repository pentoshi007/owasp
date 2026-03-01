# 🚪 API5:2023 – Broken Function Level Authorization (BFLA)

> **OWASP API Security Top 10 – 2023 Edition**
> **Risk Rating:** 🔴 Critical | **Prevalence:** Common | **Exploitability:** Easy

---

## 📑 Table of Contents

1. [What is BFLA?](#what-is-bfla)
2. [Why is it #5?](#why-is-it-5)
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

## What is BFLA?

**Broken Function Level Authorization (BFLA)** occurs when an API endpoint does not properly verify whether the authenticated user has the **required role or privilege** to call a specific function. Regular users can access administrative or privileged API endpoints.

### 💡 In Simple Terms

Imagine a company building with keycards:

- Regular employees can enter their office floor ✅
- But the keycard also opens the **CEO's office**, **server room**, and **HR records room** 🚨

In API terms: A regular user can call **admin-only** API endpoints because the API doesn't check their role.

### 🧩 Key Concepts

| Term                     | Meaning                                                            |
| ------------------------ | ------------------------------------------------------------------ |
| **Function**             | An API endpoint/action (e.g., create, delete, export, admin panel) |
| **Role**                 | User category with specific permissions (admin, user, manager)     |
| **BFLA**                 | User accesses a function restricted to a different role            |
| **BOLA**                 | User accesses an object belonging to a different user              |
| **Privilege Escalation** | Gaining higher access than intended                                |
| **Horizontal**           | Accessing another user's functions (same role)                     |
| **Vertical**             | Accessing admin functions (higher role)                            |

### ⚠️ BFLA vs BOLA

| Aspect              | BOLA (API1)                 | BFLA (API5)                  |
| ------------------- | --------------------------- | ---------------------------- |
| **What's wrong**    | Wrong **object** access     | Wrong **function** access    |
| **Example**         | User A reads User B's order | User reads admin's dashboard |
| **ID manipulation** | Change object ID            | Change endpoint URL          |
| **Question asked**  | "Can I see THIS data?"      | "Can I DO this action?"      |
| **Fix**             | Check object ownership      | Check user role/permission   |

---

## Why is it #5?

1. **Common in complex apps** – APIs with multiple roles (admin, user, moderator) often miss checks.
2. **Easy to discover** – Attackers guess admin URLs or find them in JS files/documentation.
3. **Easy to exploit** – Just change the URL or HTTP method.
4. **Massive impact** – Full administrative access, data export, user management.
5. **Hidden endpoints** – Security through obscurity fails when endpoints are discoverable.

---

## How Does It Work?

### 🎯 Attack Mechanism

```
Step 1: Regular user authenticates → gets JWT token
Step 2: User discovers admin endpoint (docs, JS, guessing)
Step 3: User calls admin endpoint with their regular token
Step 4: API doesn't check role → Admin action succeeds 🚨
```

### 🧬 Types of BFLA

#### 1. **Vertical Privilege Escalation**

Regular user accesses admin endpoints.

```http
# Regular user's endpoint
GET /api/users/me           ← Normal ✅

# Admin endpoint – no role check
GET /api/admin/users/all    ← Should be admin-only 🚨
DELETE /api/admin/users/123 ← Should be admin-only 🚨
GET /api/users/export_all   ← Should be admin-only 🚨
```

#### 2. **HTTP Method Manipulation**

Changing the HTTP method to access different functionality.

```http
# Allowed: View invites
GET /api/invites/{invite_guid}    ← Regular user ✅

# NOT allowed: Create invites (admin-only)
POST /api/invites/new             ← Same endpoint, different method 🚨
{
    "email": "attacker@evil.com",
    "role": "admin"
}
```

#### 3. **URL Path Guessing**

Exploiting predictable URL patterns.

```http
# Regular endpoint
GET /api/v1/users/me

# Guessed admin endpoints
GET /api/v1/admin/users
GET /api/admin/v1/users/all
GET /api/internal/users/export
GET /api/v1/users/export_all
GET /api/management/users
```

---

## Attack Flow Diagram

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────┐
│   Attacker   │     │   API Server     │     │   Database   │
│ (Regular User) │   │ (Missing Auth)   │     │              │
└──────┬───────┘     └────────┬─────────┘     └──────┬───────┘
       │                      │                       │
       │  1. Login normally   │                       │
       │  POST /api/login     │                       │
       │─────────────────────►│                       │
       │  ◄── JWT (role:user)─│                       │
       │                      │                       │
       │  2. Normal request   │                       │
       │  GET /api/invites/x  │                       │
       │─────────────────────►│                       │
       │  ◄── 200 OK ─────── │  (User's invite data) │
       │                      │                       │
       │  3. Discover admin   │                       │
       │  endpoint pattern    │                       │
       │                      │                       │
       │  4. Call admin EP    │                       │
       │  POST /api/invites/  │                       │
       │  new                 │                       │
       │  {"email":"attacker",│                       │
       │   "role":"admin"}    │                       │
       │─────────────────────►│  ⚠️ NO ROLE CHECK    │
       │                      │──────────────────────►│
       │                      │  ◄── Created ────────│
       │  ◄── 200 OK ─────── │                       │
       │                      │  🚨 Admin invite     │
       │                      │  created by regular   │
       │  5. Use admin invite │  user!                │
       │  to create admin     │                       │
       │  account             │                       │
       │   🚨 FULL ADMIN     │                       │
       │      ACCESS          │                       │
```

---

## Vulnerable vs Secure Code

### ❌ Vulnerable: No Role Check on Admin Endpoint

```python
# ❌ VULNERABLE – No role/permission verification
@app.route('/api/admin/users/all', methods=['GET'])
@jwt_required()  # Only checks authentication, NOT authorization
def get_all_users():
    # ⚠️ Any authenticated user can access this admin endpoint
    users = User.query.all()
    return jsonify([u.to_dict() for u in users]), 200

@app.route('/api/admin/users/<int:id>', methods=['DELETE'])
@jwt_required()  # Only checks authentication
def delete_user(id):
    # ⚠️ Any authenticated user can delete other users
    user = User.query.get(id)
    db.session.delete(user)
    db.session.commit()
    return jsonify({"message": "User deleted"}), 200
```

### ✅ Secure: Role-Based Access Control (RBAC)

```python
from functools import wraps

# ✅ SECURE – Role checking decorator
def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            current_user_id = get_jwt_identity()
            user = User.query.get(current_user_id)

            if user.role not in roles:
                return jsonify({"error": "Forbidden"}), 403  # ✅ Role check

            return f(*args, **kwargs)
        return decorated_function
    return decorator

@app.route('/api/admin/users/all', methods=['GET'])
@jwt_required()
@require_role('admin', 'superadmin')  # ✅ Only admins
def get_all_users():
    users = User.query.all()
    return jsonify([u.to_dict() for u in users]), 200

@app.route('/api/admin/users/<int:id>', methods=['DELETE'])
@jwt_required()
@require_role('superadmin')  # ✅ Only superadmins can delete
def delete_user(id):
    user = User.query.get(id)
    db.session.delete(user)
    db.session.commit()
    return jsonify({"message": "User deleted"}), 200
```

### ❌ Vulnerable: HTTP Method Not Checked

```javascript
// ❌ VULNERABLE – Different methods have different functions but same auth
app.all("/api/invites/:id", authenticate, async (req, res) => {
  if (req.method === "GET") {
    // View invite – all users
    const invite = await Invite.findById(req.params.id);
    res.json(invite);
  } else if (req.method === "POST") {
    // Create invite – should be admin only!
    // ⚠️ No role check for POST method
    const invite = await Invite.create(req.body);
    res.json(invite);
  } else if (req.method === "DELETE") {
    // Delete invite – should be admin only!
    // ⚠️ No role check for DELETE method
    await Invite.findByIdAndDelete(req.params.id);
    res.json({ message: "Deleted" });
  }
});
```

### ✅ Secure: Method-Specific Authorization

```javascript
// ✅ SECURE – Each method has appropriate authorization
app.get("/api/invites/:id", authenticate, async (req, res) => {
  const invite = await Invite.findById(req.params.id);
  res.json(invite);
});

app.post(
  "/api/invites",
  authenticate,
  authorizeRole("admin"),
  async (req, res) => {
    // ✅ Only admin can create invites
    const invite = await Invite.create(req.body);
    res.json(invite);
  },
);

app.delete(
  "/api/invites/:id",
  authenticate,
  authorizeRole("admin"),
  async (req, res) => {
    // ✅ Only admin can delete invites
    await Invite.findByIdAndDelete(req.params.id);
    res.json({ message: "Deleted" });
  },
);

// ✅ Authorization middleware
function authorizeRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Forbidden" });
    }
    next();
  };
}
```

---

## Real-World Attack Scenarios

### 📌 Scenario 1: Self-Promotion to Admin via Invite

**Setup:** Application only allows invited users. Mobile app triggers:

```http
GET /api/invites/{invite_guid}
```

**Attack:** Attacker guesses the admin endpoint:

```http
POST /api/invites/new
{
    "email": "attacker@evil.com",
    "role": "admin"
}
```

The endpoint exists and has no role check → attacker creates an admin invite → uses it to register as admin.

---

### 📌 Scenario 2: Mass User Data Export

**Setup:** Admin panel has a user export feature.

**Discovery:** Attacker inspects JS files and finds:

```javascript
// Found in admin-panel.js
const exportUrl = "/api/admin/v1/users/all";
```

**Attack:**

```http
GET /api/admin/v1/users/all
Authorization: Bearer <regular_user_token>
```

**Response (No role check):**

```json
[
  { "id": 1, "name": "Alice", "email": "alice@co.com", "ssn": "123-45-6789" },
  { "id": 2, "name": "Bob", "email": "bob@co.com", "ssn": "987-65-4321" }
  // ... all users exposed
]
```

---

## VAPT Testing Guide

### 🔍 Step-by-Step Testing Process

#### Step 1: Discover Hidden Endpoints

```bash
# Check API documentation (Swagger/OpenAPI)
curl https://api.target.com/swagger.json
curl https://api.target.com/api-docs
curl https://api.target.com/v1/openapi.json

# Inspect JavaScript files for API URLs
curl https://target.com/static/js/main.js | grep -i '/api/'

# Common admin endpoint patterns
/api/admin/
/api/v1/admin/
/api/internal/
/api/management/
/api/users/export_all
/api/users/all
/api/config
/api/debug
/api/system/
```

#### Step 2: Test with Regular User Token

```bash
# Try each discovered admin endpoint with regular user's token
for endpoint in "/api/admin/users" "/api/admin/config" "/api/users/export_all"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" \
        -H "Authorization: Bearer $REGULAR_USER_TOKEN" \
        "https://api.target.com$endpoint")
    echo "$endpoint → $status"
done

# Expected: 403 Forbidden
# Vulnerable: 200 OK (with admin data)
```

#### Step 3: Test HTTP Method Switching

```bash
# If GET works, try other methods
for method in GET POST PUT DELETE PATCH; do
    status=$(curl -s -o /dev/null -w "%{http_code}" \
        -X $method \
        -H "Authorization: Bearer $TOKEN" \
        "https://api.target.com/api/users/123")
    echo "$method → $status"
done
```

#### Step 4: Test URL Pattern Variations

```
If /api/users/me exists, try:
  /api/users/all
  /api/users/export
  /api/users/1 (other users)
  /api/admin/users
  /api/v2/users (different versions)
```

### 📋 Testing Checklist

| #   | Test Case                                               | Status |
| --- | ------------------------------------------------------- | ------ |
| 1   | Admin endpoints blocked for regular users?              | ☐      |
| 2   | HTTP method restrictions enforced?                      | ☐      |
| 3   | URL guessing returns 403 (not 404)?                     | ☐      |
| 4   | API docs don't expose admin endpoints to regular users? | ☐      |
| 5   | Role is server-validated (not client-side)?             | ☐      |
| 6   | Different API versions have same auth?                  | ☐      |
| 7   | Internal endpoints not accessible externally?           | ☐      |
| 8   | Can regular user call export/bulk endpoints?            | ☐      |
| 9   | POST/DELETE operations require elevated roles?          | ☐      |
| 10  | Admin controllers inherit from secure base class?       | ☐      |

---

## Tools & Techniques

### 🛠️ Autorize (Burp Extension)

Best tool for BFLA testing:

1. Browse as **admin** with proxy → captures all admin requests.
2. Autorize replays each request with **regular user's** token.
3. Shows which admin functions are accessible to regular users.

### 🛠️ Directory/Endpoint Fuzzing

```bash
# ffuf for endpoint discovery
ffuf -u https://api.target.com/api/FUZZ \
    -w /usr/share/wordlists/api-endpoints.txt \
    -H "Authorization: Bearer $TOKEN" \
    -mc 200,201,301,302

# gobuster for API endpoint discovery
gobuster dir -u https://api.target.com/api/ \
    -w /usr/share/wordlists/common-api-endpoints.txt \
    -H "Authorization: Bearer $TOKEN"
```

### 🛠️ Testing Script

```python
import requests

class BFLATester:
    def __init__(self, base_url, admin_token, user_token):
        self.base_url = base_url
        self.admin_headers = {"Authorization": f"Bearer {admin_token}"}
        self.user_headers = {"Authorization": f"Bearer {user_token}"}

    def test_endpoint(self, path, method='GET'):
        url = f"{self.base_url}{path}"

        # Test as admin (should work)
        admin_resp = requests.request(method, url, headers=self.admin_headers)

        # Test as regular user (should fail with 403)
        user_resp = requests.request(method, url, headers=self.user_headers)

        vulnerable = (admin_resp.status_code in [200, 201] and
                      user_resp.status_code in [200, 201])

        status = "🚨 VULNERABLE" if vulnerable else "✅ SECURE"
        print(f"{status} | {method} {path} | Admin: {admin_resp.status_code} | User: {user_resp.status_code}")

# Usage
tester = BFLATester("https://api.target.com", admin_token, user_token)
tester.test_endpoint("/api/admin/users")
tester.test_endpoint("/api/admin/config")
tester.test_endpoint("/api/users/export_all")
tester.test_endpoint("/api/invites/new", method="POST")
```

---

## Prevention & Mitigation

### ✅ Best Practices

| #   | Strategy                     | Details                                        |
| --- | ---------------------------- | ---------------------------------------------- |
| 1   | **Default deny**             | Deny all access unless explicitly granted      |
| 2   | **Centralized auth module**  | Single, consistent authorization module        |
| 3   | **Admin base controller**    | All admin routes inherit from authorized base  |
| 4   | **Review endpoints by role** | Map every endpoint to required roles           |
| 5   | **Method-level checks**      | Each HTTP method checks permissions separately |
| 6   | **Hide admin docs**          | Don't expose admin API docs to regular users   |

### 🏗️ Architecture Pattern

```python
# ✅ Admin base controller pattern
class AdminController:
    """Base class for all admin endpoints. All admin routes inherit from this."""

    def __init__(self):
        self.required_role = 'admin'

    def before_request(self):
        user = get_current_user()
        if user.role != self.required_role:
            abort(403)

class UserManagementController(AdminController):
    """All methods automatically require admin role."""

    def get_all_users(self):
        return User.query.all()  # ✅ Inherits admin check

    def delete_user(self, user_id):
        # Additional check for super-destructive actions
        if get_current_user().role != 'superadmin':
            abort(403)
        User.query.get(user_id).delete()
```

---

## Interview Q&A

### ❓ Q1: What's the difference between BOLA and BFLA?

**A:** **BOLA** = Accessing the wrong **data/object** (User A reads User B's profile). **BFLA** = Accessing the wrong **function** (regular user calls an admin endpoint). BOLA is about data-level authorization; BFLA is about function-level authorization. A user with BOLA has access to the correct endpoint but wrong data, while BFLA means they shouldn't be calling that endpoint at all.

---

### ❓ Q2: How do you discover hidden admin endpoints?

**A:**

1. Check API documentation (Swagger, OpenAPI specs)
2. Inspect client-side JavaScript for API URLs
3. Brute-force/fuzz common admin URL patterns
4. Check robots.txt and sitemap.xml
5. Analyze HTTP traffic by browsing as admin
6. Look for version differences (/v1/ vs /v2/)
7. Check error messages that may leak endpoint info

---

### ❓ Q3: What is the "default deny" approach?

**A:** Every endpoint denies access by default. Access is only granted when an explicit rule matches the user's role. This is the opposite of "allow all, then restrict." Implementation: Use middleware that returns 403 unless the user's role is in the endpoint's allowed roles list. This ensures no endpoint is accidentally left unprotected.

---

### ❓ Q4: Can BFLA exist in microservices?

**A:** Yes, commonly. If a microservice trusts all requests from the API gateway without independent role checks, an attacker who bypasses the gateway can access any function. Each service should independently validate user roles. Use service mesh or token-based authorization between services.

---

## Quick Reference Card

```
╔══════════════════════════════════════════════════════════╗
║    API5:2023 – Broken Function Level Authorization       ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  WHAT:  Regular users accessing admin/privileged funcs   ║
║  WHERE: Admin endpoints, destructive operations          ║
║  HOW:   URL guessing, method switching, JS inspection    ║
║  RISK:  Full admin access, data export, user deletion    ║
║                                                          ║
║  FIX:   ✅ Default deny all access                       ║
║         ✅ Centralized authorization module               ║
║         ✅ Admin routes inherit from secure base class    ║
║         ✅ Check role on EVERY endpoint                   ║
║         ✅ Per-method authorization                       ║
║                                                          ║
║  CWE:   CWE-285                                        ║
╚══════════════════════════════════════════════════════════╝
```

---

## References

| Resource                         | Link                                                                                      |
| -------------------------------- | ----------------------------------------------------------------------------------------- |
| OWASP API5:2023                  | https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/ |
| CWE-285: Improper Authorization  | https://cwe.mitre.org/data/definitions/285.html                                           |
| OWASP Access Control Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html            |
| OWASP Authorization Testing      | https://owasp.org/www-project-web-security-testing-guide/                                 |

---

> 📝 **Author's Note:** BFLA is the "hidden door" vulnerability. Never rely on security through obscurity. Even if admin URLs are complex, assume attackers will find them. **Every endpoint needs explicit role checks** – not just authentication, but authorization for the specific function!
