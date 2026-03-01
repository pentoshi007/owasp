# 🔐 A01:2025 — Broken Access Control

> **OWASP Top 10 Rank:** #1 (Unchanged from 2021)
> **Incidence Rate:** 100% of applications tested had some form of broken access control
> **Key CWEs:** CWE-200, CWE-201, CWE-918 (SSRF), CWE-352 (CSRF)

---

## 📋 Table of Contents

1. [What Is Broken Access Control?](#-what-is-broken-access-control)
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

## 🧠 What Is Broken Access Control?

**Access control** enforces policies so that users can only perform actions within their intended permissions. When these controls fail, attackers can:

- 📖 **Read** data they shouldn't see (Confidentiality breach)
- ✏️ **Modify** or **delete** data they shouldn't touch (Integrity breach)
- ⚡ **Execute** business functions beyond their authorized role (Authorization bypass)

### Simple Analogy

Think of a hotel. Your keycard should only open **your** room. Broken access control is like having a master key that opens **every** room — or worse, no locks at all.

```
┌─────────────────────────────────────────────────────────────────┐
│                    ACCESS CONTROL MODEL                        │
│                                                                 │
│   User Request ──► Authentication ──► Authorization ──► Resource│
│       │                  │                  │              │    │
│       │            "Who are you?"    "Are you allowed?"  "Here" │
│       │                  │                  │              │    │
│       │              ✅ Pass            ✅ Pass         ✅ OK  │
│       │              ❌ Fail            ❌ BROKEN! ◄── THE BUG │
│       │                                                        │
│   Broken Access Control = Authorization check is missing,      │
│   weak, or bypassable                                          │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Why It Matters

| Metric                 | Value                                                     |
| ---------------------- | --------------------------------------------------------- |
| **OWASP Rank**         | #1 (most critical)                                        |
| **% of Apps Affected** | 100%                                                      |
| **Testing Coverage**   | Highest occurrences in contributed data                   |
| **CVE Count**          | Second-highest number of related CVEs                     |
| **Real-World Impact**  | Data breaches, privilege escalation, full system takeover |

### Real-World Breaches Caused by Broken Access Control

- **Capital One (2019):** SSRF vulnerability allowed access to AWS metadata → 100M+ records stolen
- **Facebook (2018):** IDOR in "View As" feature → 50M accounts exposed
- **Parler (2021):** Sequential post IDs + no auth → entire platform data scraped

---

## 📚 Core Concepts Explained

### 1. Principle of Least Privilege (PoLP)

> **Rule:** Users should have the _minimum_ level of access needed to perform their job — nothing more.

```
❌ BAD:  All users have admin access by default
✅ GOOD: Users get only specific permissions they need

Example Role Matrix:
┌──────────┬────────┬───────┬────────┬────────┐
│ Action   │ Guest  │ User  │ Editor │ Admin  │
├──────────┼────────┼───────┼────────┼────────┤
│ View     │   ✅   │  ✅   │   ✅   │   ✅   │
│ Create   │   ❌   │  ✅   │   ✅   │   ✅   │
│ Edit     │   ❌   │  Own  │   All  │   All  │
│ Delete   │   ❌   │  ❌   │   Own  │   All  │
│ Admin    │   ❌   │  ❌   │   ❌   │   ✅   │
└──────────┴────────┴───────┴────────┴────────┘
```

### 2. Horizontal vs Vertical Access Control

```
VERTICAL ACCESS CONTROL (Different privilege levels)
┌──────────────┐
│    Admin      │  ◄── Can do everything
├──────────────┤
│   Manager     │  ◄── Can manage users
├──────────────┤
│    User       │  ◄── Basic access
└──────────────┘
⬆ Vertical Privilege Escalation = User → Admin

HORIZONTAL ACCESS CONTROL (Same privilege, different data)
┌──────┐  ┌──────┐  ┌──────┐
│User A│  │User B│  │User C│
│Data A│  │Data B│  │Data C│
└──────┘  └──────┘  └──────┘
⬅➡ Horizontal Privilege Escalation = User A sees User B's data
```

### 3. IDOR — Insecure Direct Object Reference

An IDOR occurs when the application uses a user-controllable reference (like an ID) to access an object **without verifying if the user is authorized**.

```
GET /api/user/profile?id=1001   ← Your request (you are user 1001)
GET /api/user/profile?id=1002   ← You change ID → See someone else's profile! 🚨

The server just fetches whatever ID you pass without checking ownership.
```

### 4. CORS (Cross-Origin Resource Sharing) Misconfig

```
❌ DANGEROUS (allows any origin):
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true

✅ SAFE (whitelist specific origins):
Access-Control-Allow-Origin: https://trusted-app.example.com
```

### 5. JWT (JSON Web Token) Manipulation

```
JWT Structure:
HEADER.PAYLOAD.SIGNATURE

Decoded Payload:
{
  "sub": "user123",
  "role": "user",        ← Attacker changes to "admin"
  "exp": 1709294400
}

Attack: If the server doesn't verify the signature properly,
the attacker can escalate privileges by modifying the role claim.
```

---

## 🔍 Common Vulnerability Types

### Type 1: URL/Parameter Tampering

```http
# Normal user accessing their account
GET /app/accountInfo?acct=12345 HTTP/1.1

# Attacker changes the parameter
GET /app/accountInfo?acct=99999 HTTP/1.1
# ↑ Now viewing another user's account!
```

### Type 2: Force Browsing

```http
# Regular user page
https://example.com/app/getappInfo

# Admin page — just guess the URL!
https://example.com/app/admin_getappInfo
# ↑ If no server-side auth check, anyone can access this!
```

### Type 3: HTTP Method Tampering

```http
# API endpoint protected for GET but not for other methods
GET  /api/users/delete/123  → 403 Forbidden ✅
POST /api/users/delete/123  → 200 OK  ❌ (No check on POST!)
PUT  /api/users/delete/123  → 200 OK  ❌ (No check on PUT!)
```

### Type 4: Frontend-Only Access Control

```javascript
// ❌ BAD: Access control only in the frontend
if (user.role !== "admin") {
  window.location.href = "/dashboard";
  // Attacker bypasses this with curl, Burp Suite, etc.
}

// The backend API has NO authorization check
// Attacker directly calls:
// $ curl https://example.com/api/admin/deleteUser?id=123
```

### Type 5: Path Traversal

```http
# Trying to access files outside the intended directory
GET /download?file=../../../etc/passwd HTTP/1.1

# Or encoded versions
GET /download?file=..%2F..%2F..%2Fetc%2Fpasswd HTTP/1.1
```

### Type 6: Metadata / Token Manipulation

```http
# Modifying JWT to escalate privileges
# Original token claims:
{
  "userId": 1001,
  "role": "user"
}

# Tampered token claims:
{
  "userId": 1001,
  "role": "admin"    ← Changed!
}
```

### Type 7: CORS Misconfiguration

```http
# The attacker's site sends a request:
Origin: https://evil-attacker.com

# Server responds with:
Access-Control-Allow-Origin: https://evil-attacker.com
Access-Control-Allow-Credentials: true
# ↑ This reflects ANY origin — extremely dangerous!
```

---

## 💣 Practical Attack Scenarios

### Scenario 1: IDOR — Accessing Another User's Account

```
STEP-BY-STEP ATTACK:

1. Login as normal user (user_id=1001)
2. Navigate to your profile page
3. Observe URL: https://example.com/app/accountInfo?acct=1001
4. Change acct parameter: ?acct=1002
5. ⚠️ If you see user 1002's data → IDOR vulnerability!

VULNERABLE CODE (Java):
─────────────────────────────────────────────────────
// ❌ No authorization check — just uses the parameter directly
String acct = request.getParameter("acct");
pstmt.setString(1, acct);
ResultSet results = pstmt.executeQuery();

// ✅ FIXED — Verify ownership
String acct = request.getParameter("acct");
String loggedInUser = session.getAttribute("userId");
if (!acct.equals(loggedInUser)) {
    response.sendError(HttpServletResponse.SC_FORBIDDEN);
    return;
}
pstmt.setString(1, acct);
ResultSet results = pstmt.executeQuery();
```

### Scenario 2: Force Browsing to Admin Pages

```
STEP-BY-STEP ATTACK:

1. You are logged in as a regular user
2. You discover admin URLs by:
   - Looking at JavaScript/HTML source code
   - Checking robots.txt or sitemap.xml
   - Directory bruteforcing with tools like dirsearch
3. Navigate to: https://example.com/app/admin_getappInfo
4. ⚠️ If you get 200 OK instead of 403 → Broken Access Control!

HOW TO TEST:
─────────────────────────────────────────────────────
# Using curl (no browser needed = no frontend restrictions)
$ curl -H "Cookie: session=<your_user_session>" \
       https://example.com/app/admin_getappInfo

# Using Burp Suite:
# Intercept request → Change URL path → Forward
```

### Scenario 3: Bypassing Frontend Access Control

```
ATTACK FLOW:
─────────────────────────────────────────────────────
Browser (Frontend):
┌───────────────────────────────────┐
│ if (user.role !== 'admin') {      │
│   redirect('/dashboard');  ← blocks in browser only
│ }                                 │
└───────────────────────────────────┘

Attacker's Terminal:
┌───────────────────────────────────┐
│ $ curl https://example.com/       │
│         app/admin_getappInfo      │
│                                   │
│ Response: 200 OK ← Full admin data│
└───────────────────────────────────┘

WHY? The backend never checks authorization.
Frontend-only controls are NOT security controls.
```

### Scenario 4: JWT Token Manipulation

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Login and receive JWT token
2. Decode the token (jwt.io or base64 decode):
   Header:  {"alg": "HS256", "typ": "JWT"}
   Payload: {"sub": "user@example.com", "role": "user", "exp": 1709294400}

3. Attack Option A — Change algorithm to "none":
   Header:  {"alg": "none", "typ": "JWT"}
   Payload: {"sub": "user@example.com", "role": "admin"}
   Signature: (empty)

4. Attack Option B — Brute force weak secret key:
   $ hashcat -m 16500 jwt_token.txt wordlist.txt
   # If secret is "password123" → forge any token

5. Send modified token to API
6. ⚠️ If server accepts → JWT vulnerability!
```

### Scenario 5: SSRF (Server-Side Request Forgery)

```
ATTACK FLOW:
─────────────────────────────────────────────────────
Application has a feature to fetch URLs:
POST /api/fetch-url
{"url": "https://example.com/page"}

Attacker changes the URL to internal resources:
POST /api/fetch-url
{"url": "http://169.254.169.254/latest/meta-data/"}
           ↑ AWS Metadata endpoint — leaks credentials!

POST /api/fetch-url
{"url": "http://localhost:8080/admin"}
           ↑ Access internal admin panel!
```

---

## 🔬 How to Detect (VAPT Approach)

### Testing Methodology

```
PHASE 1: RECONNAISSANCE
─────────────────────────────────────────────────────
□ Map all endpoints and their required roles
□ Identify all user-controllable parameters (IDs, tokens, paths)
□ Find hidden endpoints (robots.txt, JS files, API docs)
□ Note all API methods (GET, POST, PUT, DELETE)

PHASE 2: TESTING HORIZONTAL ACCESS CONTROL
─────────────────────────────────────────────────────
□ Create 2 user accounts (User A and User B)
□ Access User A's resources with User B's session
□ Test all CRUD operations across user boundaries
□ Check if one user can modify another's data

PHASE 3: TESTING VERTICAL ACCESS CONTROL
─────────────────────────────────────────────────────
□ Test admin functionality with regular user session
□ Try accessing privileged API endpoints
□ Attempt parameter-based privilege escalation
□ Test role switching in JWT/session tokens

PHASE 4: TESTING ADDITIONAL CONTROLS
─────────────────────────────────────────────────────
□ Test CORS policy with different origins
□ Check JWT implementation (algorithm confusion, weak secrets)
□ Test HTTP method tampering
□ Verify server-side validation vs frontend-only checks
□ Test path traversal / directory traversal
□ SSRF testing on URL-fetching features
```

### Burp Suite Testing Steps

```
1. SETUP:
   - Configure browser proxy → Burp Suite (127.0.0.1:8080)
   - Login as normal user → Capture session token
   - Login as admin → Capture admin session token

2. TESTING WITH AUTORIZE (Burp Extension):
   - Install "Autorize" from BApp Store
   - Paste low-privilege session cookie into Autorize
   - Browse the app as ADMIN
   - Autorize auto-replays each request with the low-priv cookie
   - Red = Enforced ✅  |  Green = Bypassed! 🚨

3. MANUAL TESTING WITH REPEATER:
   - Send request to Repeater
   - Change user ID / parameters
   - Swap session tokens
   - Change HTTP methods
   - Observe response differences
```

---

## 🛡️ How to Prevent

### 1. Server-Side Authorization (MANDATORY)

```typescript
// ✅ CORRECT: Server-side authorization check
app.get(
  "/api/user/:userId/profile",
  authenticate,
  async (req: Request, res: Response) => {
    const userId = parseInt(req.params.userId);
    const currentUser = req.user!; // Set by authenticate middleware

    // Check if the logged-in user owns this profile
    if (currentUser.id !== userId && !currentUser.isAdmin) {
      return res.status(403).json({ error: "Forbidden" });
    }

    const profile = await User.findByPk(userId);
    if (!profile) return res.status(404).json({ error: "Not found" });
    return res.json(profile);
  },
);
```

### 2. Deny by Default

```typescript
// ✅ CORRECT: Deny by default — explicitly allow
const publicEndpoints = ["/login", "/signup", "/public"];

app.use((req: Request, res: Response, next: NextFunction) => {
  if (publicEndpoints.includes(req.path)) {
    return next(); // Public — no auth needed
  }

  if (!req.user) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  if (!hasPermission(req.user, req.path)) {
    return res.status(403).json({ error: "Forbidden" });
  }
  next();
});
```

### 3. Enforce Record Ownership

```typescript
// ✅ CORRECT: Filter by user ownership in database queries
async function getUserOrders(req: Request): Promise<Order[]> {
  // Always include the user_id in the WHERE clause
  const orders = await Order.findAll({
    where: { userId: req.user!.id }, // Use session user, NOT request parameter
  });
  return orders;
}
```

### 4. Centralized Access Control

```typescript
// ✅ CORRECT: Reusable authorization middleware
function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: "Forbidden" });
    }
    next();
  };
}

// Usage:
app.get(
  "/admin/dashboard",
  authenticate,
  requireRole("admin", "superadmin"),
  (req, res) => {
    res.render("admin");
  },
);
```

### 5. Proper JWT Implementation

```typescript
import jwt from "jsonwebtoken";

// ✅ CORRECT: Validate JWT properly
function verifyToken(token: string): jwt.JwtPayload {
  try {
    // ALWAYS specify allowed algorithms (prevent "none" attack)
    const payload = jwt.verify(token, SECRET_KEY, {
      algorithms: ["HS256"], // Explicit algorithm whitelist
      complete: false,
    }) as jwt.JwtPayload;

    // Manually require specific claims
    if (!payload.exp || !payload.sub) {
      throw new Error("Missing required claims");
    }
    return payload;
  } catch (err) {
    if (err instanceof jwt.TokenExpiredError) {
      throw new HttpError(401, "Token expired");
    }
    throw new HttpError(401, "Invalid token");
  }
}
```

### 6. CORS Configuration

```typescript
import cors from "cors";

// ✅ CORRECT: Restrictive CORS policy
app.use(
  "/api",
  cors({
    origin: ["https://myapp.example.com"], // Specific origins only
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "Authorization"],
    credentials: true,
  }),
);
```

### 7. Rate Limiting

```typescript
import rateLimit from "express-rate-limit";

// ✅ CORRECT: Rate limit API access
const apiLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 100, // Limit to 100 requests per hour
  message: { error: "Too many requests, please try again later." },
});

app.use("/api", apiLimiter);
```

### 8. Logging & Monitoring

```typescript
import winston from "winston";

const securityLogger = winston.createLogger({
  /* ... */
});

// ✅ CORRECT: Log access control failures
app.get(
  "/api/resource/:resourceId",
  authenticate,
  async (req: Request, res: Response) => {
    const resourceId = parseInt(req.params.resourceId);
    const resource = await Resource.findByPk(resourceId);

    if (!resource) return res.status(404).json({ error: "Not found" });

    if (resource.ownerId !== req.user!.id) {
      // LOG the failed access attempt
      securityLogger.warn(
        `ACCESS DENIED: User ${req.user!.id} attempted to access ` +
          `resource ${resourceId} owned by ${resource.ownerId}. ` +
          `IP: ${req.ip}`,
      );
      return res.status(403).json({ error: "Forbidden" });
    }

    return res.json(resource);
  },
);
```

### Prevention Summary Checklist

```
✅ Implement server-side authorization (NEVER trust the client)
✅ Deny by default — explicitly allow specific access
✅ Reuse a single access control mechanism throughout the app
✅ Enforce record ownership in database queries
✅ Disable directory listing and remove metadata files (.git)
✅ Log all access control failures and alert on patterns
✅ Rate limit API endpoints
✅ Invalidate sessions on logout; use short-lived JWTs
✅ Configure CORS restrictively
✅ Include access control tests in CI/CD pipeline
```

---

## 🧪 Hands-On Lab Walkthroughs

### Lab 1: IDOR on DVWA (Damn Vulnerable Web App)

```
SETUP:
─────────────────────────────────────────────────────
1. Install DVWA: docker run -d -p 80:80 vulnerables/web-dvwa
2. Login (admin/password) → Set security level to "Low"
3. Navigate to "CSRF" or create test users

EXPLOIT:
─────────────────────────────────────────────────────
1. Login as user 1
2. Find a URL with user-specific data: /vulnerabilities/view?id=1
3. Change id=1 → id=2
4. Observe: You're now viewing user 2's data — IDOR confirmed!

REMEDIATION:
─────────────────────────────────────────────────────
Add server-side ownership verification before returning data.
```

### Lab 2: PortSwigger Access Control Labs

```
FREE LABS AT: https://portswigger.net/web-security/access-control/lab-unprotected-admin-functionality

LAB: Unprotected Admin Functionality
─────────────────────────────────────────────────────
1. Visit the lab URL
2. Check /robots.txt → Find hidden admin path
3. Navigate to /administrator-panel
4. Delete user "carlos" → Lab solved!

LAB: User ID Controlled by Request Parameter
─────────────────────────────────────────────────────
1. Login with wiener:peter
2. Observe URL: /my-account?id=wiener
3. Change to: /my-account?id=carlos
4. Read carlos's API key → Lab solved!
```

### Lab 3: OWASP Juice Shop

```
SETUP:
─────────────────────────────────────────────────────
docker run -d -p 3000:3000 bkimminich/juice-shop

CHALLENGE: Access another user's basket
─────────────────────────────────────────────────────
1. Login and inspect network requests
2. Find GET /rest/basket/1 (your basket)
3. Change to GET /rest/basket/2 or /rest/basket/3
4. Observe: You're viewing another user's shopping basket!
```

---

## 💬 Interview Q&A

### Q1: What is Broken Access Control?

**A:** Broken Access Control occurs when an application fails to properly enforce restrictions on what authenticated users are allowed to do. This means users can access resources, perform actions, or view data outside their intended permissions, potentially leading to unauthorized information disclosure, data modification, or privilege escalation.

### Q2: What is the difference between Authentication and Authorization?

**A:**

- **Authentication** = Verifying WHO you are (login with username/password)
- **Authorization** = Verifying WHAT you can do (access control checks)
- Broken Access Control is about **authorization** failures, not authentication.

### Q3: What is IDOR and how do you test for it?

**A:** Insecure Direct Object Reference (IDOR) occurs when an application exposes internal implementation objects (like database IDs) in URLs or parameters, and doesn't verify if the requesting user is authorized to access that object. Test by creating two accounts, accessing resources from one account, and replacing the identifier with another user's identifier.

### Q4: Explain Horizontal vs Vertical Privilege Escalation.

**A:**

- **Horizontal:** User A accesses User B's data at the **same** privilege level (e.g., viewing another customer's orders)
- **Vertical:** A low-privilege user gains **higher** privileges (e.g., regular user accessing admin functions)

### Q5: How does CORS misconfiguration lead to access control issues?

**A:** If a server reflects any `Origin` header in `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`, an attacker's website can make authenticated cross-origin requests to the victim's application and steal sensitive data from authenticated sessions.

### Q6: What are the best practices to prevent Broken Access Control?

**A:** Key practices include: deny by default, implement centralized server-side authorization that is reused across the application, enforce record ownership, validate JWT properly (whitelist algorithms, verify signatures), rate-limit APIs, log failures and monitor for abuse, disable directory listing, and include access control tests in the CI/CD pipeline.

### Q7: Why is frontend-only access control insufficient?

**A:** Frontend controls (JavaScript-based redirects, hidden UI elements) run in the user's browser, which they fully control. An attacker can bypass them using tools like `curl`, `Burp Suite`, or browser developer tools to directly call the backend API. Only server-side enforcement is reliable.

### Q8: What is force browsing?

**A:** Force browsing (or direct URL access) is when an attacker guesses or discovers URLs to resources that aren't linked in the UI but are still accessible. For example, guessing `/admin/dashboard` or finding admin paths in `robots.txt`. If the server doesn't check authorization for these URLs, any user can access them.

### Q9: How would you test access control in an API?

**A:** Create multiple users with different roles. For each API endpoint: (1) Test without authentication, (2) Test with each role, (3) Test IDOR by swapping resource IDs, (4) Test HTTP method tampering (GET→POST→PUT→DELETE), (5) Test with expired/modified tokens. Use Burp Suite's Autorize extension for automated checks.

### Q10: What is the impact of broken access control in cloud environments?

**A:** In cloud environments, broken access control can lead to exposed S3 buckets, misconfigured IAM roles, public database accesses, SSRF attacks hitting metadata endpoints (like `169.254.169.254` on AWS to steal credentials), and cross-tenant data access in multi-tenant architectures.

---

## 🛠️ Tools & Resources

### Testing Tools

| Tool                      | Purpose                              | Type            |
| ------------------------- | ------------------------------------ | --------------- |
| **Burp Suite + Autorize** | Automated access control testing     | Proxy/Extension |
| **OWASP ZAP**             | Free alternative to Burp             | Proxy           |
| **Postman**               | Manual API testing                   | API Client      |
| **curl**                  | Command-line HTTP requests           | CLI             |
| **ffuf / dirsearch**      | Directory brute-forcing              | CLI             |
| **jwt_tool**              | JWT analysis and exploitation        | CLI             |
| **Nuclei**                | Template-based vulnerability scanner | CLI             |

### Practice Labs

| Lab                         | URL                                                 |
| --------------------------- | --------------------------------------------------- |
| **PortSwigger Web Academy** | https://portswigger.net/web-security/access-control |
| **DVWA**                    | https://github.com/digininja/DVWA                   |
| **OWASP Juice Shop**        | https://owasp.org/www-project-juice-shop/           |
| **HackTheBox**              | https://www.hackthebox.com                          |
| **TryHackMe**               | https://tryhackme.com                               |

### References

- [OWASP Proactive Controls: C1 — Implement Access Control](https://top10proactive.owasp.org/archive/2024/the-top-10/c1-accesscontrol/)
- [OWASP ASVS: V8 Authorization](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x17-V8-Authorization.md)
- [OWASP Testing Guide: Authorization Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/README)
- [OWASP Cheat Sheet: Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [PortSwigger: Exploiting CORS Misconfiguration](https://portswigger.net/blog/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)

---

## 📌 Quick Reference Cheat Sheet

```
┌─────────────────────────────────────────────────────────────────┐
│            BROKEN ACCESS CONTROL — QUICK REFERENCE              │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  VULNERABILITY          │  TEST METHOD                          │
│  ─────────────────────  │  ──────────────────────────────────── │
│  IDOR                   │  Swap user IDs in parameters          │
│  Force Browsing         │  Guess admin URLs, check robots.txt   │
│  HTTP Method Tampering  │  Try GET→POST→PUT→DELETE              │
│  JWT Manipulation       │  Decode, modify role, test "none" alg │
│  CORS Misconfig         │  Test with arbitrary Origin header    │
│  SSRF                   │  Input internal URLs (169.254.x.x)   │
│  Path Traversal         │  Use ../ in file parameters           │
│  Frontend-only auth     │  Bypass with curl/Burp                │
│                                                                 │
│  KEY PREVENTION:                                                │
│  ✅ Server-side auth only (never trust client)                  │
│  ✅ Deny by default                                             │
│  ✅ Centralized access control mechanism                        │
│  ✅ Test in CI/CD pipeline                                      │
│  ✅ Log and monitor failures                                    │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

> **Next:** [A02:2025 — Security Misconfiguration →](./2-security_misconfiguration.md)
