# 🔓 API1:2023 – Broken Object Level Authorization (BOLA)

> **OWASP API Security Top 10 – 2023 Edition**
> **Risk Rating:** 🔴 Critical | **Prevalence:** Widespread | **Exploitability:** Easy

---

## 📑 Table of Contents

1. [What is BOLA?](#what-is-bola)
2. [Why is it #1?](#why-is-it-1)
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

## What is BOLA?

**Broken Object Level Authorization (BOLA)** occurs when an API endpoint that receives an object ID from the client does **not properly verify** whether the authenticated user is authorized to access that specific object.

### 💡 In Simple Terms

Imagine you're logged into a banking app and your account details are at:

```
GET /api/accounts/1001
```

Now, if you simply change `1001` to `1002`:

```
GET /api/accounts/1002
```

...and the API returns another user's account details — **that's BOLA**.

The API trusts the ID you provide without checking if you're actually authorized to access that particular object.

### 🧩 Key Concepts

| Term              | Meaning                                                                                 |
| ----------------- | --------------------------------------------------------------------------------------- |
| **Object**        | Any data entity (user profile, order, document, account)                                |
| **Object ID**     | The identifier used to access a specific object (`user_id`, `order_id`, etc.)           |
| **Authorization** | Verifying that the authenticated user has **permission** to access the requested object |
| **BOLA**          | The API fails to check if User A can access Object belonging to User B                  |

### ⚠️ BOLA vs BFLA

| Aspect                  | BOLA (API1)                  | BFLA (API5)                     |
| ----------------------- | ---------------------------- | ------------------------------- |
| **What's broken**       | Access to **objects/data**   | Access to **functions/actions** |
| **Attack method**       | Changing object IDs          | Accessing admin endpoints       |
| **Example**             | Viewing someone else's order | Creating an admin invite        |
| **Authorization level** | Object-level                 | Function-level                  |

---

## Why is it #1?

1. **Extremely common** – APIs inherently expose object IDs in endpoints, making them targets.
2. **Easy to exploit** – Requires no special tools; just change the ID in the request.
3. **Hard to detect** – Automated scanners often miss it because authorization logic is business-specific.
4. **Massive impact** – Can lead to unauthorized data access, modification, or deletion of ALL data.
5. **APIs are particularly vulnerable** – Unlike web apps that may have session-bound views, APIs expose direct data access endpoints.

---

## How Does It Work?

### 🎯 Attack Mechanism

```
Step 1: Attacker authenticates legitimately (gets a valid token)
Step 2: Attacker makes a normal request to an endpoint
        GET /api/orders/5001 → Returns attacker's order ✅
Step 3: Attacker changes the object ID
        GET /api/orders/5002 → Returns ANOTHER user's order ❌ BOLA!
Step 4: Attacker enumerates IDs to extract data at scale
        GET /api/orders/5003, 5004, 5005... → Mass data theft
```

### 🧬 Types of BOLA

#### 1. **Direct Object Reference (IDOR)**

The most common form. The API uses predictable/sequential IDs.

```http
GET /api/users/123/profile
GET /api/users/124/profile    ← Changed ID
```

#### 2. **Indirect Object Reference via Relationships**

Abusing related objects to access unauthorized data.

```http
GET /api/shops/my-shop/revenue_data.json
GET /api/shops/other-shop/revenue_data.json    ← Changed shop name
```

#### 3. **GraphQL-based BOLA**

Exploiting GraphQL mutations/queries that accept object IDs.

```graphql
mutation {
  deleteReports(reportKeys: ["SOMEONE_ELSES_DOC_ID"]) {
    status
  }
}
```

#### 4. **BOLA via File/Resource Access**

Accessing files or resources belonging to other users.

```http
GET /api/documents/download?file_id=doc_789
GET /api/documents/download?file_id=doc_790    ← Another user's document
```

---

## Attack Flow Diagram

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────────┐
│   Attacker   │     │    API Server     │     │    Database      │
│ (Valid User) │     │  (No Auth Check)  │     │                  │
└──────┬───────┘     └────────┬─────────┘     └────────┬─────────┘
       │                      │                         │
       │  1. Login            │                         │
       │─────────────────────►│                         │
       │  ◄── JWT Token ──────│                         │
       │                      │                         │
       │  2. GET /orders/5001 │                         │
       │─────────────────────►│  3. SELECT * FROM       │
       │  (Own order)         │     orders WHERE id=5001│
       │                      │────────────────────────►│
       │                      │  ◄── Order Data ────────│
       │  ◄── 200 OK ─────────│                         │
       │  (Attacker's order)  │                         │
       │                      │                         │
       │  4. GET /orders/5002 │                         │
       │─────────────────────►│  5. SELECT * FROM       │
       │  (Victim's order!)   │     orders WHERE id=5002│
       │                      │  ⚠️  NO OWNERSHIP CHECK │
       │                      │────────────────────────►│
       │                      │  ◄── Order Data ────────│
       │  ◄── 200 OK ─────────│                         │
       │  (VICTIM'S DATA! 🚨) │                         │
       │                      │                         │
```

---

## Vulnerable vs Secure Code

### ❌ Vulnerable Code (Node.js/Express)

```typescript
// ❌ VULNERABLE – No authorization check on object ownership
app.get(
  "/api/orders/:orderId",
  authenticate,
  async (req: Request, res: Response) => {
    const order = await Order.findById(req.params.orderId);
    if (!order) return res.status(404).json({ error: "Order not found" });

    // ⚠️ Returns order data without checking if it belongs to the current user
    res.json(order);
  },
);
```

### ✅ Secure Code (Node.js/Express)

```typescript
// ✅ SECURE – Validates object ownership before returning data
app.get(
  "/api/orders/:orderId",
  authenticate,
  async (req: Request, res: Response) => {
    const currentUserId = req.user.id; // Extracted from JWT by authenticate middleware

    const order = await Order.findById(req.params.orderId);
    if (!order) return res.status(404).json({ error: "Order not found" });

    // ✅ Authorization check: Does this order belong to the current user?
    if (order.userId.toString() !== currentUserId) {
      return res.status(403).json({ error: "Forbidden" });
    }

    res.json(order);
  },
);
```

### ❌ Vulnerable Code (Node.js Express)

```javascript
// ❌ VULNERABLE – Directly fetches by ID without ownership check
app.get("/api/documents/:docId", authenticate, async (req, res) => {
  const document = await Document.findById(req.params.docId);
  if (!document) return res.status(404).json({ error: "Not found" });

  // ⚠️ No check if this document belongs to req.user
  res.json(document);
});
```

### ✅ Secure Code (Node.js Express)

```javascript
// ✅ SECURE – Queries by both document ID AND user ID
app.get("/api/documents/:docId", authenticate, async (req, res) => {
  const document = await Document.findOne({
    _id: req.params.docId,
    userId: req.user.id, // ✅ Ownership filter in the query itself
  });

  if (!document) return res.status(404).json({ error: "Not found" });

  res.json(document);
});
```

### ❌ Vulnerable GraphQL Query

```graphql
# ❌ VULNERABLE – Any authenticated user can delete any report
mutation {
  deleteReports(reportKeys: ["ANY_DOCUMENT_ID"]) {
    status
  }
}
```

### ✅ Secure GraphQL Resolver

```javascript
// ✅ SECURE – Check ownership in the resolver
const resolvers = {
  Mutation: {
    deleteReports: async (_, { reportKeys }, context) => {
      const userId = context.user.id;

      // ✅ Only delete reports that belong to the current user
      const result = await Report.deleteMany({
        _id: { $in: reportKeys },
        ownerId: userId, // ✅ Ownership check
      });

      if (result.deletedCount === 0) {
        throw new ForbiddenError("No authorized reports found");
      }

      return { status: "deleted", count: result.deletedCount };
    },
  },
};
```

---

## Real-World Attack Scenarios

### 📌 Scenario 1: E-Commerce Revenue Data Leak

**Setup:** An e-commerce platform hosts multiple shops. Each shop has a revenue dashboard.

```http
# Legitimate request – Attacker's own shop
GET /shops/attacker-shop/revenue_data.json
Authorization: Bearer <valid_token>
```

**Response:**

```json
{
    "shop": "attacker-shop",
    "monthly_revenue": 5000,
    "top_products": [...]
}
```

**Attack:** The attacker discovers shop names via another endpoint and iterates:

```javascript
const axios = require("axios");

const shopNames = await getAllShopNames(); // From /api/shops endpoint
for (const shop of shopNames) {
  const resp = await axios
    .get(`https://api.example.com/shops/${shop}/revenue_data.json`, {
      headers: { Authorization: `Bearer ${token}` },
    })
    .catch((e) => e.response);
  if (resp?.status === 200) {
    console.log(`[LEAK] ${shop}:`, resp.data);
  }
}
```

**Impact:** Revenue data of thousands of shops exposed.

---

### 📌 Scenario 2: Connected Car BOLA

**Setup:** A car manufacturer's mobile API lets owners control their vehicle remotely.

```http
# Legitimate – Control your own car
POST /api/vehicles/VIN123456/start_engine
Authorization: Bearer <owner_token>
```

**Attack:** Change the VIN to someone else's vehicle:

```http
# ⚠️ BOLA – Control someone else's car!
POST /api/vehicles/VIN789012/start_engine
Authorization: Bearer <attacker_token>
```

**Impact:** Attacker can start/stop engines or unlock doors of vehicles they don't own.

---

### 📌 Scenario 3: Document Deletion via GraphQL

**Setup:** An online document storage service lets users delete their documents.

```http
POST /graphql
Content-Type: application/json

{
    "operationName": "deleteReports",
    "variables": {
        "reportKeys": ["attacker_doc_id"]
    },
    "query": "mutation deleteReports($reportKeys: [String]!) { deleteReports(reportKeys: $reportKeys) }"
}
```

**Attack:** Replace document ID with another user's document:

```json
{
  "variables": {
    "reportKeys": ["VICTIM_DOC_ID_123"]
  }
}
```

**Impact:** Any user can delete any other user's documents.

---

## VAPT Testing Guide

### 🔍 Step-by-Step Testing Process

#### Step 1: Identify Target Endpoints

Look for endpoints that accept object identifiers:

```
GET    /api/users/{user_id}
GET    /api/orders/{order_id}
PUT    /api/profiles/{profile_id}
DELETE /api/documents/{doc_id}
GET    /api/invoices/{invoice_id}/download
```

#### Step 2: Create Two Test Accounts

| Account | Role         | Purpose  |
| ------- | ------------ | -------- |
| User A  | Regular user | Attacker |
| User B  | Regular user | Victim   |

#### Step 3: Map Object IDs

1. Login as **User A**, create resources, note their IDs.
2. Login as **User B**, create resources, note their IDs.

#### Step 4: Cross-Reference Testing

Using **User A's** token, try to access **User B's** resources:

```http
# User A's token, User B's resource
GET /api/orders/USER_B_ORDER_ID
Authorization: Bearer <user_a_token>
```

**Expected Result:** `403 Forbidden`
**Vulnerable Result:** `200 OK` with User B's data

#### Step 5: Test All HTTP Methods

For each endpoint, test:

```http
GET    /api/resource/{victim_id}    ← Read
PUT    /api/resource/{victim_id}    ← Update
PATCH  /api/resource/{victim_id}    ← Partial Update
DELETE /api/resource/{victim_id}    ← Delete
```

#### Step 6: Test ID Formats

Try different ID formats to bypass protections:

```
Sequential:  /api/users/1, /api/users/2, /api/users/3
UUID:        /api/users/550e8400-e29b-41d4-a716-446655440000
Encoded:     /api/users/base64(id)
Hashed:      /api/users/md5(id)
Nested:      /api/users/1/orders/2
```

#### Step 7: Automated ID Enumeration

```javascript
const axios = require("axios");

const baseUrl = "https://api.target.com/api/orders";
const headers = { Authorization: "Bearer <attacker_jwt>" };

for (let orderId = 1; orderId < 10000; orderId++) {
  try {
    const resp = await axios.get(`${baseUrl}/${orderId}`, { headers });
    if (resp.data.user_id !== attackerUserId) {
      console.log(
        `[BOLA] Order ${orderId} belongs to user ${resp.data.user_id}`,
      );
      console.log("  Data:", resp.data);
    }
  } catch (e) {
    /* 403/404 expected */
  }
}
```

### 📋 BOLA Testing Checklist

| #   | Test Case                                         | Status |
| --- | ------------------------------------------------- | ------ |
| 1   | Can User A read User B's resources?               | ☐      |
| 2   | Can User A modify User B's resources?             | ☐      |
| 3   | Can User A delete User B's resources?             | ☐      |
| 4   | Are IDs sequential/predictable?                   | ☐      |
| 5   | Does changing ID format bypass controls?          | ☐      |
| 6   | Can GraphQL queries access other users' data?     | ☐      |
| 7   | Are file download endpoints protected?            | ☐      |
| 8   | Do bulk/batch endpoints check each item?          | ☐      |
| 9   | Are nested resources properly authorized?         | ☐      |
| 10  | Is rate limiting in place to prevent enumeration? | ☐      |

---

## Tools & Techniques

### 🛠️ Burp Suite

1. **Intercept** a legitimate request with an object ID.
2. Send to **Repeater**.
3. Change the object ID to another user's ID.
4. Observe the response.
5. Use **Intruder** for automated ID enumeration:
   - Attack type: **Sniper**
   - Payload: Numbers from `1` to `10000`
   - Grep: Match for sensitive data patterns

### 🛠️ OWASP ZAP

1. Use the **Fuzzer** to enumerate object IDs.
2. Apply **Access Control Testing** add-on.
3. Compare responses across different user sessions.

### 🛠️ Postman

1. Create **Collection** with API requests.
2. Set up **Environment Variables** for two users.
3. Run collection with User A's token targeting User B's resources.
4. Use **Tests** tab to automate detection:

```javascript
pm.test("Authorization check - should be 403", function () {
  // If accessing another user's resource with our token succeeds,
  // we've found a BOLA vulnerability
  pm.expect(pm.response.code).to.equal(403);
});
```

### 🛠️ Autorize (Burp Extension)

Best tool for BOLA testing:

1. Install from BApp Store.
2. Configure with low-privilege user's cookies/tokens.
3. Browse the app as a high-privilege user.
4. Autorize automatically replays each request with low-privilege credentials.
5. Review results: 🟢 Enforced | 🟡 Possible bypass | 🔴 Authorization bypassed.

### 🛠️ curl Examples

```bash
# Test BOLA with curl
# Step 1: Get your own data (should work)
curl -H "Authorization: Bearer YOUR_TOKEN" \
     https://api.example.com/api/orders/your_order_id

# Step 2: Try accessing another user's data (should fail with 403)
curl -H "Authorization: Bearer YOUR_TOKEN" \
     https://api.example.com/api/orders/other_user_order_id

# Step 3: Enumerate with a loop
for id in $(seq 1 100); do
    response=$(curl -s -o /dev/null -w "%{http_code}" \
        -H "Authorization: Bearer YOUR_TOKEN" \
        "https://api.example.com/api/orders/$id")
    echo "ID: $id -> Status: $response"
done
```

---

## Prevention & Mitigation

### ✅ Best Practices

| #   | Prevention Strategy                 | Implementation                               |
| --- | ----------------------------------- | -------------------------------------------- |
| 1   | **Implement proper authorization**  | Check object ownership on EVERY request      |
| 2   | **Use random/unpredictable IDs**    | UUIDs instead of sequential integers         |
| 3   | **Authorization at the data layer** | Include user_id in database queries          |
| 4   | **Automated testing**               | Write authorization tests in CI/CD           |
| 5   | **Centralized authorization**       | Use middleware/decorators, not ad-hoc checks |
| 6   | **Principle of least privilege**    | Only return data the user needs              |

### 🏗️ Architecture Pattern: Authorization Middleware

```typescript
// Node.js/Express – Centralized Authorization Middleware
import { Request, Response, NextFunction } from "express";
import mongoose from "mongoose";

/**
 * Middleware factory that checks if the current user owns the requested resource.
 * @param Model - Mongoose model for the resource
 * @param idParam - URL parameter name for the resource ID (default: 'id')
 */
function authorizeResource(Model: mongoose.Model<any>, idParam: string = "id") {
  return async (req: Request, res: Response, next: NextFunction) => {
    const resourceId = req.params[idParam];
    const currentUserId = req.user.id; // From JWT middleware

    const resource = await Model.findById(resourceId);
    if (!resource) return res.status(404).json({ error: "Not found" });

    if (resource.userId.toString() !== currentUserId) {
      return res.status(403).json({ error: "Forbidden" }); // ✅ Denied
    }

    req.resource = resource; // Attach resource for downstream use
    next();
  };
}

// Usage – Clean and consistent
app.get(
  "/api/orders/:id",
  authenticate,
  authorizeResource(Order, "id"),
  async (req: Request, res: Response) => {
    res.json(req.resource); // ✅ Already verified ownership
  },
);
```

### 🔑 Use UUIDs Instead of Sequential IDs

```typescript
import { v4 as uuidv4 } from "uuid";

// ❌ Sequential – Easily guessable
// userId = 1, 2, 3, 4, ...

// ✅ UUID v4 – Practically unguessable
const userId: string = uuidv4();
// → "550e8400-e29b-41d4-a716-446655440000"
```

> ⚠️ **Important:** UUIDs are **NOT** a substitute for authorization. They make enumeration harder but don't prevent access if an attacker obtains a valid UUID.

---

## Interview Q&A

### ❓ Q1: What is BOLA and why is it the #1 API vulnerability?

**A:** BOLA (Broken Object Level Authorization) occurs when an API endpoint fails to verify whether the authenticated user is authorized to access a specific object. It's #1 because APIs inherently expose object identifiers in URLs and parameters, making it trivially easy for attackers to manipulate IDs and access unauthorized data. It requires no special tools – just changing a number in a URL can expose another user's data.

---

### ❓ Q2: How is BOLA different from IDOR?

**A:** IDOR (Insecure Direct Object Reference) is essentially the web application term for BOLA. BOLA is the API-specific terminology introduced by OWASP. Both describe the same core vulnerability – failing to check if the user is authorized to access a specific object. BOLA is the broader, API-centric term, while IDOR has been used historically in web application security.

---

### ❓ Q3: How would you test for BOLA during a pentest?

**A:**

1. Create two accounts with different privilege levels.
2. Map all API endpoints that accept object IDs.
3. Authenticate as User A and attempt to access User B's resources by changing object IDs.
4. Test across all HTTP methods (GET, PUT, DELETE).
5. Check for BOLA in GraphQL mutations and queries.
6. Use tools like Autorize (Burp extension) for automated testing.
7. Test with different ID formats (sequential, UUID, encoded).

---

### ❓ Q4: Does using UUIDs prevent BOLA?

**A:** **No.** UUIDs make enumeration harder but don't prevent BOLA. If an attacker obtains a valid UUID (through information leakage, logs, or another vulnerability), they can still exploit BOLA. UUIDs are a defense-in-depth measure, not a fix. Proper server-side authorization checks are always required.

---

### ❓ Q5: What's the difference between BOLA (API1) and BFLA (API5)?

**A:**

- **BOLA** = Accessing the wrong **object** (data). The user has access to the endpoint but accesses someone else's data by changing the ID.
- **BFLA** = Accessing the wrong **function** (action). The user accesses an endpoint they shouldn't have access to at all (e.g., a regular user accessing admin functions).

---

### ❓ Q6: How do you prevent BOLA in microservices architecture?

**A:**

1. Implement authorization checks in **each microservice**, not just at the gateway.
2. Pass the full user context (not just authentication) between services.
3. Use a centralized authorization service (e.g., Open Policy Agent) for consistent policy enforcement.
4. Never trust object IDs that come from other services without verification.
5. Use API gateway policies for initial checks, but rely on service-level authorization for object access.

---

### ❓ Q7: Can WAFs detect BOLA?

**A:** Traditional WAFs cannot reliably detect BOLA because it requires understanding the **business logic** – specifically, which user owns which object. The requests look identical to legitimate ones (valid authentication, valid format). Specialized API security tools with behavioral analysis can detect anomalous access patterns, but server-side authorization is the primary defense.

---

## Quick Reference Card

```
╔══════════════════════════════════════════════════════════╗
║           API1:2023 – BOLA Quick Reference              ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  WHAT:  Accessing other users' objects by changing IDs   ║
║  WHERE: Any endpoint that takes an object ID             ║
║  HOW:   Change user_id, order_id, doc_id in requests     ║
║  RISK:  Data theft, modification, deletion               ║
║                                                          ║
║  TEST:  Two accounts → Cross-reference object access     ║
║  TOOL:  Burp Autorize, Postman, curl                     ║
║                                                          ║
║  FIX:   ✅ Check ownership on EVERY request              ║
║         ✅ Use authorization middleware                   ║
║         ✅ Include user_id in DB queries                  ║
║         ✅ Use UUIDs (defense-in-depth)                   ║
║         ✅ Write automated authorization tests            ║
║                                                          ║
║  CVSS:  High (7.0+)                                     ║
║  CWE:   CWE-284, CWE-285, CWE-639                      ║
╚══════════════════════════════════════════════════════════╝
```

---

## References

| Resource                                                  | Link                                                                                    |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| OWASP API1:2023                                           | https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/ |
| CWE-284: Improper Access Control                          | https://cwe.mitre.org/data/definitions/284.html                                         |
| CWE-285: Improper Authorization                           | https://cwe.mitre.org/data/definitions/285.html                                         |
| CWE-639: Authorization Bypass Through User-Controlled Key | https://cwe.mitre.org/data/definitions/639.html                                         |
| OWASP Authorization Testing Guide                         | https://owasp.org/www-project-web-security-testing-guide/                               |
| OWASP Authorization Cheat Sheet                           | https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html           |

---

> 📝 **Author's Note:** BOLA is the single most common and impactful API vulnerability. In every VAPT engagement, testing for BOLA should be your **first priority**. Remember: authentication ≠ authorization. Just because a user is logged in doesn't mean they should access everything!
