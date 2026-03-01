# 🛡️ API3:2023 – Broken Object Property Level Authorization

> **OWASP API Security Top 10 – 2023 Edition**
> **Risk Rating:** 🔴 High | **Prevalence:** Common | **Exploitability:** Easy

---

## 📑 Table of Contents

1. [What is Broken Object Property Level Authorization?](#what-is-broken-object-property-level-authorization)
2. [Why is it #3?](#why-is-it-3)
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

## What is Broken Object Property Level Authorization?

This vulnerability is a **combination of two previously separate issues** from OWASP API Security 2019:

| 2019 Version                            | 2023 Combined                                                |
| --------------------------------------- | ------------------------------------------------------------ |
| **API3:2019** – Excessive Data Exposure | → **API3:2023** – Broken Object Property Level Authorization |
| **API6:2019** – Mass Assignment         | ↗                                                            |

### 💡 In Simple Terms

When you access an object through an API, each object has **properties** (fields/attributes). This vulnerability occurs in two ways:

1. **Excessive Data Exposure (Reading):** The API returns properties you **shouldn't be able to see**.
   - You request a user profile, and it includes the SSN, password hash, or internal flags.

2. **Mass Assignment (Writing):** The API lets you **modify properties** you shouldn't have access to.
   - You update your profile, but also sneak in `"role": "admin"` or `"price": 0`.

### 🧩 Key Concepts

| Term                        | Meaning                                                                              |
| --------------------------- | ------------------------------------------------------------------------------------ |
| **Object Property**         | A specific field/attribute of a data object (e.g., `name`, `email`, `role`, `price`) |
| **Excessive Data Exposure** | API returns more properties than the user should see                                 |
| **Mass Assignment**         | API accepts and processes properties the user shouldn't be able to set               |
| **Cherry-picking**          | Returning only specific, allowed properties instead of entire objects                |
| **Schema validation**       | Defining exactly which properties are accepted in requests                           |

### ⚠️ Two Attack Vectors

```
┌──────────────────────────────────────────────────────────────────┐
│              Broken Object Property Level Auth                    │
├────────────────────────────┬─────────────────────────────────────┤
│   READING (Data Exposure)  │    WRITING (Mass Assignment)        │
├────────────────────────────┼─────────────────────────────────────┤
│ API returns too many       │ API accepts properties user         │
│ properties in response     │ shouldn't be able to modify         │
│                            │                                     │
│ Example:                   │ Example:                            │
│ GET /api/users/123         │ PUT /api/users/123                  │
│ Response includes:         │ Request includes:                   │
│ - SSN ❌                   │ - role: "admin"  ❌                 │
│ - password_hash ❌         │ - is_verified: true ❌              │
│ - internal_notes ❌        │ - account_balance: 9999 ❌          │
│ - is_admin flag ❌         │ - content_blocked: false ❌         │
└────────────────────────────┴─────────────────────────────────────┘
```

---

## Why is it #3?

1. **Extremely common** – Developers often serialize entire objects to JSON without filtering.
2. **Easy to exploit** – Just read the API response or add extra fields to requests.
3. **Hard to detect** – Automated scanners can't understand which properties should be restricted.
4. **Two-sided attack** – Combines data leakage AND unauthorized modification.
5. **Framework defaults** – Many frameworks auto-bind request body to model properties.

---

## How Does It Work?

### 🎯 Attack Type 1: Excessive Data Exposure

The API returns an entire object without filtering sensitive properties:

```
Client Request:
  GET /api/users/123

Server Logic (Vulnerable):
  user = User.find(123)
  return user.to_json()  // ⚠️ Returns ALL properties

Response (Too Much Data):
{
    "id": 123,
    "name": "John Doe",
    "email": "john@example.com",
    "ssn": "123-45-6789",           ← SENSITIVE! 🚨
    "password_hash": "$2b$10...",    ← SENSITIVE! 🚨
    "role": "admin",                 ← INTERNAL! 🚨
    "credit_card": "4111...1111",    ← SENSITIVE! 🚨
    "internal_notes": "VIP user"     ← INTERNAL! 🚨
}
```

### 🎯 Attack Type 2: Mass Assignment

The API blindly accepts and saves any property in the request body:

```
Legitimate Request:
  PUT /api/users/123
  {"name": "John Doe", "email": "john@new-email.com"}

Attack Request:
  PUT /api/users/123
  {
    "name": "John Doe",
    "email": "john@new-email.com",
    "role": "admin",        ← INJECTED! 🚨
    "is_verified": true,    ← INJECTED! 🚨
    "account_balance": 99999 ← INJECTED! 🚨
  }

Server Logic (Vulnerable):
  user = User.find(123)
  user.update(request.body)  // ⚠️ Accepts ALL properties
  user.save()
```

---

## Attack Flow Diagram

### Excessive Data Exposure Flow

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────┐
│   Attacker   │     │   API Server     │     │   Database   │
└──────┬───────┘     └────────┬─────────┘     └──────┬───────┘
       │                      │                       │
       │  1. Report a user    │                       │
       │  POST /report        │                       │
       │  {"userId": 313}     │                       │
       │─────────────────────►│  2. Query user        │
       │                      │──────────────────────►│
       │                      │  ◄── Full user data ──│
       │                      │                       │
       │  3. Returns more     │                       │
       │  data than needed    │                       │
       │◄─────────────────────│                       │
       │                      │                       │
       │  Response includes:  │                       │
       │  ✅ userId: 313      │                       │
       │  ✅ status: reported │                       │
       │  ❌ fullName         │  ← Shouldn't see!     │
       │  ❌ recentLocation   │  ← Shouldn't see!     │
       │  ❌ phone            │  ← Shouldn't see!     │
```

### Mass Assignment Flow

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────┐
│   Attacker   │     │   API Server     │     │   Database   │
└──────┬───────┘     └────────┬─────────┘     └──────┬───────┘
       │                      │                       │
       │  1. Normal request   │                       │
       │  PUT /api/booking    │                       │
       │  {"approved": true}  │                       │
       │─────────────────────►│  2. Update booking    │
       │                      │──────────────────────►│
       │  ◄── 200 OK ────────│                       │
       │                      │                       │
       │  3. ATTACK request   │                       │
       │  PUT /api/booking    │                       │
       │  {                   │                       │
       │    "approved": true, │                       │
       │    "total_price":    │  ← Injected!          │
       │     "$1,000,000"     │                       │
       │  }                   │                       │
       │─────────────────────►│  4. Blindly updates   │
       │                      │  ALL properties ⚠️    │
       │                      │──────────────────────►│
       │  ◄── 200 OK ────────│                       │
       │                      │  🚨 Price changed!    │
```

---

## Vulnerable vs Secure Code

### ❌ Vulnerable: Excessive Data Exposure

```typescript
// ❌ VULNERABLE – Returns entire user object
app.get(
  "/api/users/:userId",
  authenticate,
  async (req: Request, res: Response) => {
    const user = await User.findById(req.params.userId);
    // ⚠️ Returns ALL fields including sensitive ones
    res.json(user);
    // Response includes: passwordHash, ssn, internalRole, etc.
  },
);
```

### ✅ Secure: Cherry-picked Response

```typescript
// ✅ SECURE – Returns only safe, necessary fields
app.get(
  "/api/users/:userId",
  authenticate,
  async (req: Request, res: Response) => {
    const user = await User.findById(req.params.userId);
    if (!user) return res.status(404).json({ error: "Not found" });

    // ✅ Explicitly select only properties the user should see
    res.json({
      id: user.id,
      name: user.name,
      email: user.email,
      avatarUrl: user.avatarUrl,
      createdAt: user.createdAt,
      // ❌ NOT including: passwordHash, ssn, role, internalNotes
    });
  },
);
```

### ❌ Vulnerable: Mass Assignment (Node.js)

```javascript
// ❌ VULNERABLE – Blindly applies all request properties
app.put("/api/users/:id", authenticate, async (req, res) => {
  const user = await User.findById(req.params.id);

  // ⚠️ Applies EVERYTHING from req.body to the user object
  Object.assign(user, req.body);
  // Attacker can set: { "role": "admin", "isVerified": true }

  await user.save();
  res.json(user);
});
```

### ✅ Secure: Whitelisted Properties (Node.js)

```javascript
// ✅ SECURE – Only allows specific properties to be updated
app.put("/api/users/:id", authenticate, async (req, res) => {
  const user = await User.findById(req.params.id);

  // ✅ Whitelist: Only these properties can be updated
  const allowedUpdates = ["name", "email", "avatar_url", "bio"];
  const updates = {};

  for (const key of allowedUpdates) {
    if (req.body[key] !== undefined) {
      updates[key] = req.body[key];
    }
  }
  // Properties like 'role', 'isVerified', 'balance' are IGNORED

  Object.assign(user, updates);
  await user.save();

  // ✅ Also filter the response
  res.json({
    id: user.id,
    name: user.name,
    email: user.email,
    avatar_url: user.avatar_url,
    bio: user.bio,
  });
});
```

### ❌ Vulnerable: GraphQL Over-Exposure

```graphql
# ❌ VULNERABLE – Returns sensitive fields in GraphQL response
mutation reportUser($userId: ID!, $reason: String!) {
  reportUser(userId: $userId, reason: $reason) {
    status
    message
    reportedUser {
      id
      fullName # ← Shouldn't be returned
      recentLocation # ← Shouldn't be returned
      phoneNumber # ← Shouldn't be returned
    }
  }
}
```

### ✅ Secure: Limited GraphQL Response

```graphql
# ✅ SECURE – Only returns necessary fields
mutation reportUser($userId: ID!, $reason: String!) {
  reportUser(userId: $userId, reason: $reason) {
    status
    message
    reportId # ← Only the report reference
  }
}
```

### ✅ Secure: Schema Validation (Express + Joi)

```javascript
const Joi = require("joi");

// ✅ Define strict input schema
const updateUserSchema = Joi.object({
  name: Joi.string().max(100),
  email: Joi.string().email(),
  bio: Joi.string().max(500),
  avatar_url: Joi.string().uri(),
  // Any other properties are automatically REJECTED
}).options({ allowUnknown: false }); // ✅ Reject unknown properties

app.put("/api/users/:id", authenticate, async (req, res) => {
  // ✅ Validate input against strict schema
  const { error, value } = updateUserSchema.validate(req.body);
  if (error) {
    return res.status(400).json({ error: error.details[0].message });
  }

  // 'value' only contains validated, allowed fields
  const user = await User.findByIdAndUpdate(req.params.id, value, {
    new: true,
  });
  res.json(filterUserResponse(user)); // ✅ Also filter output
});
```

---

## Real-World Attack Scenarios

### 📌 Scenario 1: Dating App Data Leak

**Setup:** A dating app lets users report others. The report API returns excessive data.

**Request:**

```http
POST /graphql
{
    "operationName": "reportUser",
    "variables": { "userId": 313, "reason": ["offensive behavior"] },
    "query": "mutation reportUser($userId: ID!, $reason: String!) {
        reportUser(userId: $userId, reason: $reason) {
            status message reportedUser { id fullName recentLocation }
        }
    }"
}
```

**Response (Leaks Sensitive Data):**

```json
{
  "status": "reported",
  "message": "User reported successfully",
  "reportedUser": {
    "id": 313,
    "fullName": "Jane Smith", // ← Leaked!
    "recentLocation": "40.7128,-74.0060" // ← Leaked! (GPS coordinates)
  }
}
```

**Impact:** Attacker can stalk users by repeatedly reporting them to get their name and real-time location.

---

### 📌 Scenario 2: Marketplace Price Manipulation

**Setup:** An online marketplace allows hosts to approve bookings.

**Legitimate Request:**

```json
POST /api/host/approve_booking
{
    "approved": true,
    "comment": "Check-in is after 3pm"
}
```

**Attack – Inject Price Override:**

```json
POST /api/host/approve_booking
{
    "approved": true,
    "comment": "Check-in is after 3pm",
    "total_stay_price": "$1,000,000"    // ← Injected!
}
```

**Impact:** Guest gets charged $1,000,000 instead of the agreed price.

---

### 📌 Scenario 3: Video Content Unblocking

**Setup:** A social network blocks inappropriate videos. Users can update video descriptions.

**Legitimate Request:**

```json
PUT /api/video/update_video
{
    "description": "a funny video about cats"
}
```

**Attack – Unblock Content:**

```json
PUT /api/video/update_video
{
    "description": "a funny video about cats",
    "blocked": false    // ← Injected! Unblocks censored content
}
```

**Impact:** User bypasses content moderation by flipping internal flags.

---

## VAPT Testing Guide

### 🔍 Step-by-Step Testing Process

#### Step 1: Test for Excessive Data Exposure

1. **Make normal API requests** and inspect the response carefully.
2. **Look for sensitive properties** in the response:

```
Check for:
  □ password / password_hash
  □ SSN / social security numbers
  □ credit_card / payment details
  □ internal_id / internal_notes
  □ role / is_admin / permissions
  □ tokens / secrets / API keys
  □ debug / trace information
  □ other users' PII
  □ GPS coordinates / location data
  □ IP addresses / session data
```

3. **Compare responses** across different API endpoints for the same object.

#### Step 2: Test for Mass Assignment

1. **Find an update endpoint** (PUT, PATCH, POST).
2. **Discover hidden properties** by examining:
   - API documentation
   - GET response (may reveal internal fields)
   - Error messages
   - Source code (if available)
3. **Add extra properties** to update requests:

```http
# Original legitimate request
PUT /api/users/me
{"name": "Test User"}

# Mass assignment test – Add suspicious properties
PUT /api/users/me
{
    "name": "Test User",
    "role": "admin",
    "isAdmin": true,
    "is_verified": true,
    "balance": 99999,
    "discount": 100,
    "status": "active",
    "approved": true,
    "blocked": false,
    "permissions": ["admin", "write", "delete"]
}
```

4. **Check if any injected properties were saved** by reading the object back.

#### Step 3: Test GraphQL Introspection

```graphql
# Query the schema to find all available fields
{
  __type(name: "User") {
    name
    fields {
      name
      type {
        name
        kind
      }
    }
  }
}
```

### 📋 Testing Checklist

| #   | Test Case                                              | Status |
| --- | ------------------------------------------------------ | ------ |
| 1   | Response returns only necessary properties?            | ☐      |
| 2   | Sensitive fields filtered from responses?              | ☐      |
| 3   | Extra properties in requests are rejected/ignored?     | ☐      |
| 4   | Role/privilege fields cannot be mass assigned?         | ☐      |
| 5   | Price/financial fields protected from mass assignment? | ☐      |
| 6   | Status/flag fields cannot be modified by users?        | ☐      |
| 7   | GraphQL doesn't expose sensitive fields?               | ☐      |
| 8   | Input validation schema rejects unknown fields?        | ☐      |
| 9   | API documentation matches actual response fields?      | ☐      |
| 10  | Different user roles get different response fields?    | ☐      |

---

## Tools & Techniques

### 🛠️ Burp Suite – Response Analysis

1. **Proxy** traffic and inspect every API response.
2. Use **Search** to find sensitive keywords: `password`, `ssn`, `secret`, `token`, `hash`.
3. **Compare** responses from different endpoints for the same resource.

### 🛠️ Param Miner (Burp Extension)

Automatically discovers hidden parameters that an API endpoint might accept.

### 🛠️ Arjun (Parameter Discovery)

```bash
# Discover hidden parameters in API endpoints
arjun -u https://api.target.com/api/users/me -m PUT
```

### 🛠️ Mass Assignment Testing Script

```typescript
import axios from "axios";

interface InjectableFields {
  [key: string]: any;
}

async function testMassAssignment(
  url: string,
  token: string,
  originalData: Record<string, any>,
  injectableFields: InjectableFields,
): Promise<void> {
  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  };

  for (const [field, value] of Object.entries(injectableFields)) {
    // Add the extra field to the request
    const testData = { ...originalData, [field]: value };

    try {
      const resp = await axios.put(url, testData, { headers });

      if (resp.status === 200) {
        // Check if the field was actually set
        const check = await axios.get(url, { headers });

        if (check.data[field] === value) {
          console.log(`🚨 MASS ASSIGNMENT: '${field}' was set to '${value}'!`);
        } else {
          console.log(`✅ SAFE: '${field}' was ignored`);
        }
      }
    } catch (e: any) {
      console.log(`ℹ️  Request failed for '${field}': ${e.response?.status}`);
    }
  }
}

// Usage
testMassAssignment(
  "https://api.target.com/api/users/me",
  "your_jwt_token",
  { name: "Test User" },
  {
    role: "admin",
    isAdmin: true,
    is_verified: true,
    balance: 99999,
    discount: 100,
    permissions: "admin",
    status: "active",
  },
);
```

---

## Prevention & Mitigation

### ✅ Best Practices

| #   | Strategy                        | Details                                                  |
| --- | ------------------------------- | -------------------------------------------------------- |
| 1   | **Cherry-pick response fields** | Never use `to_json()` or `to_string()` on entire objects |
| 2   | **Whitelist writable fields**   | Define exactly which properties can be updated           |
| 3   | **Schema validation**           | Validate and reject unknown request properties           |
| 4   | **DTOs/Serializers**            | Use separate data transfer objects for request/response  |
| 5   | **Disable auto-binding**        | Don't auto-bind request body to models                   |
| 6   | **Role-based field visibility** | Different roles see different properties                 |

### 🏗️ Serializer Pattern (TypeScript / Zod)

```typescript
import { z } from "zod";

// ✅ Separate schemas for input and output

// Input schema: Only these fields can be RECEIVED from client
const UserInputSchema = z.object({
  name: z.string().max(100),
  email: z.string().email(),
  bio: z.string().max(500).optional(),
  // ❌ role, isAdmin, balance NOT included
});

// Output schema: Only these fields are SENT to client
interface UserOutput {
  id: number;
  name: string;
  email: string;
  bio?: string;
  createdAt: Date;
  // ❌ passwordHash, ssn, internalNotes NOT included
}

// Admin output adds extra fields
interface AdminUserOutput extends UserOutput {
  role: string;
  isVerified: boolean;
  lastLoginIp: string;
}

// Helper to filter user output
function toUserOutput(user: any): UserOutput {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    bio: user.bio,
    createdAt: user.createdAt,
  };
}
```

---

## Interview Q&A

### ❓ Q1: What is the difference between Excessive Data Exposure and Mass Assignment?

**A:** Both involve object **properties** but in opposite directions:

- **Excessive Data Exposure** = The API **sends back** too many properties (reading problem)
- **Mass Assignment** = The API **accepts** too many properties (writing problem)

OWASP 2023 combined these into API3 because they share the same root cause: failing to control which object properties are accessible.

---

### ❓ Q2: How would you test for Mass Assignment?

**A:**

1. Find an update endpoint (PUT/PATCH).
2. Look at GET responses to discover all object properties.
3. Add extra properties to the update request (role, isAdmin, price, etc.).
4. Check if any injected properties were saved by reading the object back.
5. Use tools like Arjun or Param Miner to discover hidden parameters.

---

### ❓ Q3: Why is `user.to_json()` dangerous?

**A:** Methods like `to_json()`, `to_dict()`, or `serialize()` typically convert the **entire** database model to JSON, including sensitive internal fields like password hashes, SSNs, or admin flags. Instead, explicitly select only the properties needed for each specific API response using DTOs or serializer schemas.

---

### ❓ Q4: How do you prevent Mass Assignment in different frameworks?

**A:**

- **Django:** Use serializer `fields` or `exclude` in DRF serializers
- **Rails:** Use `strong_parameters` (`params.permit(:name, :email)`)
- **Express:** Use validation libraries (Joi, Yup) with `allowUnknown: false`
- **Spring Boot:** Use DTOs instead of directly binding to entity classes
- **Flask:** Use Marshmallow schemas with explicit field definitions

---

### ❓ Q5: Can this vulnerability exist in GraphQL APIs?

**A:** Yes, very commonly:

- **Excessive Exposure:** GraphQL lets clients request specific fields, but if the schema exposes sensitive fields, clients can request them.
- **Mass Assignment:** Mutations that accept input types with sensitive fields allow attackers to set internal properties.
- **Prevention:** Define separate input/output types, use field-level authorization directives, disable introspection in production.

---

## Quick Reference Card

```
╔══════════════════════════════════════════════════════════╗
║   API3:2023 – Broken Object Property Level Auth          ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  WHAT:  Exposing/accepting wrong object properties       ║
║  WHERE: Any endpoint returning or accepting object data  ║
║  HOW:   Read responses for leaks, inject extra fields    ║
║  RISK:  Data leakage + unauthorized data modification    ║
║                                                          ║
║  TWO VECTORS:                                            ║
║  📖 READ: Excessive Data Exposure (API returns too much) ║
║  ✏️ WRITE: Mass Assignment (API accepts too much)         ║
║                                                          ║
║  FIX:   ✅ Cherry-pick response properties               ║
║         ✅ Whitelist writable properties                  ║
║         ✅ Use DTOs/Serializers                           ║
║         ✅ Schema validation (reject unknowns)            ║
║         ✅ Never use to_json() on full models             ║
║                                                          ║
║  CWE:   CWE-213, CWE-915                               ║
╚══════════════════════════════════════════════════════════╝
```

---

## References

| Resource                                    | Link                                                                                             |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| OWASP API3:2023                             | https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/ |
| CWE-213: Exposure of Sensitive Information  | https://cwe.mitre.org/data/definitions/213.html                                                  |
| CWE-915: Improperly Controlled Modification | https://cwe.mitre.org/data/definitions/915.html                                                  |
| OWASP Mass Assignment Cheat Sheet           | https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html                  |

---

> 📝 **Author's Note:** This vulnerability is deceptively simple but critically impactful. Always think about your API responses: "Am I sending more than the user needs?" And for inputs: "Am I accepting more than I should?" Use strict schemas for both sides!
