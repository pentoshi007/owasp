# ⚡ API4:2023 – Unrestricted Resource Consumption

> **OWASP API Security Top 10 – 2023 Edition**
> **Risk Rating:** 🟠 High | **Prevalence:** Widespread | **Exploitability:** Medium

---

## 📑 Table of Contents

1. [What is Unrestricted Resource Consumption?](#what-is-unrestricted-resource-consumption)
2. [Why is it #4?](#why-is-it-4)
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

## What is Unrestricted Resource Consumption?

**Unrestricted Resource Consumption** occurs when an API does not properly limit the amount of resources (CPU, memory, bandwidth, money) that a single client can consume. This leads to **Denial of Service (DoS)** and **financial damage**.

### 💡 In Simple Terms

Imagine a restaurant with an "all-you-can-eat" buffet with **no limits**:

- Someone brings 100 friends → restaurant runs out of food (DoS)
- Someone orders 10,000 SMS notifications → restaurant gets a $50,000 phone bill (financial)
- Someone uploads a 100GB file → kitchen runs out of space (resource exhaustion)

APIs without resource limits are like that restaurant.

### 🧩 Key Concepts

| Term                    | Meaning                                                             |
| ----------------------- | ------------------------------------------------------------------- |
| **Rate Limiting**       | Restricting how many requests a client can make per time period     |
| **Throttling**          | Slowing down excessive requests instead of blocking them            |
| **Resource Exhaustion** | Consuming all available CPU, memory, or storage                     |
| **DoS**                 | Denial of Service – Making the API unavailable for legitimate users |
| **Financial DoS**       | Exhausting paid third-party services (SMS, email, cloud)            |
| **GraphQL Batching**    | Sending multiple operations in one request to bypass limits         |
| **Pagination**          | Limiting how many records are returned per response                 |

### ⚠️ Resources That Can Be Consumed

```
┌────────────────────────────────────────────────────────┐
│              Consumable Resources                       │
├────────────────────────────────────────────────────────┤
│                                                         │
│  💻 COMPUTE         📦 STORAGE        🌐 NETWORK       │
│  ├─ CPU time        ├─ Disk space     ├─ Bandwidth     │
│  ├─ Memory          ├─ File uploads   ├─ Connections   │
│  └─ Processes       └─ DB records     └─ Requests/sec  │
│                                                         │
│  💰 FINANCIAL       🔌 THIRD-PARTY    📨 MESSAGING     │
│  ├─ Cloud costs     ├─ API calls      ├─ SMS sends     │
│  ├─ CDN egress      ├─ Webhooks       ├─ Email sends   │
│  └─ DB ops          └─ Processing     └─ Push notifs   │
│                                                         │
└────────────────────────────────────────────────────────┘
```

---

## Why is it #4?

1. **Easy to exploit** – Simple scripts can generate thousands of requests.
2. **Financial impact** – Can rack up massive cloud/SMS/email bills within minutes.
3. **Service disruption** – Even "legitimate-looking" requests can overwhelm APIs.
4. **GraphQL amplification** – A single request can contain thousands of operations.
5. **Cloud costs explode** – Pay-per-use services make this financially devastating.

---

## How Does It Work?

### 🎯 Attack Vectors

#### 1. **No Rate Limiting**

```
Attacker sends 10,000 requests/second
→ Server CPU maxed out
→ Legitimate users can't access the API
→ DoS achieved
```

#### 2. **Unbounded Pagination**

```http
GET /api/users?page=1&per_page=1000000
# Returns 1 million records → Server memory exhaustion
```

#### 3. **Financial Abuse via SMS/Email**

```
Attacker triggers "forgot password" 100,000 times
→ 100,000 SMS messages sent at $0.05 each
→ $5,000 bill in minutes
```

#### 4. **GraphQL Batching**

```json
POST /graphql
[
    {"query": "mutation{uploadPic(name:\"1\",base64_pic:\"...\"){url}}"},
    {"query": "mutation{uploadPic(name:\"2\",base64_pic:\"...\"){url}}"},
    // ... 999 more operations in ONE request
]
# 1000 image processing operations in a single HTTP request
```

#### 5. **Large File Upload**

```
POST /api/upload
Content-Length: 10737418240   (10 GB file!)
→ Server disk/memory exhausted
```

#### 6. **Expensive Operations**

```
GET /api/reports/generate?from=2000-01-01&to=2025-12-31&include=all
→ Generates a massive report consuming CPU/memory for minutes
```

---

## Attack Flow Diagram

### SMS Flooding Attack

```
┌──────────────┐     ┌──────────────┐     ┌────────────────┐
│   Attacker   │     │  API Server   │     │ SMS Provider   │
│              │     │               │     │ ($0.05/SMS)    │
└──────┬───────┘     └──────┬───────┘     └──────┬─────────┘
       │                     │                     │
       │  Loop x10,000       │                     │
       │                     │                     │
       │  POST /forgot_pass  │                     │
       │  {"phone":"random"} │                     │
       │ ───────────────────►│                     │
       │                     │  Send SMS           │
       │                     │ ───────────────────►│
       │                     │  $0.05              │
       │  ◄── 200 OK ───────│                     │
       │                     │                     │
       │  POST /forgot_pass  │                     │
       │  {"phone":"random"} │                     │
       │ ───────────────────►│  Send SMS           │
       │                     │ ───────────────────►│
       │                     │  $0.05              │
       │                     │                     │
       │  ... x 10,000 more  │  ... x 10,000 more │
       │                     │                     │
       │                     │  TOTAL: $500+ 🚨    │
```

### GraphQL Resource Exhaustion

```
┌──────────────────────────────────────────────────────────────┐
│                                                               │
│  Single HTTP Request containing 999 GraphQL mutations:       │
│                                                               │
│  POST /graphql                                                │
│  [                                                            │
│    mutation uploadPic(name:"1", pic:"...50KB...") → thumb ×5 │
│    mutation uploadPic(name:"2", pic:"...50KB...") → thumb ×5 │
│    mutation uploadPic(name:"3", pic:"...50KB...") → thumb ×5 │
│    ... (999 total)                                            │
│  ]                                                            │
│                                                               │
│  Rate Limiter sees: 1 request ✅ (under limit)               │
│  Server processes: 999 × 5 = 4,995 image operations 🚨       │
│  Memory used: 999 × 50KB × 5 thumbnails = ~250MB per req     │
│                                                               │
│  Result: Server memory exhaustion → DoS                      │
│                                                               │
└──────────────────────────────────────────────────────────────┘
```

---

## Vulnerable vs Secure Code

### ❌ Vulnerable: No Rate Limiting

```typescript
// ❌ VULNERABLE – No rate limiting at all
app.post("/api/forgot_password", async (req: Request, res: Response) => {
  const { phoneNumber } = req.body;

  // ⚠️ No limit – can be called millions of times
  // Each call sends an SMS at $0.05
  await smsService.sendOtp(phoneNumber);

  res.json({ message: "OTP sent" });
});
```

### ✅ Secure: Rate Limited + Cost Controls

```typescript
import rateLimit from "express-rate-limit";
import { RedisStore } from "rate-limit-redis";

const otpLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 3, // ✅ 3 attempts per hour per IP
  message: { error: "Too many requests. Try again later." },
});

// ✅ SECURE – Rate limited with daily caps
app.post(
  "/api/forgot_password",
  otpLimiter,
  async (req: Request, res: Response) => {
    const { phoneNumber } = req.body;

    // ✅ Check daily SMS budget
    if ((await smsService.getDailyCount()) >= 10000) {
      return res.status(503).json({ error: "Service temporarily unavailable" });
    }

    // ✅ Per-phone rate limit (using Redis cache)
    const cacheKey = `otp_sent:${phoneNumber}`;
    if (await redis.get(cacheKey)) {
      return res
        .status(429)
        .json({ error: "Please wait before requesting again" });
    }

    await smsService.sendOtp(phoneNumber);
    await redis.setex(cacheKey, 120, "true"); // ✅ 2-min cooldown

    res.json({ message: "OTP sent" });
  },
);
```

### ❌ Vulnerable: Unbounded Pagination

```javascript
// ❌ VULNERABLE – No limit on page size
app.get("/api/users", authenticate, async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const perPage = parseInt(req.query.per_page) || 10;

  // ⚠️ Client can request per_page=1000000
  const users = await User.find()
    .skip((page - 1) * perPage)
    .limit(perPage); // 1 million records!

  res.json(users);
});
```

### ✅ Secure: Bounded Pagination

```javascript
// ✅ SECURE – Enforced page size limits
app.get("/api/users", authenticate, async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  let perPage = parseInt(req.query.per_page) || 10;

  // ✅ Enforce maximum page size
  const MAX_PER_PAGE = 100;
  perPage = Math.min(Math.max(perPage, 1), MAX_PER_PAGE);

  const [users, total] = await Promise.all([
    User.find()
      .select("id name email") // ✅ Limited fields
      .skip((page - 1) * perPage)
      .limit(perPage),
    User.countDocuments(),
  ]);

  res.json({
    data: users,
    pagination: {
      page,
      per_page: perPage,
      total,
      total_pages: Math.ceil(total / perPage),
    },
  });
});
```

### ❌ Vulnerable: No Upload Size Limit

```typescript
import multer from "multer";

// ❌ VULNERABLE – No file size limit
const upload = multer({ dest: "/uploads/" });

app.post(
  "/api/upload",
  upload.single("file"),
  (req: Request, res: Response) => {
    // ⚠️ Accept any file size – even 100GB
    res.json({ message: "Uploaded" });
  },
);
```

### ✅ Secure: Upload Limits

```typescript
import multer from "multer";
import path from "path";

const ALLOWED_MIMETYPES = ["image/png", "image/jpeg", "image/gif"];
const MAX_FILE_SIZE = 5 * 1024 * 1024; // ✅ 5MB max

// ✅ SECURE – Strict file size and type limits
const secureUpload = multer({
  dest: "/uploads/",
  limits: { fileSize: MAX_FILE_SIZE }, // ✅ Size limit
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (![".png", ".jpg", ".jpeg", ".gif"].includes(ext)) {
      return cb(new Error("Invalid file type"));
    }
    if (!ALLOWED_MIMETYPES.includes(file.mimetype)) {
      return cb(new Error("Invalid content type"));
    }
    cb(null, true);
  },
});

app.post(
  "/api/upload",
  uploadLimiter,
  secureUpload.single("file"),
  (req: Request, res: Response) => {
    res.json({ message: "Uploaded" });
  },
);
```

---

## Real-World Attack Scenarios

### 📌 Scenario 1: SMS Billing Attack ($5,000 in Minutes)

**Attack Script:**

```javascript
const axios = require("axios");

async function floodSms(phone) {
  for (let i = 0; i < 10000; i++) {
    await axios.post("https://api.target.com/initiate_forgot_password", {
      step: 1,
      user_number: phone,
    });
  }
}

// Flood with concurrent requests
const promises = Array.from({ length: 10 }, (_, i) =>
  floodSms(`650111${i}000`),
);
await Promise.all(promises);
```

**Impact:** 100,000 SMS messages × $0.05 = **$5,000 in minutes**.

---

### 📌 Scenario 2: GraphQL Image Processing DoS

**Attack:** Upload 999 images in a single batched GraphQL request:

```json
POST /graphql
[
    {"query": "mutation{uploadPic(name:\"pic1\",base64_pic:\"R0FOIEFOR0xJVA...\"){url}}"},
    {"query": "mutation{uploadPic(name:\"pic2\",base64_pic:\"R0FOIEFOR0xJVA...\"){url}}"},
    {"query": "mutation{uploadPic(name:\"pic999\",base64_pic:\"R0FOIEFOR0xJVA...\"){url}}"}
]
```

**Impact:** Each upload triggers thumbnail generation (5 sizes) → 4,995 image processing operations → server memory exhaustion.

---

### 📌 Scenario 3: Cloud Storage Cost Explosion

**Setup:** Files cached up to 15GB. New file grows to 18GB (exceeds cache).

**Impact:**

- All clients re-download the 18GB file.
- Not cached → every download hits cloud storage directly.
- Monthly bill: **$13 → $8,000**.

---

## VAPT Testing Guide

### 🔍 Step-by-Step Testing Process

#### Step 1: Identify Resource-Consuming Endpoints

```
□ File upload endpoints
□ Report/export generation
□ Search with complex queries
□ SMS/email/notification triggers
□ Image/video processing
□ GraphQL endpoints (check for batching)
□ Webhook creation endpoints
□ Bulk import/export operations
```

#### Step 2: Test Rate Limiting

```bash
# Rapid-fire requests to check rate limiting
for i in $(seq 1 200); do
    curl -s -o /dev/null -w "Request $i: %{http_code}\n" \
        -H "Authorization: Bearer $TOKEN" \
        "https://api.target.com/api/endpoint"
done

# Expected: 429 Too Many Requests after N requests
# Vulnerable: All 200 return 200 OK
```

#### Step 3: Test Pagination Limits

```bash
# Request an absurdly large page
curl "https://api.target.com/api/users?per_page=999999"
# Expected: Returns max 100 results
# Vulnerable: Returns 999999 results (server crash risk)
```

#### Step 4: Test Upload Limits

```bash
# Create a large test file
dd if=/dev/zero of=/tmp/large_file.bin bs=1M count=500

# Try uploading the 500MB file
curl -X POST -F "file=@/tmp/large_file.bin" \
    "https://api.target.com/api/upload"
# Expected: 413 Payload Too Large
```

#### Step 5: Test GraphQL Batching

```bash
# Send a batch of 100 queries
python3 -c "
import json, requests
batch = [{'query': '{users{id name}}'} for _ in range(100)]
resp = requests.post('https://api.target.com/graphql', json=batch)
print(f'Status: {resp.status_code}, Operations processed: {len(resp.json())}')"
```

### 📋 Testing Checklist

| #   | Test Case                          | Status |
| --- | ---------------------------------- | ------ |
| 1   | Rate limiting on all endpoints?    | ☐      |
| 2   | Pagination max enforced?           | ☐      |
| 3   | File upload size limit?            | ☐      |
| 4   | GraphQL batch/depth limits?        | ☐      |
| 5   | SMS/email sending limits?          | ☐      |
| 6   | Timeout for expensive operations?  | ☐      |
| 7   | Cloud spending alerts configured?  | ☐      |
| 8   | Process/memory limits per request? | ☐      |
| 9   | Query complexity limits (GraphQL)? | ☐      |
| 10  | Third-party API call limits?       | ☐      |

---

## Tools & Techniques

### 🛠️ Rate Limit Testing

```bash
# Using Apache Benchmark
ab -n 1000 -c 50 -H "Authorization: Bearer $TOKEN" \
    https://api.target.com/api/endpoint

# Using siege
siege -c 100 -r 10 "https://api.target.com/api/endpoint"

# Using wrk
wrk -t12 -c400 -d30s https://api.target.com/api/endpoint
```

### 🛠️ GraphQL DoS Testing

```javascript
// Test query depth
const deepQuery =
  "{ users { posts { comments { author { posts { comments { author { id } } } } } } } }";

// Test query breadth
const wideQuery =
  "{ " +
  Array.from({ length: 100 }, (_, i) => `u${i}: users { id }`).join(" ") +
  " }";
```

---

## Prevention & Mitigation

### ✅ Comprehensive Strategy

| #   | Strategy               | Implementation                           |
| --- | ---------------------- | ---------------------------------------- |
| 1   | **Rate limiting**      | Per-IP, per-user, per-endpoint limits    |
| 2   | **Pagination limits**  | Max 100 records per page                 |
| 3   | **Upload size limits** | MAX_CONTENT_LENGTH = 5MB                 |
| 4   | **Execution timeouts** | 30-second max per request                |
| 5   | **Memory limits**      | Container memory caps (Docker)           |
| 6   | **Cost alerts**        | Cloud billing alerts + spending caps     |
| 7   | **GraphQL limits**     | Max query depth, breadth, and batch size |
| 8   | **Third-party limits** | Spending limits on SMS/email providers   |

### 🏗️ Docker Resource Limits

```yaml
# docker-compose.yml
services:
  api:
    image: my-api
    deploy:
      resources:
        limits:
          cpus: "0.50" # Max 50% of one CPU
          memory: 512M # Max 512MB RAM
        reservations:
          cpus: "0.25"
          memory: 256M
    restart: on-failure
    restart_policy:
      max_attempts: 3 # Limit restart attempts
```

---

## Interview Q&A

### ❓ Q1: What is the difference between Rate Limiting and Throttling?

**A:** **Rate Limiting** blocks requests once a threshold is exceeded (returns 429). **Throttling** slows down requests gradually (queues or delays them). Rate limiting is binary (allow/deny), while throttling degrades gracefully. Best practice: Use rate limiting at the API gateway and throttling at the application level.

---

### ❓ Q2: How can GraphQL be used for DoS attacks?

**A:** Three main vectors:

1. **Query batching** – Send 1000 mutations in one request (bypasses per-request rate limits).
2. **Deeply nested queries** – Request deeply nested relationships causing N+1 query explosions.
3. **Query breadth** – Request the same field with 100 aliases.

Prevention: Limit query depth, breadth, batch size, and implement query cost analysis.

---

### ❓ Q3: What is a Financial DoS attack?

**A:** Instead of making the API unavailable, the attacker racks up massive financial costs by abusing paid third-party integrations (SMS, email, cloud storage). Example: Triggering 100,000 SMS password resets at $0.05 each = $5,000. Prevention: Per-user and global spending limits on all paid services.

---

### ❓ Q4: How do you implement rate limiting in a distributed system?

**A:** Use a centralized rate limiter (Redis-based) with algorithms like:

- **Token Bucket** – Tokens refill at a steady rate; each request consumes a token.
- **Sliding Window** – Track request count within a sliding time window.
- **Fixed Window Counter** – Count requests per fixed time period.

Tools: Redis + rate-limiting libraries, API gateways (Kong, AWS API Gateway), or cloud WAFs.

---

## Quick Reference Card

```
╔══════════════════════════════════════════════════════════╗
║     API4:2023 – Unrestricted Resource Consumption        ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  WHAT:  No limits on resource consumption                ║
║  WHERE: All endpoints, especially file/SMS/GraphQL       ║
║  HOW:   Flood requests, large uploads, batch operations  ║
║  RISK:  DoS + Financial damage                           ║
║                                                          ║
║  FIX:   ✅ Rate limit per-IP & per-user                  ║
║         ✅ Max pagination size (100 records)              ║
║         ✅ File upload size limits                        ║
║         ✅ GraphQL depth/batch limits                     ║
║         ✅ Container CPU/memory limits                    ║
║         ✅ Third-party spending caps                      ║
║         ✅ Execution timeouts                             ║
║                                                          ║
║  CWE:   CWE-770, CWE-400, CWE-799                      ║
╚══════════════════════════════════════════════════════════╝
```

---

## References

| Resource                                   | Link                                                                                    |
| ------------------------------------------ | --------------------------------------------------------------------------------------- |
| OWASP API4:2023                            | https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/ |
| CWE-770: Allocation Without Limits         | https://cwe.mitre.org/data/definitions/770.html                                         |
| CWE-400: Uncontrolled Resource Consumption | https://cwe.mitre.org/data/definitions/400.html                                         |
| Docker Resource Constraints                | https://docs.docker.com/config/containers/resource_constraints/                         |
| OWASP Rate Limiting                        | https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks                   |

---

> 📝 **Author's Note:** This vulnerability is often overlooked but can cause more financial damage than a data breach. Always set limits on EVERYTHING – requests, data, uploads, third-party calls, and cloud costs. If it can be counted, it should be limited!
