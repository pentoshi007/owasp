# ⚡ A10:2025 — Mishandling of Exceptional Conditions

> **OWASP Top 10 Rank:** #10 (NEW category for 2025)
> **Key CWEs:** CWE-209 (Error Message Containing Sensitive Info), CWE-234 (Missing Parameter), CWE-274 (Insufficient Privileges Handling), CWE-476 (NULL Pointer Dereference), CWE-636 (Failing Open) — 24 CWEs total

---

## 📋 Table of Contents

1. [What Is Mishandling Exceptional Conditions?](#-what-is-mishandling-exceptional-conditions)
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

## 🧠 What Is Mishandling Exceptional Conditions?

**Mishandling Exceptional Conditions** occurs when programs fail to properly **prevent, detect, and respond** to unusual and unpredictable situations — leading to crashes, unexpected behavior, security bypasses, and vulnerabilities.

An exceptional condition has been mishandled any time the application is **unsure of its next instruction**.

### Simple Analogy

Imagine a self-driving car approaching an unexpected roadblock:

- ❌ **Failing Open:** The car speeds up and drives around the barrier (ignores the problem)
- ❌ **Crashing:** The car stops completely and displays its internal GPS coordinates to everyone (leaks info)
- ❌ **Partial handling:** The car stops but doesn't release the brakes, trapping passengers (resource leak)
- ✅ **Failing Closed:** The car safely stops, alerts the passenger, logs the event, and waits for instructions

```
┌─────────────────────────────────────────────────────────────────┐
│         THREE TYPES OF FAILURE IN ERROR HANDLING                │
│                                                                 │
│  1. PREVENTION   → Didn't prevent the exceptional condition     │
│     "No input validation, no rate limits, no resource quotas"   │
│                                                                 │
│  2. DETECTION    → Didn't detect the condition as it happened  │
│     "No error catching, silent failures, swallowed exceptions"  │
│                                                                 │
│  3. RESPONSE     → Responded poorly or not at all              │
│     "Exposed stack traces, failed open, partial transactions"   │
│                                                                 │
│  ALL THREE must work for proper exception handling.             │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Why It Matters

| Metric                | Value                                                          |
| --------------------- | -------------------------------------------------------------- |
| **OWASP Rank**        | #10 (NEW in 2025)                                              |
| **CWEs Mapped**       | 24                                                             |
| **Previous Category** | Some CWEs were in "Poor Code Quality" (too general)            |
| **Impact**            | Logic bugs, DoS, data corruption, auth bypass, info disclosure |

### Why This Is New in 2025

The OWASP community recognized that "Poor Code Quality" was too broad. This new category provides specific, actionable guidance on how to handle:

- Missing or incomplete input validation
- Late/high-level error handling instead of local handling
- Unexpected environmental states (memory, privilege, network)
- Inconsistent exception handling across the application
- Exceptions that are not handled at all

---

## 📚 Core Concepts Explained

### 1. Fail Open vs Fail Closed

```
FAIL OPEN (❌ INSECURE):
─────────────────────────────────────────────────────
When an error occurs → Grant access / Continue operation

Example (firewall):
  Normal: Check packet against rules → Allow/Block
  Error:  Rules fail to load → ALLOW ALL TRAFFIC! 🚨

Example (authentication):
  try:
    verify_token(token)
  except Exception:
    pass  # Error? Let them in anyway! ❌

FAIL CLOSED (✅ SECURE):
─────────────────────────────────────────────────────
When an error occurs → Deny access / Stop operation

Example (firewall):
  Normal: Check packet against rules → Allow/Block
  Error:  Rules fail to load → BLOCK ALL TRAFFIC ✅

Example (authentication):
  try:
    verify_token(token)
  except Exception:
    abort(401)  # Error? Deny access! ✅
```

### 2. Transaction Integrity

```
SCENARIO: Money Transfer
─────────────────────────────────────────────────────

Transaction steps:
  1. Debit sender's account: $1000 → $500 (-$500)
  2. Credit receiver's account: $0 → $500 (+$500)
  3. Log the transaction

❌ PROBLEM IF ERROR AFTER STEP 1:
  Sender: $500 (debited)
  Receiver: $0 (never credited)
  $500 has VANISHED! 🚨

❌ PROBLEM IF PARTIAL RETRY:
  Attempting to recover the transaction from step 2
  But step 2 runs twice → receiver gets $1000!

✅ CORRECT (Fail Closed / Atomic Transaction):
  try:
    begin_transaction()
    debit(sender, 500)
    credit(receiver, 500)
    log_transaction()
    commit_transaction()
  except Exception:
    rollback_transaction()  # Undo ALL steps!
    # Sender: $1000 (unchanged)
    # Receiver: $0 (unchanged)
    # Try again from scratch

RULE: When part of a transaction fails,
      ROLL BACK EVERYTHING and start over.
      NEVER try to recover mid-transaction.
```

### 3. Resource Exhaustion

```
SCENARIO: File Upload Processing
─────────────────────────────────────────────────────

def process_upload(file):
    f = open(file, 'r')          # Open file handle
    data = parse(f.read())       # Parse content
    result = transform(data)     # Transform
    save(result)                 # Save result

❌ PROBLEM: If parse() throws an exception:
  - File handle 'f' is never closed
  - Each failed upload leaks a file handle
  - After thousands of failures → NO FILE HANDLES LEFT
  - Server cannot open ANY files → Complete DoS! 🚨

✅ FIX: Use try/finally or context managers
def process_upload(file):
    with open(file, 'r') as f:   # Auto-closes on exit
        try:
            data = parse(f.read())
            result = transform(data)
            save(result)
        except ParseError as e:
            logger.error(f"Parse failed: {e}")
            raise  # Re-raise after cleanup
```

### 4. Error Message Security

```
❌ BAD — Leaks internal details:
─────────────────────────────────────────────────────
HTTP 500 Internal Server Error

Traceback (most recent call last):
  File "/var/www/app/routes/auth.py", line 42, in login
    user = db.execute("SELECT * FROM users WHERE...")
psycopg2.errors.SyntaxError: unterminated quoted string
Connection: PostgreSQL 14.2 on Ubuntu 22.04
Server: Gunicorn/20.1.0

↑ Reveals: Database type, ORM, server OS, version numbers,
  file paths, query structure — all useful for further attacks

✅ GOOD — Generic user-facing error:
─────────────────────────────────────────────────────
{
  "error": "Something went wrong. Please try again.",
  "reference_id": "ERR-20250301-XYZ789"
}

Server-side log (not visible to user):
[ERR-20250301-XYZ789] SyntaxError in auth.py:42
  Query failed: psycopg2.errors.SyntaxError...
  Stack trace: ...
```

---

## 🔍 Common Vulnerability Types

### Type 1: Failing Open

```typescript
// ❌ VULNERABLE: Fails open on error
async function checkAuthorization(
  user: string,
  resource: string,
): Promise<boolean> {
  try {
    return await authService.isAllowed(user, resource);
  } catch (err) {
    return true; // Auth service down? Let everyone in! 🚨
  }
}

// ✅ SECURE: Fails closed on error
async function checkAuthorization(
  user: string,
  resource: string,
): Promise<boolean> {
  try {
    return await authService.isAllowed(user, resource);
  } catch (err) {
    if (err instanceof ConnectionError) {
      logger.error("Auth service unavailable");
    } else {
      logger.error(`Auth check failed: ${err}`);
    }
    return false; // Error? Deny access! ✅
  }
}
```

### Type 2: Unhandled Exceptions

```typescript
import { Request, Response, NextFunction } from "express";

// ❌ VULNERABLE: No exception handling
app.get("/api/user/:userId", async (req: Request, res: Response) => {
  const user = await db.query(
    `SELECT * FROM users WHERE id=${req.params.userId}`,
  );
  res.json(user);
  // What if userId doesn't exist? → TypeError!
  // What if database is down? → ConnectionError!
  // What if userId is negative? → Unexpected results!
});

// ✅ SECURE: Comprehensive error handling
app.get(
  "/api/user/:userId",
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const userId = Number(req.params.userId);
      if (!Number.isInteger(userId) || userId < 1) {
        return res.status(400).json({ error: "Invalid user ID" });
      }

      const user = await User.findByPk(userId);
      if (!user) {
        return res.status(404).json({ error: "User not found" });
      }

      res.json(user);
    } catch (err) {
      if (err instanceof DatabaseError) {
        logger.error(
          `Database error fetching user ${req.params.userId}: ${err}`,
        );
        return res
          .status(503)
          .json({ error: "Service temporarily unavailable" });
      }
      logger.error(`Unexpected error: ${err}`);
      res.status(500).json({ error: "An error occurred" });
    }
  },
);
```

### Type 3: Race Conditions

```typescript
import { Sequelize } from "sequelize";
const sequelize = new Sequelize(/* ... */);

// ❌ VULNERABLE: Race condition in balance check
async function withdraw(accountId: number, amount: number): Promise<boolean> {
  const balance = await getBalance(accountId); // Check balance
  // ← Another request could change balance HERE!
  if (balance >= amount) {
    await setBalance(accountId, balance - amount); // Deduct
    return true;
  }
  return false;
}

// ATTACK (TOCTOU — Time of Check, Time of Use):
// Account has $1000
// Thread 1: balance = getBalance() → $1000 ✅
// Thread 2: balance = getBalance() → $1000 ✅ (concurrent!)
// Thread 1: setBalance(1000 - 800) → $200
// Thread 2: setBalance(1000 - 800) → $200
// Result: TWO $800 withdrawals from $1000 account!

// ✅ SECURE: Use atomic database operations
async function withdrawSafe(accountId: number, amount: number): Promise<void> {
  const [affectedRows] = await sequelize.query(
    `UPDATE accounts SET balance = balance - :amt
     WHERE id = :id AND balance >= :amt`,
    { replacements: { id: accountId, amt: amount } },
  );
  if (affectedRows === 0) {
    throw new Error("Insufficient funds");
  }
  // Only one request can succeed!
}
```

### Type 4: NULL Pointer / Missing Parameter Handling

```typescript
import Joi from "joi";

// ❌ VULNERABLE: No null check
function processOrder(req: Request) {
  const order = req.body;
  const customerName = order.customer.name; // TypeError if missing!
  const items = order.items; // TypeError if missing!
  const total = items.reduce((sum: number, item: any) => sum + item.price, 0); // NaN if no price!
}

// ✅ SECURE: Validate all expected fields
const orderSchema = Joi.object({
  customer: Joi.object({
    name: Joi.string().required(),
  }).required(),
  items: Joi.array()
    .items(Joi.object({ price: Joi.number().required() }))
    .min(1)
    .required(),
});

function processOrderSafe(req: Request, res: Response) {
  const { error, value: order } = orderSchema.validate(req.body);
  if (error) {
    return res.status(400).json({ errors: error.details });
  }

  // Now we know all required fields exist
  const customerName = order.customer.name;
  const items = order.items;
  const total = items.reduce((sum: number, item: any) => sum + item.price, 0);
}
```

### Type 5: Resource Exhaustion (DoS via Error Handling)

```typescript
import { Mutex } from "async-mutex";

// ❌ VULNERABLE: Exception leaves resources locked
async function processFile(filepath: string) {
  const lock = await acquireLock(filepath);
  const fileHandle = await fs.promises.open(filepath, "r");

  const data = parse(await fileHandle.readFile("utf-8")); // If this throws...

  await fileHandle.close(); // ... this never runs!
  releaseLock(lock); // ... this never runs!
  return data; // Resource leaked! Each failure locks a file!
}

// ✅ SECURE: Try-finally ensures cleanup
async function processFileSafe(filepath: string) {
  const lock = await acquireLock(filepath);
  try {
    const fileHandle = await fs.promises.open(filepath, "r");
    try {
      const content = await fileHandle.readFile("utf-8");
      return parse(content);
    } finally {
      await fileHandle.close(); // ALWAYS closes, even on error ✅
    }
  } catch (err) {
    logger.error(`Parse error in ${filepath}: ${err}`);
    throw err;
  } finally {
    releaseLock(lock); // ALWAYS releases, even on error ✅
  }
}
```

---

## 💣 Practical Attack Scenarios

### Scenario 1: DoS via Resource Exhaustion

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Application processes file uploads
2. Exceptions during processing don't release file handles
3. Attacker sends thousands of malformed files:

   for i in range(10000):
       requests.post('/upload', files={'file': b'malformed data'})

4. Each request:
   → Opens file handle
   → Parsing fails
   → File handle leaked (never closed)

5. After ~10,000 requests:
   → Server: "Too many open files" error
   → ALL file operations fail
   → Application is completely down! 🚨

DETECTION:
  $ lsof -p $(pgrep python) | wc -l
  # If growing continuously → resource leak
```

### Scenario 2: Info Disclosure via Error Messages

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker sends intentionally malformed input:
   POST /api/search
   {"query": "' UNION SELECT 1--"}

2. Application returns full error:
   {
     "error": "psycopg2.errors.SyntaxError",
     "detail": "unterminated quoted string at position 42",
     "query": "SELECT * FROM products WHERE name LIKE '% UNION SELECT 1--%'",
     "server": "PostgreSQL 14.2",
     "file": "/app/routes/search.py:87"
   }

3. Attacker now knows:
   ✓ Database = PostgreSQL 14.2
   ✓ Query structure (columns, table name)
   ✓ File path structure
   ✓ Vulnerable to SQL injection!

4. Attacker crafts targeted SQL injection using leaked info 🚨
```

### Scenario 3: Financial Transaction Race Condition

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker has $1000 in account
2. Sends 10 simultaneous withdrawal requests for $900:

   import asyncio
   async def drain_account():
       tasks = [
           withdraw(account_id, 900)
           for _ in range(10)
       ]
       await asyncio.gather(*tasks)

3. Without proper atomic handling:
   - All 10 threads check balance: $1000 ≥ $900 ✅
   - All 10 threads deduct: $1000 - $900 = $100
   - Result: $9000 withdrawn from $1000 account! 🚨

   Or in a transfer scenario:
   - Interrupting multistep: debit succeeds, credit fails
   - Money disappears (or doubles) depending on retry logic

FIX: Atomic database operations + proper transaction rollback
```

---

## 🔬 How to Detect (VAPT Approach)

```
TESTING METHODOLOGY:
─────────────────────────────────────────────────────

PHASE 1: ERROR HANDLING TESTING
□ Send malformed input to all endpoints
□ Submit missing required parameters
□ Send wrong data types (string where number expected)
□ Send extremely large inputs
□ Send null/empty values
□ Check error responses for sensitive information

PHASE 2: RESOURCE EXHAUSTION TESTING
□ Send rapid concurrent requests
□ Upload malformed files repeatedly
□ Test for locked resources after errors
□ Monitor server memory/CPU/file handles during testing
□ Test connection pool exhaustion

PHASE 3: RACE CONDITION TESTING
□ Send simultaneous identical requests
□ Test double-submit on forms
□ Test concurrent balance modifications
□ Test concurrent session operations
□ Use Burp Suite Turbo Intruder for timing attacks

PHASE 4: BOUNDARY TESTING
□ Test integer overflow (MAX_INT + 1)
□ Test negative values where positives expected
□ Test zero-length strings
□ Test extremely long strings
□ Test Unicode/special characters
□ Test minimum/maximum boundaries

PHASE 5: FAIL OPEN/CLOSED TESTING
□ Take down backend services during testing
□ Verify access is denied when auth service is unavailable
□ Check if errors grant elevated privileges
□ Verify partial failures roll back completely
```

### Stress Testing Tools

```bash
# Apache Bench — simple load test
$ ab -n 1000 -c 100 https://target.com/api/endpoint

# wrk — modern HTTP benchmarking
$ wrk -t12 -c400 -d30s https://target.com/api/endpoint

# Burp Suite Turbo Intruder — for race conditions
# Use the race condition template in Turbo Intruder
```

---

## 🛡️ How to Prevent

### 1. Centralized Global Exception Handler

```typescript
import express, { Request, Response, NextFunction } from "express";
import winston from "winston";

const app = express();
const logger = winston.createLogger({
  /* ... */
});

// ✅ Global exception handler (Express example)

// 404 handler
app.use((req: Request, res: Response) => {
  res.status(404).json({ error: "Resource not found" });
});

// Global error handler (must have 4 params)
app.use((err: Error, req: Request, res: Response, _next: NextFunction) => {
  if (err.name === "UnauthorizedError") {
    return res.status(401).json({ error: "Authentication required" });
  }

  // Log full details internally
  logger.error(`Unhandled error: ${err.message}`, { stack: err.stack });

  // Alert security team for unhandled exceptions
  alertSecurityTeam(err.message);

  // Return generic message to user
  res.status(500).json({ error: "An unexpected error occurred" });
});
```

### 2. Rate Limiting & Resource Quotas

```typescript
import rateLimit from "express-rate-limit";
import multer from "multer";
import { Sequelize } from "sequelize";

// ✅ Prevent resource exhaustion

// API rate limits
const searchLimiter = rateLimit({ windowMs: 60_000, max: 30 });
app.get("/api/search", searchLimiter, searchHandler);

const uploadLimiter = rateLimit({ windowMs: 60_000, max: 5 });
const upload = multer({ limits: { fileSize: 16 * 1024 * 1024 } }); // 16MB max
app.post("/api/upload", uploadLimiter, upload.single("file"), uploadHandler);

// Connection pool limits
const sequelize = new Sequelize(DATABASE_URL, {
  pool: {
    max: 20, // Max 20 connections
    min: 5, // Min 5 connections
    acquire: 30000, // Wait max 30s for a connection
    idle: 10000, // Remove idle connections after 10s
  },
});
```

### 3. Atomic Transactions

```typescript
import { Sequelize, Transaction } from "sequelize";

const sequelize = new Sequelize(/* ... */);

// ✅ Proper transaction handling
async function transferMoney(
  senderId: number,
  receiverId: number,
  amount: number,
): Promise<void> {
  const transaction = await sequelize.transaction({
    isolationLevel: Transaction.ISOLATION_LEVELS.SERIALIZABLE,
  });

  try {
    const sender = await Account.findByPk(senderId, {
      lock: true,
      transaction,
    });
    const receiver = await Account.findByPk(receiverId, {
      lock: true,
      transaction,
    });

    if (!sender || sender.balance < amount) {
      throw new Error("Insufficient funds");
    }

    sender.balance -= amount;
    receiver!.balance += amount;
    await sender.save({ transaction });
    await receiver!.save({ transaction });

    await TransactionLog.create(
      {
        sender: senderId,
        receiver: receiverId,
        amount,
        status: "completed",
      },
      { transaction },
    );

    await transaction.commit(); // Commit all changes
  } catch (err) {
    await transaction.rollback(); // Undo EVERYTHING on any error
    throw err;
  }
}
```

### 4. Input Validation at Every Level

```typescript
import Joi from "joi";

// ✅ Validate at EVERY boundary
const transferSchema = Joi.object({
  senderId: Joi.number().integer().positive().required(),
  receiverId: Joi.number().integer().positive().required(),
  amount: Joi.number().positive().max(1_000_000).precision(2).required(),
  currency: Joi.string()
    .pattern(/^[A-Z]{3}$/)
    .required(),
}).custom((value, helpers) => {
  if (value.senderId === value.receiverId) {
    return helpers.error("any.invalid", {
      message: "Cannot transfer to yourself",
    });
  }
  return value;
});

app.post("/api/transfer", async (req: Request, res: Response) => {
  const { error, value } = transferSchema.validate(req.body);
  if (error) {
    return res.status(400).json({ errors: error.details });
  }

  // Now we know all inputs are valid and safe to use
  await executeTransfer(value.senderId, value.receiverId, value.amount);
  res.json({ success: true });
});
```

### Prevention Summary Checklist

```
✅ Catch exceptions at the point where they occur (not globally only)
✅ Always fail closed (deny on error, not allow)
✅ Roll back entire transactions on failure (never partial)
✅ Return generic error messages to users (log details internally)
✅ Use a global exception handler as a safety net
✅ Implement rate limiting and resource quotas everywhere
✅ Validate all input at every boundary
✅ Use context managers / try-finally for resource cleanup
✅ Test with stress, performance, and pen testing
✅ Handle NULL/missing parameters explicitly
✅ Use atomic database operations for concurrent data access
✅ Throttle repeated identical errors to statistics
✅ Standardize error handling across the entire organization
```

---

## 💬 Interview Q&A

### Q1: What does "failing open" vs "failing closed" mean?

**A:** **Failing open** means when an error occurs, the system defaults to allowing access or continuing operation (insecure). **Failing closed** means when an error occurs, the system defaults to denying access or stopping operation (secure). Example: If an authentication service is down, failing open lets everyone in, while failing closed blocks all access until the service recovers.

### Q2: Why is this a new category in 2025?

**A:** Previously, these issues were grouped under "Poor Code Quality" which was too broad to provide actionable guidance. The new category specifically addresses how applications handle unusual conditions — including missing input validation, uncaught exceptions, resource leaks, race conditions, and sending sensitive data in error messages. It provides clearer direction for developers and testers.

### Q3: What is a TOCTOU (Time of Check, Time of Use) vulnerability?

**A:** TOCTOU is a race condition where the system checks a condition (like account balance) and then uses it, but the condition changes between the check and the use. Example: Two threads both check balance=$1000, both see enough for $900 withdrawal, both deduct, resulting in a negative balance. Prevention: use atomic database operations (`UPDATE ... WHERE balance >= amount`) that check and modify in one operation.

### Q4: How should sensitive error information be handled?

**A:** Never expose internal details (stack traces, database names, file paths, version numbers) to users. Return generic error messages with a reference ID that maps to detailed internal logs. Log the full error details server-side for debugging. Use custom error pages for all HTTP error codes (400, 401, 403, 404, 500).

### Q5: How do you prevent resource exhaustion from error handling?

**A:** Use try-finally blocks or context managers (Python `with` statement) to ensure resources (file handles, locks, connections) are always released, even on exceptions. Implement rate limiting and resource quotas (connection pools, file handle limits). Monitor resource usage and set alerts for abnormal patterns. Use timeouts on all external operations.

### Q6: What is the relationship between this category and logging (A09)?

**A:** They are complementary. A10 emphasizes that when exceptional conditions occur, the system should: (1) handle the error properly (fail closed, roll back), (2) log the event (A09), and (3) alert if appropriate (A09). If the application doesn't detect an error, it can't log it. If it doesn't log it, it can't alert on it. Proper error handling is a prerequisite for effective logging.

---

## 🛠️ Tools & Resources

| Tool                                                | Purpose                                  |
| --------------------------------------------------- | ---------------------------------------- |
| **Burp Suite Turbo Intruder**                       | Race condition testing                   |
| **Apache Bench / wrk**                              | Load and stress testing                  |
| **AFL / libFuzzer**                                 | Fuzz testing for crash bugs              |
| **Semgrep**                                         | SAST rules for error handling patterns   |
| **SonarQube**                                       | Code quality and error handling analysis |
| **Chaos Engineering Tools** (Gremlin, Chaos Monkey) | Simulate failures                        |

### References

- [OWASP Testing Guide: Error Handling](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/)
- [OWASP Cheat Sheet: Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [NIST 800-61r2: Incident Response](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
- [CWE-636: Not Failing Securely (Failing Open)](https://cwe.mitre.org/data/definitions/636.html)

---

## 📌 Quick Reference Cheat Sheet

```
┌─────────────────────────────────────────────────────────────────┐
│     MISHANDLING EXCEPTIONAL CONDITIONS — QUICK REFERENCE        │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  VULNERABILITY          │  FIX                                  │
│  ─────────────────────  │  ──────────────────────────────────── │
│  Failing open            │  Always fail closed (deny on error)  │
│  Info in errors          │  Generic messages + internal logs    │
│  Resource leaks          │  try/finally, context managers       │
│  Race conditions         │  Atomic DB operations, locks         │
│  Partial transactions    │  Rollback everything on failure      │
│  Missing validation      │  Validate at every boundary          │
│  No global handler       │  Centralized exception handler       │
│  Unlimited resources     │  Rate limits, quotas, timeouts       │
│                                                                 │
│  THE GOLDEN RULE:                                               │
│  "If in doubt, DENY and LOG."                                   │
│  Never allow an error to grant access or skip controls.         │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

> **Previous:** [← A09:2025 — Security Logging & Alerting Failures](./9-security_logging_alerting_failures.md)
> **Start Over:** [A01:2025 — Broken Access Control →](./1-broken_access_control.md)
