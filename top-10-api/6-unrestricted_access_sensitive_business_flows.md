# 🤖 API6:2023 – Unrestricted Access to Sensitive Business Flows

> **OWASP API Security Top 10 – 2023 Edition**
> **Risk Rating:** 🟠 High | **Prevalence:** Increasing | **Exploitability:** Medium

---

## 📑 Table of Contents

1. [What is This Vulnerability?](#what-is-this-vulnerability)
2. [Why is it #6?](#why-is-it-6)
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

## What is This Vulnerability?

**Unrestricted Access to Sensitive Business Flows** occurs when an API exposes a business flow that can be **abused through automation** in a way that **harms the business**, even though each individual request is technically valid and authorized.

### 💡 In Simple Terms

Every API request is **individually legitimate** – correct authentication, correct authorization, correct data. But when an attacker **automates** these requests at scale, they cause business damage:

- ✅ Buying 1 pair of limited-edition shoes = OK
- 🚨 Bot buying ALL 10,000 pairs in 3 seconds = **Business flow abuse**

- ✅ Creating 1 referral account = OK
- 🚨 Bot creating 100,000 referral accounts for free credits = **Business flow abuse**

### 🧩 Key Concepts

| Term                    | Meaning                                                                          |
| ----------------------- | -------------------------------------------------------------------------------- |
| **Business Flow**       | A sequence of actions that accomplish a business goal (purchase, register, book) |
| **Scalping**            | Buying limited inventory to resell at higher prices                              |
| **Credential Farming**  | Automating account creation for malicious purposes                               |
| **Ticket Sniping**      | Automating booking/reservation to monopolize availability                        |
| **Bot Mitigation**      | Techniques to detect and block automated abuse                                   |
| **Business Logic Flaw** | Vulnerability in the application's business rules, not technical code            |

### ⚠️ What Makes This Different?

```
Traditional Vulnerabilities:        Business Flow Abuse:
├─ Unauthorized access              ├─ Authorized access ✅
├─ Invalid inputs                   ├─ Valid inputs ✅
├─ Code bugs                        ├─ Code works correctly ✅
└─ Technical exploitation           └─ Business exploitation 🚨

The problem isn't the REQUEST, it's the SCALE and INTENT.
```

---

## Why is it #6?

1. **Increasingly common** – Bot traffic now exceeds human traffic on many sites.
2. **Hard to detect** – Individual requests look perfectly legitimate.
3. **Business-specific** – No universal technical fix; requires understanding business context.
4. **Direct financial impact** – Scalped inventory, depleted promotions, fake reviews.
5. **New to the list** – Reflects the growing importance of API-driven business logic.

---

## How Does It Work?

### 🎯 Sensitive Business Flows That Are Vulnerable

```
┌──────────────────────────────────────────────────────────┐
│           Sensitive Business Flows                        │
├──────────────────────────────────────────────────────────┤
│                                                           │
│  🛒 PURCHASING                                           │
│  └─ Limited-edition products, tickets, flash sales       │
│     Risk: Scalping (buy all, resell at markup)           │
│                                                           │
│  📝 ACCOUNT CREATION                                     │
│  └─ Registration, referral programs, free trials         │
│     Risk: Fake accounts, referral fraud                  │
│                                                           │
│  📅 BOOKING/RESERVATION                                  │
│  └─ Flights, hotels, appointments, restaurants           │
│     Risk: Hold all slots, block legitimate users         │
│                                                           │
│  💬 CONTENT CREATION                                     │
│  └─ Comments, reviews, posts, ratings                    │
│     Risk: Spam, fake reviews, opinion manipulation       │
│                                                           │
│  🎁 PROMOTIONS                                           │
│  └─ Coupons, discounts, cashback, loyalty points         │
│     Risk: Coupon abuse, point farming                    │
│                                                           │
│  🗳️ VOTING/RATING                                       │
│  └─ Polls, product ratings, content votes                │
│     Risk: Vote manipulation, review bombing              │
│                                                           │
└──────────────────────────────────────────────────────────┘
```

### 🧬 Attack Pattern

```
1. ANALYZE:  Study the API flow (endpoints, parameters, timing)
2. AUTOMATE: Write a bot/script to execute the flow rapidly
3. SCALE:    Run across multiple IPs/accounts/sessions
4. PROFIT:   Exploit the accumulated advantage
```

---

## Attack Flow Diagram

### Scalping Attack

```
┌─────────────────────────────────────────────────────────────┐
│                     SCALPING ATTACK                          │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  Release Day: Limited Edition Console (1,000 units)         │
│                                                              │
│  ┌─────────────┐                                            │
│  │  Bot Network │ (100 bots across different IPs)           │
│  └──────┬──────┘                                            │
│         │                                                    │
│         ├── Bot 1: Add to cart → Pay → Confirm (×10 units)  │
│         ├── Bot 2: Add to cart → Pay → Confirm (×10 units)  │
│         ├── Bot 3: Add to cart → Pay → Confirm (×10 units)  │
│         │   ...                                              │
│         └── Bot 100: Add to cart → Pay → Confirm (×10 units)│
│                                                              │
│  Time elapsed: 3 seconds                                    │
│  Stock remaining: 0                                          │
│  Real customers served: 0                                    │
│                                                              │
│  ┌─────────────┐                                            │
│  │ 10,000 Real  │ ──► "SOLD OUT" ──► Frustrated ──► 🚨     │
│  │  Customers   │                                            │
│  └─────────────┘                                            │
│                                                              │
│  ┌─────────────┐                                            │
│  │   Attacker   │ ──► Resells at 3× price ──► $$$           │
│  └─────────────┘                                            │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

### Referral Fraud Flow

```
┌──────────────┐     ┌──────────────────┐     ┌──────────────┐
│   Attacker   │     │   API Server     │     │   Wallet     │
└──────┬───────┘     └────────┬─────────┘     └──────┬───────┘
       │                      │                       │
       │  Loop x 10,000       │                       │
       │                      │                       │
       │  1. Register fake    │                       │
       │  user with referral  │                       │
       │  POST /api/register  │                       │
       │  {ref: "ATTACKER"}   │                       │
       │─────────────────────►│  2. Add $10 credit    │
       │                      │──────────────────────►│
       │  ◄── 201 Created ───│                       │
       │                      │                       │
       │  ... × 10,000 more   │                       │
       │                      │                       │
       │                      │  Attacker's wallet:   │
       │                      │  $100,000 in credits  │
       │                      │  from fake referrals  │
       │                      │  🚨                   │
```

---

## Vulnerable vs Secure Code

### ❌ Vulnerable: No Bot Protection on Purchase Flow

```python
# ❌ VULNERABLE – No bot detection or flow protection
@app.route('/api/products/<int:id>/purchase', methods=['POST'])
@jwt_required()
def purchase_product(id):
    product = Product.query.get(id)

    if product.stock <= 0:
        return jsonify({"error": "Out of stock"}), 400

    # ⚠️ No bot detection, no purchase limits
    # A bot can call this endpoint 10,000 times/second
    order = Order.create(product=product, user=get_current_user())
    product.stock -= 1
    db.session.commit()

    return jsonify({"order_id": order.id}), 201
```

### ✅ Secure: Multi-Layered Bot Protection

```python
from flask_limiter import Limiter
import time

# ✅ SECURE – Multi-layered protection
@app.route('/api/products/<int:id>/purchase', methods=['POST'])
@jwt_required()
@limiter.limit("5 per minute")          # ✅ Rate limit
@require_captcha_for_limited_items       # ✅ CAPTCHA for high-demand items
def purchase_product(id):
    user = get_current_user()
    product = Product.query.get(id)

    if product.stock <= 0:
        return jsonify({"error": "Out of stock"}), 400

    # ✅ Per-user purchase limit for limited items
    existing_orders = Order.query.filter_by(
        user_id=user.id, product_id=id
    ).count()
    if existing_orders >= 2:  # Max 2 per customer
        return jsonify({"error": "Purchase limit reached"}), 429

    # ✅ Detect non-human behavior
    cart_time = cache.get(f"cart_added:{user.id}:{id}")
    if cart_time and (time.time() - cart_time) < 1:
        # Added to cart and purchased in < 1 second = suspicious
        flag_user_for_review(user.id)
        return jsonify({"error": "Please slow down"}), 429

    # ✅ Device fingerprint validation
    if not validate_device_fingerprint(request):
        return jsonify({"error": "Suspicious activity detected"}), 403

    order = Order.create(product=product, user=user)
    product.stock -= 1
    db.session.commit()

    return jsonify({"order_id": order.id}), 201
```

### ❌ Vulnerable: No Referral Abuse Protection

```javascript
// ❌ VULNERABLE – No limit on referral rewards
app.post("/api/register", async (req, res) => {
  const { email, password, referral_code } = req.body;

  const user = await User.create({ email, password });

  // ⚠️ No verification that this is a real person
  // ⚠️ No limit on referrals per account
  if (referral_code) {
    const referrer = await User.findOne({ referralCode: referral_code });
    if (referrer) {
      referrer.wallet += 10; // $10 credit per referral
      await referrer.save();
    }
  }

  res.status(201).json(user);
});
```

### ✅ Secure: Referral with Verification

```javascript
// ✅ SECURE – Multiple abuse prevention layers
app.post(
  "/api/register",
  rateLimiter({ windowMs: 60000, max: 3 }), // ✅ Rate limit
  verifyCaptcha, // ✅ CAPTCHA
  async (req, res) => {
    const { email, password, referral_code } = req.body;

    // ✅ Check for disposable email
    if (isDisposableEmail(email)) {
      return res.status(400).json({ error: "Please use a permanent email" });
    }

    // ✅ Device fingerprint check
    const deviceFP = req.headers["x-device-fingerprint"];
    const existingAccounts = await User.countDocuments({
      deviceFingerprint: deviceFP,
    });
    if (existingAccounts >= 2) {
      return res
        .status(429)
        .json({ error: "Too many accounts from this device" });
    }

    const user = await User.create({
      email,
      password,
      deviceFingerprint: deviceFP,
      emailVerified: false, // ✅ Require email verification
    });

    if (referral_code) {
      // ✅ Credit only after email verification
      await PendingReferral.create({
        referrerId: referral_code,
        newUserId: user.id,
        status: "pending_verification",
      });
    }

    // ✅ Send verification email
    await sendVerificationEmail(user.email);

    res
      .status(201)
      .json({ message: "Account created. Please verify your email." });
  },
);
```

---

## Real-World Attack Scenarios

### 📌 Scenario 1: Gaming Console Scalping (Thanksgiving)

**Attack:** Bots buy all limited-stock consoles on release day.

```python
# Attacker's bot script
import requests
from concurrent.futures import ThreadPoolExecutor

def purchase(session_id, product_id):
    return requests.post(
        f"https://store.target.com/api/products/{product_id}/purchase",
        headers={"Authorization": f"Bearer {session_id}"},
        json={"quantity": 1, "payment": "saved_card_1"}
    )

# 100 pre-authenticated sessions across different IPs (via proxies)
sessions = load_pre_authenticated_sessions()

with ThreadPoolExecutor(max_workers=100) as executor:
    futures = [executor.submit(purchase, s, "PS5_LIMITED") for s in sessions]
    # All 1,000 units purchased in < 5 seconds
```

**Impact:** 0 real customers served. Resale at 3× markup.

---

### 📌 Scenario 2: Airline Ticket Manipulation

**Attack:** User books 90% of seats, waits for airline to discount remaining seats, cancels, then books at the lower price.

```
Day 1:  Book 270 of 300 seats (free cancellation) → Airline sees demand
Day 5:  30 seats left, "demand" appears low → Airline drops prices
Day 6:  Cancel all 270 bookings → Now 300 seats at lower price
Day 6:  Book 1 seat at discounted fare → Saved $200+
```

---

### 📌 Scenario 3: Ride-Sharing Referral Fraud

**Attack:** Script automates registration → each fake account adds $10 to attacker's wallet.

```python
import requests
import string
import random

def create_fake_account(referral_code):
    fake_email = ''.join(random.choices(string.ascii_lowercase, k=10)) + "@tempmail.com"
    requests.post("https://api.rideshare.com/register", json={
        "email": fake_email,
        "password": "Test123!",
        "referral_code": referral_code
    })

# Create 10,000 fake accounts → $100,000 in referral credits
for _ in range(10000):
    create_fake_account("ATTACKER_REF_CODE")
```

---

## VAPT Testing Guide

### 🔍 Step-by-Step Testing Process

#### Step 1: Identify Sensitive Business Flows

```
Examine the application for:
□ E-commerce purchase flows
□ Account registration + referral programs
□ Booking/reservation systems
□ Voting/rating systems
□ Content posting (comments, reviews)
□ Coupon/promo code redemption
□ Free trial sign-ups
□ Gift card purchases
```

#### Step 2: Test Automation Resistance

```python
# Try to automate the flow and check for anti-bot measures
import requests
import time

results = []
for i in range(100):
    start = time.time()
    resp = requests.post("https://api.target.com/api/purchase",
                          json={"product_id": "PROMO_ITEM"},
                          headers={"Authorization": f"Bearer {token}"})
    elapsed = time.time() - start
    results.append({
        "attempt": i,
        "status": resp.status_code,
        "time": elapsed
    })

# Check patterns:
# - Does rate limiting kick in?
# - Are responses delayed (throttling)?
# - Does CAPTCHA appear?
# - Is the same device/IP blocked?
```

#### Step 3: Test Business Logic Limits

```
□ Can I buy unlimited quantities of limited items?
□ Can I create unlimited accounts from same device?
□ Can I apply unlimited coupons/referral codes?
□ Can I book/cancel repeatedly to manipulate availability?
□ Can I submit unlimited votes/reviews?
```

### 📋 Testing Checklist

| #   | Test Case                                 | Status |
| --- | ----------------------------------------- | ------ |
| 1   | Purchase limits on limited-edition items? | ☐      |
| 2   | Anti-bot measures on checkout?            | ☐      |
| 3   | Referral program abuse prevention?        | ☐      |
| 4   | CAPTCHA on high-value flows?              | ☐      |
| 5   | Device fingerprinting in place?           | ☐      |
| 6   | Disposable email blocking?                | ☐      |
| 7   | Behavioral analysis (timing, patterns)?   | ☐      |
| 8   | Account creation rate limits?             | ☐      |
| 9   | Booking/cancellation abuse prevention?    | ☐      |
| 10  | Proxy/VPN/Tor detection?                  | ☐      |

---

## Tools & Techniques

### 🛠️ Bot Detection Test

```bash
# Test with headless browser headers
curl -H "User-Agent: Mozilla/5.0 (HeadlessBrowser)" \
     https://api.target.com/api/purchase

# Test from Tor exit node
torify curl https://api.target.com/api/purchase

# Test without JavaScript execution (API-only)
curl -X POST https://api.target.com/api/purchase \
     -H "Content-Type: application/json" \
     -d '{"product_id": "limited_item"}'
```

---

## Prevention & Mitigation

### ✅ Two-Layer Defense

| Layer           | Strategy                                                     |
| --------------- | ------------------------------------------------------------ |
| **Business**    | Identify which flows are sensitive and what abuse looks like |
| **Engineering** | Implement technical controls to detect and prevent abuse     |

### 🏗️ Technical Controls

| Control                   | Description                                      |
| ------------------------- | ------------------------------------------------ |
| **Device Fingerprinting** | Block headless browsers and suspicious devices   |
| **CAPTCHA**               | Use reCAPTCHA or hCaptcha on sensitive flows     |
| **Human Detection**       | Analyze typing patterns, mouse movements, timing |
| **Behavioral Analysis**   | Flag "add to cart → purchase" in < 1 second      |
| **IP Reputation**         | Block Tor exit nodes, known proxy IPs            |
| **Purchase Limits**       | Max N units per customer per time period         |
| **Email Verification**    | Require verified email before high-value actions |
| **Device Limits**         | Max N accounts per device fingerprint            |

---

## Interview Q&A

### ❓ Q1: How is this different from a traditional security vulnerability?

**A:** Traditional vulnerabilities exploit **technical flaws** (SQL injection, XSS, broken auth). Business flow abuse exploits **business logic** at scale. Each individual request is technically valid – correct authentication, valid inputs, proper authorization. The harm comes from automating legitimate actions to an abusive degree. This requires understanding the **business context**, not just the code.

---

### ❓ Q2: Can rate limiting alone prevent business flow abuse?

**A:** **No.** Rate limiting helps but isn't sufficient because: (1) Attackers use multiple accounts/IPs to stay under limits. (2) The abuse might be low-frequency but sustained over time. (3) Per-request limits don't understand business context (10 purchases might be fine for clothes but not for PS5s). Prevention requires combining rate limiting with CAPTCHA, device fingerprinting, behavioral analysis, and business-specific rules.

---

### ❓ Q3: What is device fingerprinting?

**A:** Device fingerprinting identifies unique devices using browser/device attributes (screen resolution, installed fonts, GPU info, timezone, plugins). This helps detect when multiple accounts are being created from the same device. It's not foolproof (can be spoofed) but raises the cost for attackers significantly. Implementation: Use libraries like FingerprintJS.

---

### ❓ Q4: How do you detect bots vs legitimate users?

**A:** Look for non-human patterns:

1. **Speed:** Cart-to-checkout in < 1 second (impossible for humans)
2. **Consistency:** Exact same timing between actions
3. **Volume:** 100 purchases from same IP in 1 minute
4. **Behavior:** No mouse movements, no page scrolling
5. **Headers:** Missing browser-specific headers, headless browser indicators
6. **Device:** Same device fingerprint across multiple accounts

---

## Quick Reference Card

```
╔══════════════════════════════════════════════════════════╗
║  API6:2023 – Unrestricted Access to Business Flows       ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  WHAT:  Automated abuse of legitimate business flows     ║
║  WHERE: Purchase, registration, booking, voting          ║
║  HOW:   Bots automating valid actions at scale           ║
║  RISK:  Scalping, referral fraud, inventory hoarding     ║
║                                                          ║
║  FIX:   ✅ CAPTCHA on high-value flows                   ║
║         ✅ Device fingerprinting                          ║
║         ✅ Behavioral analysis                            ║
║         ✅ Purchase/action limits                         ║
║         ✅ Block Tor/proxy IPs                            ║
║         ✅ Email/phone verification                       ║
║                                                          ║
║  CWE:   CWE-799, CWE-770                               ║
╚══════════════════════════════════════════════════════════╝
```

---

## References

| Resource                                           | Link                                                                                                  |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| OWASP API6:2023                                    | https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/ |
| OWASP Automated Threats to Web Applications        | https://owasp.org/www-project-automated-threats-to-web-applications/                                  |
| CWE-799: Improper Control of Interaction Frequency | https://cwe.mitre.org/data/definitions/799.html                                                       |

---

> 📝 **Author's Note:** This is the most "business-aware" vulnerability in the Top 10. It can't be fixed with a code patch alone – it requires understanding your business flows and applying layered defenses. If your API powers a purchase flow, assume bots WILL try to abuse it!
