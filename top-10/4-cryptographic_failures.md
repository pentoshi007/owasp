# 🔑 A04:2025 — Cryptographic Failures

> **OWASP Top 10 Rank:** #4 (Down from #2 in 2021)
> **Key CWEs:** CWE-327 (Broken/Risky Crypto Algorithm), CWE-331 (Insufficient Entropy), CWE-338 (Weak PRNG), CWE-1241 (Predictable RNG)

---

## 📋 Table of Contents

1. [What Are Cryptographic Failures?](#-what-are-cryptographic-failures)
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

## 🧠 What Are Cryptographic Failures?

**Cryptographic Failures** occur when sensitive data is not adequately protected through encryption — either because encryption is missing entirely, implemented incorrectly, or uses weak/outdated algorithms. This was previously known as "Sensitive Data Exposure," but was renamed to focus on the **root cause** (cryptographic failures) rather than the **symptom** (data exposure).

### Simple Analogy

Imagine sending a love letter through the mail. You could:

- ❌ Send it on a **postcard** (no encryption — everyone can read it)
- ❌ Put it in an **envelope with a 1-digit lock code** (weak encryption — easily cracked)
- ❌ Use a **lock but leave the key taped to the envelope** (key management failure)
- ✅ Use a **sealed, tamper-evident envelope with a strong, private key** (proper encryption)

```
┌─────────────────────────────────────────────────────────────────┐
│               CRYPTOGRAPHIC FAILURES                            │
│                                                                 │
│  Data States:                                                   │
│                                                                 │
│  AT REST        │  IN TRANSIT       │  IN USE                   │
│  (Storage)      │  (Network)        │  (Memory)                 │
│  ────────────── │  ──────────────── │  ────────────────         │
│  DB encryption  │  TLS/SSL          │  Memory protection        │
│  File encryption│  HTTPS            │  Process isolation        │
│  Disk encryption│  VPN              │  Secure enclaves          │
│                 │                   │                            │
│  ⚠️ Each state needs appropriate cryptographic protection       │
└─────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Why It Matters

| Metric                 | Value                                                          |
| ---------------------- | -------------------------------------------------------------- |
| **OWASP Rank**         | #4                                                             |
| **Data Types at Risk** | Passwords, credit cards, health records, PII, business secrets |
| **Regulations**        | GDPR, PCI DSS, HIPAA, SOX require proper encryption            |
| **Impact**             | Mass data breaches, regulatory fines, identity theft           |

### Real-World Breaches Due to Cryptographic Failures

| Breach             | Year | Root Cause                                            |
| ------------------ | ---- | ----------------------------------------------------- |
| **Adobe**          | 2013 | 153M passwords stored with weak encryption (3DES ECB) |
| **Ashley Madison** | 2015 | Passwords hashed with bcrypt BUT also stored as MD5   |
| **Equifax**        | 2017 | Unencrypted SSNs for 147M people                      |
| **Marriott**       | 2018 | 5M unencrypted passport numbers exposed               |
| **Facebook**       | 2019 | Hundreds of millions of passwords stored in plaintext |

---

## 📚 Core Concepts Explained

### 1. Encryption vs Hashing vs Encoding

```
ENCODING (NOT security!) → Transforms data format
─────────────────────────────────────────────────────
Base64:  "Hello" → "SGVsbG8="
URL:     "Hello World" → "Hello%20World"
⚠️ ANYONE can decode — it's NOT encryption!

ENCRYPTION (Reversible with key) → Protects confidentiality
─────────────────────────────────────────────────────
Symmetric:  AES-256("Hello", key) → "x8f2k..." → AES-256-decrypt("x8f2k...", key) → "Hello"
Asymmetric: RSA(message, public_key) → ciphertext → RSA(ciphertext, private_key) → message

HASHING (One-way, irreversible) → Verifies integrity
─────────────────────────────────────────────────────
SHA-256("Hello") → "185f8db32271fe25f561a6fc938b2e26..."
SHA-256("Hello") → same hash every time (deterministic)
SHA-256("Hellp") → completely different hash (avalanche effect)
⚠️ Cannot reverse a hash to get the original input
```

### 2. Symmetric vs Asymmetric Encryption

```
SYMMETRIC ENCRYPTION (Same key for encrypt & decrypt)
─────────────────────────────────────────────────────

Alice ──[Secret Key]──► Encrypt("Hello") ──► "x8f2k..."
                                                  │
Bob   ──[Same Key]──► Decrypt("x8f2k...") ──► "Hello"

Algorithms: AES-256-GCM ✅, AES-256-CBC ⚠️, DES ❌, 3DES ❌
Speed: Fast (hardware accelerated)
Use case: Bulk data encryption

ASYMMETRIC ENCRYPTION (Different keys for encrypt & decrypt)
─────────────────────────────────────────────────────

Alice has: Public Key (shared) + Private Key (secret)

Bob ──[Alice's Public Key]──► Encrypt("Hello") ──► "y9g3l..."
                                                        │
Alice ──[Her Private Key]──► Decrypt("y9g3l...") ──► "Hello"

Algorithms: RSA-2048+ ✅, Ed25519 ✅, DSA ❌
Speed: Slower than symmetric
Use case: Key exchange, digital signatures, TLS handshake
```

### 3. Password Hashing

```
❌ TERRIBLE — Plaintext storage:
password = "MyPassword123"   ← Leaked directly!

❌ BAD — Simple hash:
MD5("MyPassword123") = "b5af2..."   ← Rainbow table attack!

❌ STILL BAD — Unsalted strong hash:
SHA-256("MyPassword123") = "a1b2c..."  ← Still vulnerable to rainbow tables!

✅ BETTER — Salted hash:
salt = random_bytes(16)  # "f8a3b2c1..."
SHA-256(salt + "MyPassword123") = "d4e5f..."  ← Unique per user

✅ BEST — Adaptive hash with salt + work factor:
Argon2id("MyPassword123", salt, memory=64MB, iterations=3) = "$argon2id$v=19$..."
    ↑ Deliberately SLOW — takes ~1 second to compute
    ↑ Uses lots of memory — GPU cracking is impractical

RECOMMENDED ALGORITHMS (ordered by preference):
1. Argon2id    ← Best choice (memory-hard, GPU-resistant)
2. scrypt      ← Good alternative (memory-hard)
3. bcrypt      ← Acceptable legacy (time-hard, 72-byte limit)
4. PBKDF2      ← Minimum acceptable (if bcrypt/argon2 unavailable)
```

### 4. TLS/SSL Protocols

```
PROTOCOL VERSION SECURITY:
─────────────────────────────────────────────────────
SSL 2.0    ❌  INSECURE (1995) — Broken, never use
SSL 3.0    ❌  INSECURE (1996) — POODLE attack
TLS 1.0    ❌  DEPRECATED (1999) — BEAST attack
TLS 1.1    ❌  DEPRECATED (2006) — Weak ciphers
TLS 1.2    ⚠️  ACCEPTABLE (2008) — Use with FS ciphers
TLS 1.3    ✅  RECOMMENDED (2018) — Best performance & security

KEY CONCEPTS:
─────────────────────────────────────────────────────
Forward Secrecy (FS/PFS):
  Even if the server's private key is compromised later,
  past communications remain encrypted.
  ✅ Use ECDHE or DHE key exchange

HSTS (HTTP Strict Transport Security):
  Tells browsers to ONLY use HTTPS for this domain.
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

### 5. AES Modes of Operation

```
ECB (Electronic Codebook) — ❌ NEVER USE
─────────────────────────────────────────────────────
Same plaintext block → Same ciphertext block
Reveals patterns in data (famous "ECB Penguin" example)

  Plaintext:  [Block1][Block1][Block2][Block1]
  Ciphertext: [AAAA] [AAAA] [BBBB] [AAAA]
              ↑ Pattern leaks! Same blocks → Same output

CBC (Cipher Block Chaining) — ⚠️ Avoid (Padding Oracle attacks)
─────────────────────────────────────────────────────
Each block XORed with previous ciphertext
Vulnerable to padding oracle attacks (POODLE, Lucky13)

GCM (Galois/Counter Mode) — ✅ RECOMMENDED
─────────────────────────────────────────────────────
Provides both encryption AND authentication (AEAD)
Fast, parallelizable, provides integrity verification
Always use AES-256-GCM for new implementations!
```

---

## 🔍 Common Vulnerability Types

### Type 1: Data Transmitted in Cleartext

```http
# ❌ HTTP — Everything visible to anyone on the network
POST http://example.com/login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=SuperSecret123
# ↑ Anyone with Wireshark on the same network can read this!

# ❌ Mixed content — HTTPS page loading HTTP resources
<script src="http://cdn.example.com/app.js"></script>
# ↑ This script can be intercepted and modified!

# ✅ HTTPS — All traffic encrypted
POST https://example.com/login HTTP/1.1
# ↑ Traffic is encrypted with TLS — cannot be read in transit
```

### Type 2: Weak Password Storage

```typescript
import crypto from "crypto";
import argon2 from "argon2";

// ❌ TERRIBLE: Plaintext
function storePasswordBad(password: string) {
  db.save(password); // Stored as "MyPassword123"
}

// ❌ BAD: Simple MD5 hash
function storePasswordMd5(password: string) {
  const hash = crypto.createHash("md5").update(password).digest("hex");
  db.save(hash); // Crackable with rainbow tables in seconds!
}

// ❌ BAD: SHA-256 without salt
function storePasswordSha256(password: string) {
  const hash = crypto.createHash("sha256").update(password).digest("hex");
  db.save(hash); // Still vulnerable to rainbow tables!
}

// ✅ CORRECT: Argon2id with salt
async function storePassword(password: string): Promise<void> {
  const hash = await argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 65536, // 64 MB
    timeCost: 3, // Number of iterations
    parallelism: 4, // Number of threads
  });
  db.save(hash); // Salt auto-generated
}

async function verifyPassword(
  password: string,
  storedHash: string,
): Promise<boolean> {
  return argon2.verify(storedHash, password);
}
```

### Type 3: Hardcoded or Leaked Crypto Keys

```typescript
// ❌ TERRIBLE: Hardcoded secret key
const SECRET_KEY = "my-super-secret-key-12345";
const JWT_SECRET = "password123";

// ❌ BAD: Key committed to Git
// In .env file that's committed:
// DATABASE_ENCRYPTION_KEY=aGVsbG8td29ybGQtMTIzNDU2

// ✅ CORRECT: Key from secure source
const SECRET = process.env.SECRET_KEY!; // From environment variable

// ✅ BEST: Key from cloud KMS
import { KMSClient, EncryptCommand } from "@aws-sdk/client-kms";
const kmsClient = new KMSClient({ region: "us-east-1" });
```

### Type 4: Deprecated Algorithms

```
❌ DEPRECATED — DO NOT USE:
─────────────────────────────────────────────────────
Hash:       MD5, SHA-1
Encryption: DES, 3DES, RC4, Blowfish
Protocol:   SSL 2.0/3.0, TLS 1.0/1.1
Key Exchange: Static RSA (no forward secrecy)
Mode:       ECB, CBC (when GCM is available)

✅ RECOMMENDED — USE THESE:
─────────────────────────────────────────────────────
Hash:       SHA-256, SHA-384, SHA-512, SHA-3
Password:   Argon2id, scrypt, bcrypt, PBKDF2-HMAC-SHA512
Encryption: AES-256-GCM, ChaCha20-Poly1305
Protocol:   TLS 1.3 (or TLS 1.2 with FS ciphers)
Key Exchange: ECDHE, X25519
Signing:    Ed25519, ECDSA P-256+, RSA-PSS 2048+
```

---

## 💣 Practical Attack Scenarios

### Scenario 1: Network Sniffing on HTTP

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Victim connects to public WiFi at coffee shop
2. Attacker runs Wireshark on same network
3. Victim logs into http://example.com (no HTTPS)
4. Attacker captures the login form submission:

   POST /login HTTP/1.1
   Host: example.com

   username=john@email.com&password=MyPassword123

5. Attacker now has victim's credentials! 🚨

TOOL: Wireshark / tcpdump / mitmproxy
$ sudo tcpdump -i wlan0 -A 'tcp port 80 and host example.com'
```

### Scenario 2: Cracking Weak Password Hashes

```
ATTACK FLOW:
─────────────────────────────────────────────────────
1. Attacker obtains password database (via SQL injection, breach, etc.)
2. Database contains MD5 hashes:

   user_id | username    | password_hash
   1       | admin       | 5f4dcc3b5aa765d61d8327deb882cf99
   2       | john        | e10adc3949ba59abbe56e057f20f883e

3. Attacker uses hashcat/john + rainbow tables:

   $ hashcat -m 0 hashes.txt rockyou.txt
   # Result in seconds:
   # 5f4dcc3b... → "password"
   # e10adc39... → "123456"

4. All passwords cracked in minutes! 🚨

COMPARISON — Time to crack a 10-char password:
─────────────────────────────────────────────────────
MD5:        < 1 second (rainbow table)
SHA-256:    < 1 second (rainbow table)
bcrypt:     ~2 hours (GPU)
Argon2id:   ~2 years (GPU-resistant, memory-hard)
```

### Scenario 3: SSL Stripping / Downgrade Attack

```
ATTACK FLOW (MITM — Man in the Middle):
─────────────────────────────────────────────────────
1. Victim types "example.com" (not "https://example.com")
2. Browser sends: http://example.com → redirect to HTTPS
3. Attacker intercepts the initial HTTP request:

   Victim ──[HTTP]──► Attacker ──[HTTPS]──► Server

   Victim sees HTTP (insecure connection to attacker)
   Server sees HTTPS (valid connection from attacker)

4. Attacker reads/modifies ALL traffic in plaintext 🚨

PREVENTION:
─────────────────────────────────────────────────────
HSTS header: Forces HTTPS on all subsequent visits
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload

HSTS Preload: Browser ships with HTTPS-only list
Submit to: https://hstspreload.org/
```

### Scenario 4: Padding Oracle Attack

```
ATTACK CONCEPT (CBC mode):
─────────────────────────────────────────────────────
1. Server uses AES-CBC encryption
2. Server returns different errors for:
   - Invalid padding: "Padding Error" (500)
   - Valid padding but invalid data: "Decryption Error" (400)

3. Attacker exploits the difference:
   - Sends modified ciphertext
   - Observes which error is returned
   - Uses this oracle to decrypt ANY ciphertext
   - ~128 requests per byte = full plaintext recovered!

FAMOUS EXAMPLE: POODLE attack on SSL 3.0 / TLS CBC

PREVENTION: Use AES-GCM (authenticated encryption)
   - GCM verifies integrity BEFORE decrypting
   - No padding oracle possible
```

---

## 🔬 How to Detect (VAPT Approach)

### Testing Methodology

```
PHASE 1: DATA CLASSIFICATION
─────────────────────────────────────────────────────
□ Identify all sensitive data (PII, financial, health, credentials)
□ Determine regulatory requirements (GDPR, PCI DSS, HIPAA)
□ Map data flow (where is data stored, transmitted, processed?)

PHASE 2: TRANSPORT LAYER TESTING
─────────────────────────────────────────────────────
□ Check TLS version (must be ≥ 1.2)
□ Check cipher suites (no weak ciphers)
□ Verify HSTS header present and correct
□ Check for mixed content (HTTP on HTTPS pages)
□ Test for SSL stripping vulnerability
□ Verify certificate validity and chain

PHASE 3: DATA AT REST TESTING
─────────────────────────────────────────────────────
□ Check password hashing algorithm
□ Look for hardcoded secrets in source code
□ Check database encryption
□ Verify encryption key management
□ Look for sensitive data in logs or caches

PHASE 4: CRYPTO IMPLEMENTATION
─────────────────────────────────────────────────────
□ Identify encryption algorithms used
□ Check for deprecated algorithms (MD5, SHA-1, DES, RC4)
□ Verify proper use of IVs/nonces
□ Check for ECB mode usage
□ Test randomness quality
□ Check for crypto key exposure
```

### TLS Testing Commands

```bash
# Test SSL/TLS configuration
$ testssl.sh https://target.com

# Quick check with OpenSSL
$ openssl s_client -connect target.com:443 -tls1_2
$ openssl s_client -connect target.com:443 -tls1_3

# Check cipher suites
$ nmap --script ssl-enum-ciphers -p 443 target.com

# Check certificate details
$ openssl s_client -connect target.com:443 \
  -servername target.com < /dev/null | \
  openssl x509 -noout -text

# Check for HSTS
$ curl -sI https://target.com | grep -i strict
```

---

## 🛡️ How to Prevent

### 1. Data Classification & Minimization

```
PRINCIPLE: Don't store what you don't need!
─────────────────────────────────────────────────────

BEFORE:
Database stores: Full credit card number, CVV, expiry, cardholder name

AFTER:
Database stores: Last 4 digits only (****-****-****-1234)
Payment processed by: PCI-compliant third party (Stripe, Square)

RULE: If you don't store it, attackers can't steal it.
```

### 2. Enforce TLS 1.2+ Everywhere

```nginx
# Nginx TLS configuration
server {
    listen 443 ssl http2;

    ssl_protocols TLSv1.2 TLSv1.3;  # Only modern protocols
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers on;

    # HSTS with preload
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

    # Redirect HTTP to HTTPS
    if ($scheme != "https") {
        return 301 https://$server_name$request_uri;
    }
}
```

### 3. Strong Password Hashing

```typescript
import argon2 from "argon2";

// ✅ Using Argon2id (RECOMMENDED)
async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 65536, // 64 MB
    timeCost: 3,
    parallelism: 4,
    hashLength: 32,
    saltLength: 16,
  });
}
// Result: $argon2id$v=19$m=65536,t=3,p=4$...

async function verifyPassword(
  storedHash: string,
  password: string,
): Promise<boolean> {
  try {
    const valid = await argon2.verify(storedHash, password);
    if (valid && argon2.needsRehash(storedHash)) {
      const newHash = await hashPassword(password);
      // Update stored hash in database
    }
    return valid;
  } catch {
    return false; // Invalid password
  }
}
```

### 4. Proper Key Management

```typescript
// ✅ Use environment variables for secrets
const SECRET_KEY = process.env.SECRET_KEY!;
const DB_ENCRYPTION_KEY = process.env.DB_ENCRYPTION_KEY!;

// ✅ Use cloud KMS for production
import { KMSClient, EncryptCommand, DecryptCommand } from "@aws-sdk/client-kms";
const kms = new KMSClient({ region: "us-east-1" });

// Encrypt data
const encryptResponse = await kms.send(
  new EncryptCommand({
    KeyId: "arn:aws:kms:us-east-1:1234567890:key/uuid",
    Plaintext: Buffer.from("sensitive data"),
  }),
);
const ciphertext = encryptResponse.CiphertextBlob;

// Decrypt data
const decryptResponse = await kms.send(
  new DecryptCommand({
    CiphertextBlob: ciphertext,
  }),
);
const plaintext = decryptResponse.Plaintext;
```

### 5. Use Authenticated Encryption (AEAD)

```typescript
import crypto from "crypto";

// ✅ AES-256-GCM (Authenticated Encryption)
const key = crypto.randomBytes(32); // 256-bit key

// Encrypt
const nonce = crypto.randomBytes(12); // MUST be unique per encryption!
const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
let ciphertext = cipher.update(plaintext, "utf8", "hex");
ciphertext += cipher.final("hex");
const authTag = cipher.getAuthTag(); // Integrity tag

// Decrypt (automatically verifies integrity!)
const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
decipher.setAuthTag(authTag);
let decrypted = decipher.update(ciphertext, "hex", "utf8");
decrypted += decipher.final("utf8");
// If tampered → "Unsupported state or unable to authenticate data" error
```

### Prevention Summary Checklist

```
✅ Classify data — know what's sensitive and what laws apply
✅ Don't store sensitive data you don't need
✅ Encrypt all data in transit (TLS 1.2+ with HSTS)
✅ Encrypt all sensitive data at rest
✅ Use strong, modern algorithms (AES-256-GCM, Argon2id)
✅ Never use MD5, SHA-1, DES, RC4, ECB mode
✅ Use proper key management (KMS/HSM, no hardcoded keys)
✅ Use authenticated encryption (AEAD) not just encryption
✅ Generate cryptographically secure random values
✅ Disable caching for responses with sensitive data
✅ Store passwords with Argon2id/scrypt/bcrypt
✅ Prepare for post-quantum cryptography (PQC)
```

---

## 🧪 Hands-On Lab Walkthroughs

### Lab 1: Cracking Password Hashes

```bash
# Create a file with MD5 hashes
$ echo "5f4dcc3b5aa765d61d8327deb882cf99" > hashes.txt
$ echo "e10adc3949ba59abbe56e057f20f883e" >> hashes.txt

# Crack with hashcat
$ hashcat -m 0 hashes.txt /usr/share/wordlists/rockyou.txt
# m=0 means MD5 mode
# Results almost instantly:
# 5f4dcc3b... → password
# e10adc39... → 123456

# Crack bcrypt hashes (MUCH slower)
$ hashcat -m 3200 bcrypt_hashes.txt rockyou.txt
# Takes hours/days depending on GPU
```

### Lab 2: SSL/TLS Testing with testssl.sh

```bash
# Install and run testssl.sh
$ git clone https://github.com/drwetter/testssl.sh.git
$ cd testssl.sh
$ ./testssl.sh https://target.com

# Key things to check in output:
# ✅ TLS 1.3 and 1.2 supported
# ❌ TLS 1.0/1.1 should NOT be supported
# ✅ Forward secrecy ciphers (ECDHE)
# ❌ No RC4, DES, 3DES, NULL ciphers
# ✅ HSTS header present
# ✅ Certificate valid and not expired
```

### Lab 3: PortSwigger Crypto Labs

```
LAB: Insecure TLS Configuration
URL: https://portswigger.net/web-security

1. Use Burp Suite to intercept HTTPS traffic
2. Identify weak cipher suites
3. Demonstrate downgrade attack potential
```

---

## 💬 Interview Q&A

### Q1: What is the difference between encryption and hashing?

**A:** Encryption is **reversible** — you can decrypt ciphertext back to plaintext using a key. It's used to protect data confidentiality. Hashing is **one-way** — you cannot recover the original input from a hash. It's used for integrity verification and password storage. Hashing the same input always produces the same output (deterministic).

### Q2: Why is MD5 considered insecure for password storage?

**A:** MD5 is insecure because: (1) It's extremely fast — attackers can compute billions of hashes per second with GPUs, (2) It has known collision vulnerabilities, (3) Rainbow tables exist for common passwords, (4) It doesn't use salt by default. Use Argon2id, scrypt, or bcrypt instead.

### Q3: What is the difference between symmetric and asymmetric encryption?

**A:** Symmetric uses the **same key** for encryption and decryption (e.g., AES-256) — it's fast and used for bulk data. Asymmetric uses a **key pair** (public + private) — the public key encrypts, private key decrypts (e.g., RSA, ECC). Asymmetric is slower but solves the key distribution problem. TLS uses asymmetric for key exchange, then switches to symmetric for data transfer.

### Q4: What is forward secrecy and why is it important?

**A:** Forward secrecy (or Perfect Forward Secrecy) ensures that even if a server's long-term private key is compromised in the future, past encrypted communications remain secure. It works by using ephemeral (temporary) keys for each session (ECDHE/DHE). Without FS, an attacker who captures encrypted traffic today could decrypt it all if they later obtain the server's private key.

### Q5: What is a padding oracle attack?

**A:** A padding oracle attack exploits the fact that a server returns different error messages for invalid padding vs. valid padding in CBC-mode encryption. By systematically modifying ciphertext and observing the server's response, an attacker can decrypt the entire message without knowing the key (~128 requests per byte). Prevention: use authenticated encryption (AES-GCM) which verifies integrity before decryption.

### Q6: How should passwords be stored securely?

**A:** Use adaptive hashing algorithms with salt: **Argon2id** (preferred), scrypt, bcrypt, or at minimum PBKDF2-HMAC-SHA-512. These are deliberately slow (time/memory-hard) to resist brute-force attacks. Never use MD5, SHA-1, or SHA-256 alone. Always use a unique random salt per password (most password hashing libraries handle this automatically).

### Q7: What is HSTS and why is it critical?

**A:** HTTP Strict Transport Security (HSTS) tells browsers to **only** connect via HTTPS for a specified period. It prevents SSL stripping attacks where an attacker downgrades HTTPS to HTTP. Without HSTS, a user typing "example.com" sends an initial HTTP request that an attacker can intercept. With HSTS + preloading, the browser never makes that initial HTTP request.

### Q8: What is post-quantum cryptography (PQC)?

**A:** PQC refers to cryptographic algorithms designed to be secure against quantum computers. Quantum computers could break RSA, ECC, and DH — the algorithms that secure most of the internet today. Organizations should start preparing now by inventorying their cryptographic usage, testing PQC algorithms (like CRYSTALS-Kyber/ML-KEM), and planning migration. ENISA recommends high-risk systems be PQC-ready by 2030.

---

## 🛠️ Tools & Resources

### Testing Tools

| Tool                    | Purpose                       | Type |
| ----------------------- | ----------------------------- | ---- |
| **testssl.sh**          | TLS/SSL configuration testing | CLI  |
| **SSLyze**              | SSL/TLS scanner               | CLI  |
| **hashcat**             | Password hash cracking        | CLI  |
| **John the Ripper**     | Password hash cracking        | CLI  |
| **CyberChef**           | Crypto operations & analysis  | Web  |
| **jwt.io**              | JWT decoding & verification   | Web  |
| **SSL Labs**            | Online SSL/TLS testing        | Web  |
| **Mozilla Observatory** | Web security headers check    | Web  |

### References

- [OWASP Cheat Sheet: Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Cheat Sheet: Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP ASVS: V11 Cryptography](https://github.com/OWASP/ASVS)
- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)
- [ENISA Post-Quantum Cryptography](https://www.enisa.europa.eu/topics/cryptography)

---

## 📌 Quick Reference Cheat Sheet

```
┌─────────────────────────────────────────────────────────────────┐
│          CRYPTOGRAPHIC FAILURES — QUICK REFERENCE               │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  WHAT TO USE:           │  WHAT TO AVOID:                       │
│  ─────────────────────  │  ───────────────────────────────────  │
│  AES-256-GCM            │  DES, 3DES, RC4, Blowfish             │
│  Argon2id (passwords)   │  MD5, SHA-1 (passwords)               │
│  TLS 1.3 / 1.2 (+FS)   │  SSL, TLS 1.0/1.1                     │
│  RSA-2048+ / Ed25519    │  RSA-1024, DSA                        │
│  ECDHE key exchange     │  Static RSA key exchange              │
│  KMS/HSM for keys       │  Hardcoded secrets                    │
│  CSPRNG for randomness  │  Math.random() / rand()               │
│                                                                 │
│  KEY PRINCIPLES:                                                │
│  ✅ Encrypt in transit (TLS 1.2+) AND at rest                  │
│  ✅ Use authenticated encryption (AEAD)                        │
│  ✅ Never store what you don't need                            │
│  ✅ Hash passwords with Argon2id/scrypt/bcrypt                 │
│  ✅ Enable HSTS with preload                                   │
│  ✅ Use proper key management (never hardcode)                 │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

> **Previous:** [← A03:2025 — Software Supply Chain Failures](./3-software_supply_chain_failures.md)
> **Next:** [A05:2025 — Injection →](./5-injection.md)
