<div align="center">

# 🔐 DropOnce

### Zero-Knowledge One-Time Secret Sharing

*Share a secret that self-destructs after one read — encrypted and decrypted entirely in the browser. The server never sees the plaintext, and it never can.*

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Redis](https://img.shields.io/badge/Redis-DC382D?style=for-the-badge&logo=redis&logoColor=white)](https://redis.io/)
[![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![Web Crypto API](https://img.shields.io/badge/Web%20Crypto%20API-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)

[![Prometheus](https://img.shields.io/badge/Prometheus-E6522C?style=flat-square&logo=prometheus&logoColor=white)](https://prometheus.io/)
[![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/features/actions)
[![Argon2](https://img.shields.io/badge/Argon2id-Password%20Hashing-black?style=flat-square)](https://en.wikipedia.org/wiki/Argon2)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
![Build](https://img.shields.io/badge/tests-passing-brightgreen?style=flat-square)

</div>

---

## 💡 Why DropOnce

Sharing passwords, API keys, or credentials over Slack or email leaves them sitting in plaintext forever, in a database someone else controls. DropOnce encrypts the secret **in your browser before it ever leaves your device**, stores only an opaque ciphertext blob, and destroys it the instant it's read. Even a full compromise of the server or the Redis store reveals nothing.

Two sharing modes cover two real-world habits:

| Mode | How the key travels | Best for |
|---|---|---|
| 🔗 **Fragment-key** | Lives in the URL's `#fragment`, which browsers never send to any server | Quick one-link shares |
| 🔑 **Password / split-key** | Derived from a password known only to sender and recipient | Sharing over a channel you don't fully trust |

---

## 🧠 Security Model

### 🔗 Fragment-Key Mode

```mermaid
sequenceDiagram
    participant Browser
    participant FastAPI
    participant Redis

    Browser->>Browser: Generate random 256-bit AES key
    Browser->>Browser: Encrypt plaintext (AES-256-GCM)
    Browser->>FastAPI: Send ciphertext only
    FastAPI->>Redis: Store ciphertext
    Note over Browser: Key appended to URL as #k=...
    Note over Browser,FastAPI: Fragment never sent in HTTP requests
    Browser->>Browser: Verify key-confirmation HMAC before consuming
```

Because URL fragments never leave the browser, **FastAPI physically never receives the key** — not by policy, but by how HTTP works. A key-confirmation HMAC check guards against a broken or truncated link destroying the secret on a failed open.

### 🔑 Password / Split-Key Mode

```mermaid
sequenceDiagram
    participant Browser
    participant FastAPI
    participant Redis

    Browser->>Browser: PBKDF2-HMAC-SHA256 (600k iters) → master value
    Browser->>Browser: HKDF split → AES key + auth verifier
    Browser->>FastAPI: Send verifier (never the password or AES key)
    FastAPI->>FastAPI: Store Argon2id hash of verifier
    Note over Browser,FastAPI: --- later, on unlock ---
    Browser->>FastAPI: Re-derive & send verifier
    FastAPI->>Redis: Atomically consume ciphertext
    FastAPI->>Browser: Return encrypted envelope + IV only
    Browser->>Browser: Decrypt locally
```

If the password field is left blank, the browser generates one locally and shows it once — share it over a **different channel** than the link itself.

> ⚠️ **Threat-model boundary:** This protects secrets from the backend, Redis dumps, logs, and a stolen database — and means there's no server master key to leak. Like any browser-delivered zero-knowledge app, it **cannot** protect against a server that is already malicious and serving tampered JavaScript. Production deployments should pair this with HTTPS, strict change control, reviewed releases, and optionally pinned static assets.

---

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

**Cryptography**
- 🔒 Browser-side AES-256-GCM authenticated encryption
- 🔗 Random fragment keys, never sent to the server
- 🔑 Password-derived keys via PBKDF2 + HKDF domain separation
- 🧂 Argon2id hashing of client-derived unlock verifiers

</td>
<td width="50%" valign="top">

**Reliability & Abuse Protection**
- ⚛️ Atomic Redis Lua consumption — one reader wins, ever
- 🚫 Atomic failed-attempt lockout & brute-force protection
- 🪟 Atomic Redis Lua fixed-window rate limiting
- ⏳ Redis TTL-based automatic expiration

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Operations**
- 📊 Prometheus-compatible `/metrics`
- 🪵 Structured JSON logging with hashed client addresses
- 🕵️ Sender management & canary access-event feed
- 🛡️ Security headers + restrictive Content Security Policy

</td>
<td width="50%" valign="top">

**Quality**
- ✅ Python integration tests (pytest)
- ✅ Node Web Crypto tests
- 🔁 CI on every push via GitHub Actions
- 🐳 One-command Docker Compose environment

</td>
</tr>
</table>

---

## 🗂️ Project Structure

```text
backend/
├── app/
│   ├── main.py            # FastAPI routes
│   ├── models.py          # Request/response schemas (reject unknown fields)
│   ├── crypto.py          # Argon2id verifier hashing only — no decryption logic
│   ├── lua_scripts.py     # Atomic Redis consumption, rate limiting, lockout
│   ├── rate_limit.py
│   ├── redis_client.py
│   ├── canary.py
│   ├── audit.py
│   ├── logging_config.py
│   └── metrics.py
├── tests/
└── requirements.txt

static/
├── crypto.js              # Web Crypto: AES-GCM, PBKDF2, HKDF
├── qrcode.min.js          # Self-hosted — no third-party JS on secret pages
├── app.js
└── style.css

templates/
├── index.html
├── view_secret.html
└── manage.html

frontend-tests/
└── crypto.test.mjs
```

---

## 🚀 Quick Start

```powershell
docker compose down --remove-orphans
docker compose up --build
```

| Endpoint | URL |
|---|---|
| 🌐 App | `http://localhost:8001` |
| ❤️ Health | `http://localhost:8001/health` |
| 📊 Metrics | `http://localhost:8001/metrics` |

> Localhost counts as a secure context in modern browsers, so Web Crypto works over plain HTTP locally. **Public deployments must use HTTPS.**

---

## 🧪 Running Tests

```powershell
# Start Redis on port 6379 first, then:
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest tests -v
cd ..
node --test frontend-tests/crypto.test.mjs
```

---

## ☁️ Deployment

The container listens internally on port `8000`. Point your platform's HTTPS ingress at it and set:

```env
PUBLIC_BASE_URL=https://your-domain.example
REDIS_URL=your-managed-redis-url
```

> 🚫 Never expose Redis publicly.

---

## 🔍 Zero-Knowledge, Verifiable in Code

Don't just take the README's word for it:

- `CreateSecretRequest` **forbids unknown fields** — plaintext `content`, passwords, and decryption keys can't even be submitted.
- `crypto.py` contains **only** Argon2id verifier hashing — there is no server-side encryption or decryption function anywhere in the codebase.
- No `MASTER_KEY` environment variable exists, anywhere.
- `/api/secrets/{token}/unlock` returns **ciphertext and IV only** — never plaintext.
- Backend tests directly inspect Redis to confirm the raw verifier is never stored.
- Frontend tests prove successful browser-side encryption/decryption, and correct failure on a wrong password.

---

## 🎨 UI Preservation

The original `index.html`, `view_secret.html`, `manage.html`, and `style.css` design is untouched. The only template-level changes are non-visual: security additions required for local browser cryptography and the self-hosted QR generator. Inline click-to-select handlers were moved into `app.js` so the restrictive CSP can stay enabled with no exceptions. All element IDs, cards, fields, buttons, colors, spacing, and responsive styles remain exactly as designed.

The QR code implementation is served from `/static/qrcode.min.js` — **no third-party JavaScript executes on any page that handles a secret.**

---

<div align="center">

Built with a "the server should be boring" philosophy — the most interesting thing it can tell an attacker is nothing.

</div>
