# DropOnce — Zero-Knowledge One-Time Secret Sharing

DropOnce is a FastAPI + Redis application for sharing a secret that can be opened exactly once. Secret content is encrypted and decrypted entirely in the browser with the Web Crypto API. The backend stores only an opaque AES-256-GCM envelope and cannot decrypt it.

## Security model

### Fragment-key mode

1. The browser generates a random 256-bit AES key.
2. The browser encrypts the plaintext with AES-256-GCM.
3. The ciphertext is sent to FastAPI and stored in Redis.
4. The key is appended to the URL fragment: `#k=...`.
5. URL fragments are not included in HTTP requests, so FastAPI never receives the key.
6. Before consuming the ciphertext, the browser verifies a key-confirmation HMAC so an incomplete or damaged link does not destroy the secret.

### Password / split-key mode

1. The browser derives a 256-bit master value from the password using PBKDF2-HMAC-SHA-256 with 600,000 iterations and a random salt.
2. HKDF domain separation derives two independent 256-bit values:
   - the AES-256-GCM encryption key;
   - an authentication verifier.
3. The password and AES key never leave the browser.
4. The backend receives the verifier and stores only its Argon2id hash.
5. On unlock, the browser derives the same verifier. The backend verifies it, atomically consumes the ciphertext, and returns only the encrypted envelope.
6. The browser decrypts locally.

When split-key mode is enabled and the password field is blank, the browser generates the password locally and displays it once. Share it through a different channel from the link.

## Important threat-model boundary

This design protects stored secrets from the backend, Redis dumps, logs, and a stolen server-side database. It also means there is no server master key to leak.

Like every browser-delivered zero-knowledge web application, it cannot protect against a server that is already malicious and deliberately serves modified JavaScript designed to steal future plaintext or keys. Production deployments should use HTTPS, strict change control, reviewed releases, and optionally published/subresource-pinned static assets.

## Features

- Browser-side AES-256-GCM authenticated encryption
- Random fragment keys that are never sent to FastAPI
- Password-derived keys with PBKDF2 + HKDF domain separation
- Argon2id hashing of client-derived unlock verifiers
- Atomic Redis Lua consumption: only one concurrent reader wins
- Atomic failed-attempt lockout and destructive brute-force protection
- Atomic Redis Lua fixed-window rate limiting
- Redis TTL-based expiration
- Sender management and canary access-event feed
- Structured JSON request logging with hashed client addresses
- Prometheus-compatible `/metrics`
- Security headers and a restrictive Content Security Policy
- Python integration tests and Node Web Crypto tests in GitHub Actions
- Docker Compose local environment on `http://localhost:8001`

## Project structure

```text
backend/
├── app/
│   ├── main.py
│   ├── models.py
│   ├── crypto.py
│   ├── lua_scripts.py
│   ├── rate_limit.py
│   ├── redis_client.py
│   ├── canary.py
│   ├── audit.py
│   ├── logging_config.py
│   └── metrics.py
├── tests/
└── requirements.txt

static/
├── crypto.js
├── qrcode.min.js
├── app.js
└── style.css

templates/
├── index.html
├── view_secret.html
└── manage.html

frontend-tests/
└── crypto.test.mjs
```

## UI preservation

The supplied `index.html`, `view_secret.html`, `manage.html`, and `style.css` design is preserved. The only template-level changes are non-visual security additions required for local browser cryptography and the locally served QR generator; the original inline click-to-select handlers were moved into `app.js` so the restrictive Content Security Policy can remain enabled. Existing element IDs, cards, fields, buttons, colors, spacing, and responsive styles remain unchanged.

The QR implementation is served from `/static/qrcode.min.js`; no third-party JavaScript executes on pages that handle secrets. The original Google Fonts CSS import remains so the visual appearance stays the same.

## Run locally

```powershell
docker compose down --remove-orphans
docker compose up --build
```

Open:

```text
http://localhost:8001
```

Health check:

```text
http://localhost:8001/health
```

Metrics:

```text
http://localhost:8001/metrics
```

Localhost is treated as a secure context by modern browsers, so Web Crypto works over local HTTP. A public deployment must use HTTPS; managed platforms commonly provide HTTPS termination automatically.

## Run tests

Start a Redis instance on port 6379, then:

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest tests -v
cd ..
node --test frontend-tests/crypto.test.mjs
```

## Deployment

The container listens internally on port `8000`. For a managed deployment, configure the platform to route public HTTPS traffic to container port `8000`, and set:

```env
PUBLIC_BASE_URL=https://your-domain.example
REDIS_URL=your-managed-redis-url
```

Do not expose Redis publicly.

## Zero-knowledge evidence in the code

- `CreateSecretRequest` forbids unknown fields, including plaintext `content`, passwords, and decryption keys.
- `crypto.py` contains only Argon2id verifier hashing; there is no server encryption or decryption function.
- No `MASTER_KEY` environment variable exists.
- `/api/secrets/{token}/unlock` returns ciphertext and IV, never plaintext.
- Backend tests inspect Redis and verify that the raw verifier is not stored.
- Frontend tests prove successful browser encryption/decryption and failure with the wrong password.
