# Zero-Knowledge Conversion Summary

## UI preservation

- The user-provided `style.css` is preserved byte-for-byte.
- The existing HTML card layout, labels, controls, icons, result fields, QR container, status cards, and management activity layout are preserved.
- Templates only add the local cryptography script, a local QR script, and non-visual `robots` metadata.
- `static/app.js` retains the existing DOM IDs and interactions while replacing server-side plaintext handling with browser-side cryptography.

## Added

- `static/crypto.js` — AES-GCM, PBKDF2, HKDF, key confirmation, and password generation using Web Crypto.
- `static/qrcode.min.js` — locally served QR generation so third-party JavaScript cannot inspect secret pages.
- `frontend-tests/crypto.test.mjs` — browser-cryptography tests.
- `SECURITY.md` — threat model and operational requirements.

## Backend changes

- FastAPI accepts and returns encrypted envelopes only.
- Pydantic forbids plaintext, raw passwords, and decryption-key fields.
- Redis stores ciphertext and an Argon2id hash of the browser-derived verifier.
- Atomic Lua scripts enforce one-time consumption, password-attempt lockout, and rate limits.
- No Fernet master key or other server-side content-decryption key exists.
- Local Docker access remains `http://localhost:8001`; public deployment requires HTTPS.
