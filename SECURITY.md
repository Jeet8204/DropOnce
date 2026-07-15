# Security Notes

## What the server can see

- opaque AES-GCM ciphertext and IV;
- public KDF metadata such as salt and iteration count;
- an Argon2id hash of a client-derived authentication verifier in password mode;
- secret lifecycle metadata, access attempts, and timestamps.

## What the server cannot see in the intended design

- plaintext secret content;
- the random fragment encryption key;
- the user's password;
- the password-derived AES key.

## Cryptographic construction

- Content encryption: AES-256-GCM with a random 96-bit IV and a 128-bit authentication tag.
- Password KDF: PBKDF2-HMAC-SHA-256, 600,000 iterations, random 128-bit salt.
- Domain separation: HKDF-SHA-256 derives separate encryption and authentication values.
- Server verifier storage: Argon2id.
- Fragment key check: HMAC-SHA-256 over a fixed domain string, used only to detect a bad key before one-time consumption.

## Operational requirements

- Use HTTPS for every non-local deployment.
- Keep Redis on a private network.
- Do not log request bodies.
- Review changes to `static/crypto.js` and `static/app.js` carefully.
- Protect the deployment pipeline and repository because modified browser JavaScript could steal newly entered secrets.
- Treat management links as bearer credentials.

## UI dependency note

The original visual design is preserved, including its Google Fonts CSS import. The application sends no secret content to Google Fonts, and the response policy uses `Referrer-Policy: no-referrer`; however, the font provider can still observe the visitor's network address. For a deployment that must avoid all third-party network requests, replace the import with self-hosted fonts or the existing system-font fallbacks. The QR generator is served locally and no third-party JavaScript runs on secret pages.
