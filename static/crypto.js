(() => {
  "use strict";

  const VERSION = 1;
  const ALGORITHM = "AES-256-GCM";
  const PASSWORD_KDF_ITERATIONS = 600000;
  const MAX_PLAINTEXT_BYTES = 20000;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });

  function requireWebCrypto() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
      throw new Error(
        "Web Crypto is unavailable. Use a modern browser on localhost or over HTTPS."
      );
    }
    return globalThis.crypto;
  }

  function bytesToBase64Url(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    let binary = "";
    const chunkSize = 0x8000;

    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      const chunk = bytes.subarray(offset, offset + chunkSize);
      binary += String.fromCharCode(...chunk);
    }

    return btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  }

  function base64UrlToBytes(value) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
      throw new Error("Invalid base64url value.");
    }

    const padded = value.replace(/-/g, "+").replace(/_/g, "/")
      + "=".repeat((4 - (value.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
  }

  function aadFor(mode, version = VERSION) {
    return encoder.encode(`DropOnce|${version}|${mode}`);
  }

  async function importAesKey(rawKey, usages) {
    if (!(rawKey instanceof Uint8Array) || rawKey.length !== 32) {
      throw new Error("The encryption key must be exactly 256 bits.");
    }

    return requireWebCrypto().subtle.importKey(
      "raw",
      rawKey,
      { name: "AES-GCM" },
      false,
      usages
    );
  }

  async function hkdfExpand(masterBytes, infoText) {
    const subtle = requireWebCrypto().subtle;
    const hkdfKey = await subtle.importKey(
      "raw",
      masterBytes,
      "HKDF",
      false,
      ["deriveBits"]
    );

    const bits = await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: encoder.encode(infoText),
      },
      hkdfKey,
      256
    );

    return new Uint8Array(bits);
  }

  async function derivePasswordMaterial(password, saltBytes, iterations) {
    if (typeof password !== "string" || password.length < 4) {
      throw new Error("Password must contain at least 4 characters.");
    }
    if (!(saltBytes instanceof Uint8Array) || saltBytes.length < 16) {
      throw new Error("Invalid password KDF salt.");
    }
    if (!Number.isInteger(iterations) || iterations < 100000) {
      throw new Error("Invalid password KDF iteration count.");
    }

    const subtle = requireWebCrypto().subtle;
    const passwordInput = await subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const masterBits = await subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: saltBytes,
        iterations,
      },
      passwordInput,
      256
    );

    const masterBytes = new Uint8Array(masterBits);
    const encryptionKeyBytes = await hkdfExpand(
      masterBytes,
      "DropOnce encryption key v1"
    );
    const verifierBytes = await hkdfExpand(
      masterBytes,
      "DropOnce authentication verifier v1"
    );

    // Best-effort cleanup of the intermediate byte array.
    masterBytes.fill(0);

    return {
      encryptionKeyBytes,
      passwordVerifier: bytesToBase64Url(verifierBytes),
    };
  }

  async function computeKeyConfirmation(rawKey) {
    const subtle = requireWebCrypto().subtle;
    const hmacKey = await subtle.importKey(
      "raw",
      rawKey,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const signature = await subtle.sign(
      "HMAC",
      hmacKey,
      encoder.encode("DropOnce key confirmation v1")
    );
    return bytesToBase64Url(signature);
  }

  async function encryptBytes(plaintextBytes, rawKey, mode) {
    if (plaintextBytes.length === 0) {
      throw new Error("The secret cannot be empty.");
    }
    if (plaintextBytes.length > MAX_PLAINTEXT_BYTES) {
      throw new Error(
        `The secret is too large. Maximum size is ${MAX_PLAINTEXT_BYTES} UTF-8 bytes.`
      );
    }

    const cryptoApi = requireWebCrypto();
    const iv = cryptoApi.getRandomValues(new Uint8Array(12));
    const aesKey = await importAesKey(rawKey, ["encrypt"]);
    const encrypted = await cryptoApi.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aadFor(mode),
        tagLength: 128,
      },
      aesKey,
      plaintextBytes
    );

    return {
      version: VERSION,
      algorithm: ALGORITHM,
      encryption_mode: mode,
      ciphertext: bytesToBase64Url(encrypted),
      iv: bytesToBase64Url(iv),
    };
  }

  async function encryptWithFragmentKey(plaintext) {
    const cryptoApi = requireWebCrypto();
    const rawKey = cryptoApi.getRandomValues(new Uint8Array(32));
    const envelope = await encryptBytes(encoder.encode(plaintext), rawKey, "fragment_key");

    return {
      envelope: {
        ...envelope,
        key_confirmation: await computeKeyConfirmation(rawKey),
        kdf_salt: null,
        kdf_iterations: null,
        password_verifier: null,
      },
      fragmentKey: bytesToBase64Url(rawKey),
    };
  }

  async function encryptWithPassword(plaintext, password) {
    const cryptoApi = requireWebCrypto();
    const salt = cryptoApi.getRandomValues(new Uint8Array(16));
    const material = await derivePasswordMaterial(
      password,
      salt,
      PASSWORD_KDF_ITERATIONS
    );
    const envelope = await encryptBytes(
      encoder.encode(plaintext),
      material.encryptionKeyBytes,
      "password"
    );

    return {
      envelope: {
        ...envelope,
        key_confirmation: null,
        kdf_salt: bytesToBase64Url(salt),
        kdf_iterations: PASSWORD_KDF_ITERATIONS,
        password_verifier: material.passwordVerifier,
      },
    };
  }

  async function decryptEnvelope(envelope, rawKey) {
    if (
      !envelope
      || envelope.version !== VERSION
      || envelope.algorithm !== ALGORITHM
      || !["fragment_key", "password"].includes(envelope.encryption_mode)
    ) {
      throw new Error("Unsupported encrypted envelope.");
    }

    const aesKey = await importAesKey(rawKey, ["decrypt"]);
    const plaintext = await requireWebCrypto().subtle.decrypt(
      {
        name: "AES-GCM",
        iv: base64UrlToBytes(envelope.iv),
        additionalData: aadFor(envelope.encryption_mode, envelope.version),
        tagLength: 128,
      },
      aesKey,
      base64UrlToBytes(envelope.ciphertext)
    );

    return decoder.decode(plaintext);
  }

  function constantTimeEqualBase64Url(left, right) {
    try {
      const leftBytes = base64UrlToBytes(left);
      const rightBytes = base64UrlToBytes(right);
      const maxLength = Math.max(leftBytes.length, rightBytes.length);
      let difference = leftBytes.length ^ rightBytes.length;

      for (let index = 0; index < maxLength; index += 1) {
        difference |= (leftBytes[index] || 0) ^ (rightBytes[index] || 0);
      }

      return difference === 0;
    } catch (_error) {
      return false;
    }
  }

  function generatePassword(length = 16) {
    const cryptoApi = requireWebCrypto();
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const output = [];
    const rejectionLimit = 256 - (256 % alphabet.length);

    while (output.length < length) {
      const random = cryptoApi.getRandomValues(new Uint8Array(length));
      for (const value of random) {
        if (value < rejectionLimit) {
          output.push(alphabet[value % alphabet.length]);
          if (output.length === length) break;
        }
      }
    }

    return output.join("");
  }

  function fragmentKeyToBytes(fragmentKey) {
    const keyBytes = base64UrlToBytes(fragmentKey);
    if (keyBytes.length !== 32) {
      throw new Error("The link contains an invalid encryption key.");
    }
    return keyBytes;
  }

  globalThis.DropOnceCrypto = Object.freeze({
    VERSION,
    ALGORITHM,
    PASSWORD_KDF_ITERATIONS,
    MAX_PLAINTEXT_BYTES,
    bytesToBase64Url,
    base64UrlToBytes,
    derivePasswordMaterial,
    computeKeyConfirmation,
    encryptWithFragmentKey,
    encryptWithPassword,
    decryptEnvelope,
    constantTimeEqualBase64Url,
    generatePassword,
    fragmentKeyToBytes,
  });
})();
