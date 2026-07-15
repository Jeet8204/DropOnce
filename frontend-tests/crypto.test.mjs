import assert from "node:assert/strict";
import test from "node:test";

await import("../static/crypto.js");
const ZK = globalThis.DropOnceCrypto;


test("fragment-key mode encrypts and decrypts without plaintext in envelope", async () => {
  const plaintext = "zero knowledge fragment secret";
  const encrypted = await ZK.encryptWithFragmentKey(plaintext);

  assert.equal(encrypted.envelope.encryption_mode, "fragment_key");
  assert.equal(JSON.stringify(encrypted.envelope).includes(plaintext), false);

  const rawKey = ZK.fragmentKeyToBytes(encrypted.fragmentKey);
  const confirmation = await ZK.computeKeyConfirmation(rawKey);
  assert.equal(confirmation, encrypted.envelope.key_confirmation);

  const decrypted = await ZK.decryptEnvelope(encrypted.envelope, rawKey);
  assert.equal(decrypted, plaintext);
});


test("password mode derives separate verifier and encryption key", async () => {
  const plaintext = "zero knowledge password secret";
  const password = "correct horse battery staple";
  const encrypted = await ZK.encryptWithPassword(plaintext, password);

  assert.equal(encrypted.envelope.encryption_mode, "password");
  assert.equal(JSON.stringify(encrypted.envelope).includes(plaintext), false);
  assert.equal(JSON.stringify(encrypted.envelope).includes(password), false);

  const material = await ZK.derivePasswordMaterial(
    password,
    ZK.base64UrlToBytes(encrypted.envelope.kdf_salt),
    encrypted.envelope.kdf_iterations
  );

  assert.equal(material.passwordVerifier, encrypted.envelope.password_verifier);
  const decrypted = await ZK.decryptEnvelope(
    encrypted.envelope,
    material.encryptionKeyBytes
  );
  assert.equal(decrypted, plaintext);
});


test("wrong password cannot decrypt AES-GCM envelope", async () => {
  const encrypted = await ZK.encryptWithPassword("do not reveal", "right-password");
  const wrongMaterial = await ZK.derivePasswordMaterial(
    "wrong-password",
    ZK.base64UrlToBytes(encrypted.envelope.kdf_salt),
    encrypted.envelope.kdf_iterations
  );

  await assert.rejects(
    ZK.decryptEnvelope(encrypted.envelope, wrongMaterial.encryptionKeyBytes)
  );
});
