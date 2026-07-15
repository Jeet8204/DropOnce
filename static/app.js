"use strict";

// The existing UI is intentionally preserved. This file only changes the
// data flow: plaintext encryption and decryption now happen in the browser.
const ZK = globalThis.DropOnceCrypto;

// This one file drives all three pages. Each block checks "does the
// relevant element exist on this page?" before doing anything, so it's
// safe to load the same app.js everywhere.

// ────────────────────────────────────────────────────────────────
// Shared: inline icon set (stroke-based, currentColor) + small helpers
// ────────────────────────────────────────────────────────────────
const ICONS = {
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 20c-7 0-11-8-11-8a18.7 18.7 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>',
  spinner: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M12 2a10 10 0 0 1 10 10" /></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/></svg>',
  alertTriangle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  checkCircle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
  activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
  slashCircle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>',
};

function showToast(message) {
  let stack = document.querySelector(".toast-stack");
  if (!stack) {
    stack = document.createElement("div");
    stack.className = "toast-stack";
    document.body.appendChild(stack);
  }
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.innerHTML = `${ICONS.check}<span></span>`;
  toast.querySelector("span").textContent = message;
  stack.appendChild(toast);
  setTimeout(() => {
    toast.classList.add("leaving");
    setTimeout(() => toast.remove(), 200);
  }, 2200);
}

function requireBrowserCrypto() {
  if (!ZK) {
    throw new Error("The local encryption module did not load.");
  }
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    throw new Error(
      "Browser encryption is unavailable. Use localhost or deploy over HTTPS."
    );
  }
}

async function readApiError(response, fallback) {
  try {
    const body = await response.json();
    return body.detail || fallback;
  } catch (_error) {
    return fallback;
  }
}

// Keep the existing click-to-select behavior without inline JavaScript,
// allowing the page to retain a restrictive Content Security Policy.
document.querySelectorAll(".result-row input[readonly]").forEach((input) => {
  input.addEventListener("click", () => input.select());
});

// Wire up any copy buttons on the page.
document.querySelectorAll(".copy-btn").forEach((btn) => {
  btn.innerHTML = ICONS.copy;
  btn.addEventListener("click", async () => {
    const targetId = btn.dataset.copyTarget;
    const targetEl = document.getElementById(targetId);
    if (!targetEl || !targetEl.value) return;
    try {
      await navigator.clipboard.writeText(targetEl.value);
    } catch (_error) {
      targetEl.select();
      document.execCommand("copy");
    }
    btn.innerHTML = ICONS.check;
    btn.classList.add("copied");
    showToast("Copied to clipboard");
    setTimeout(() => {
      btn.innerHTML = ICONS.copy;
      btn.classList.remove("copied");
    }, 1500);
  });
});

// Wire up password visibility toggles.
document.querySelectorAll(".toggle-pw").forEach((btn) => {
  btn.innerHTML = ICONS.eye;
  btn.addEventListener("click", () => {
    const input = document.getElementById(btn.dataset.target);
    if (!input) return;
    const nowVisible = input.type === "password";
    input.type = nowVisible ? "text" : "password";
    btn.innerHTML = nowVisible ? ICONS.eyeOff : ICONS.eye;
  });
});

// ────────────────────────────────────────────────────────────────
// PAGE 1: create a secret (index.html)
// ────────────────────────────────────────────────────────────────
const createBtn = document.getElementById("create-btn");
if (createBtn) {
  createBtn.addEventListener("click", async () => {
    const contentInput = document.getElementById("content");
    const passwordInput = document.getElementById("password");
    const content = contentInput.value;
    let password = passwordInput.value;
    const ttl = parseInt(document.getElementById("ttl").value, 10);
    const requireSplitKey = document.getElementById("split-key").checked;
    const errorEl = document.getElementById("error");
    errorEl.textContent = "";

    if (!content.trim()) {
      errorEl.textContent = "Please enter something to share.";
      return;
    }

    createBtn.disabled = true;
    createBtn.innerHTML = `<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M12 2a10 10 0 0 1 10 10"/></svg><span>Creating...</span>`;

    let generatedPassword = null;

    try {
      requireBrowserCrypto();

      const passwordMode = requireSplitKey || password.length > 0;
      if (requireSplitKey && !password) {
        generatedPassword = ZK.generatePassword(16);
        password = generatedPassword;
      }

      if (passwordMode && password.length < 4) {
        throw new Error("Password must contain at least 4 characters.");
      }

      // The plaintext is encrypted locally before the request is created.
      const encrypted = passwordMode
        ? await ZK.encryptWithPassword(content, password)
        : await ZK.encryptWithFragmentKey(content);

      const res = await fetch("/api/secrets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...encrypted.envelope,
          ttl_seconds: ttl,
        }),
      });

      if (!res.ok) {
        throw new Error(await readApiError(res, "Something went wrong."));
      }

      const data = await res.json();
      let finalViewUrl = data.view_url;

      // URL fragments are not included in HTTP requests. In random-key mode,
      // the decryption key therefore stays entirely on the browser side.
      if (encrypted.fragmentKey) {
        const url = new URL(data.view_url, window.location.origin);
        url.hash = `k=${encrypted.fragmentKey}`;
        finalViewUrl = url.toString();
      }

      document.getElementById("result").style.display = "block";
      document.getElementById("view-url").value = finalViewUrl;
      document.getElementById("manage-url").value = data.manage_url;

      const splitKeyResult = document.getElementById("split-key-result");
      if (generatedPassword) {
        splitKeyResult.style.display = "block";
        document.getElementById("split-key-password").value = generatedPassword;
      } else {
        splitKeyResult.style.display = "none";
        document.getElementById("split-key-password").value = "";
      }

      // Keep the existing QR-code UI, but generate it with a locally served
      // library so no third-party JavaScript can inspect the page.
      const qrContainer = document.getElementById("qr-container");
      qrContainer.innerHTML = "";
      if (typeof globalThis.QRCode === "function") {
        new QRCode(qrContainer, {
          text: finalViewUrl,
          width: 160,
          height: 160,
        });
      }

      document.getElementById("result").scrollIntoView({
        behavior: "smooth",
        block: "nearest",
      });

      // Remove plaintext and password from the form after encryption.
      contentInput.value = "";
      passwordInput.value = "";
      password = "";
    } catch (error) {
      errorEl.textContent = error.message || "Something went wrong.";
    } finally {
      createBtn.disabled = false;
      createBtn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg><span class="btn-label">Create one-time link</span>`;
    }
  });
}

// ────────────────────────────────────────────────────────────────
// PAGE 2: view / unlock a secret (view_secret.html)
// ────────────────────────────────────────────────────────────────
const statusText = document.getElementById("status-text");
if (statusText) {
  const token = document.body.dataset.token;
  const passwordCard = document.getElementById("password-card");
  const secretCard = document.getElementById("secret-card");
  const statusCard = document.getElementById("status-card");
  const unlockBtn = document.getElementById("unlock-btn");
  const passwordError = document.getElementById("password-error");
  const attemptsNote = document.getElementById("attempts-note");
  const keyStorageName = `droponce:key:${token}`;

  let statusMetadata = null;

  function setStatus(message, kind = "loading") {
    statusCard.style.display = "block";
    statusText.textContent = message;
    const iconWrap = document.getElementById("status-icon-wrap");
    if (!iconWrap) return;
    if (kind === "gone") iconWrap.innerHTML = ICONS.slashCircle;
    else if (kind === "error") iconWrap.innerHTML = ICONS.alertTriangle;
    else iconWrap.innerHTML = `<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" style="width:16px;height:16px;color:var(--text-muted);"><path d="M12 2a10 10 0 0 1 10 10"/></svg>`;
  }

  function captureFragmentKey() {
    const params = new URLSearchParams(window.location.hash.slice(1));
    const fragmentKey = params.get("k");

    if (fragmentKey) {
      sessionStorage.setItem(keyStorageName, fragmentKey);
      // Remove the key from the address bar after capturing it. It remains
      // only in this browser tab's sessionStorage.
      history.replaceState(
        null,
        "",
        `${window.location.pathname}${window.location.search}`
      );
      return fragmentKey;
    }

    return sessionStorage.getItem(keyStorageName);
  }

  async function displayPlaintext(envelope, rawKey) {
    let plaintext;
    try {
      plaintext = await ZK.decryptEnvelope(envelope, rawKey);
    } catch (_error) {
      passwordCard.style.display = "none";
      secretCard.style.display = "none";
      setStatus(
        "Local decryption failed. The one-time encrypted payload was already consumed.",
        "error"
      );
      return;
    }

    statusCard.style.display = "none";
    passwordCard.style.display = "none";
    secretCard.style.display = "block";
    document.getElementById("secret-text").textContent = plaintext;

    let seconds = 60;
    const timerEl = document.getElementById("clear-timer");
    timerEl.textContent = `This will clear from your screen in ${seconds}s.`;

    const interval = setInterval(() => {
      seconds -= 1;
      timerEl.textContent = `This will clear from your screen in ${seconds}s.`;
      if (seconds <= 0) {
        clearInterval(interval);
        document.getElementById("secret-text").textContent = "";
        timerEl.textContent = "Cleared.";
        sessionStorage.removeItem(keyStorageName);
      }
    }, 1000);
  }

  async function consumeAndDecrypt(passwordVerifier, rawKey) {
    const res = await fetch(`/api/secrets/${token}/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        password_verifier: passwordVerifier || null,
      }),
    });

    if (!res.ok) {
      const detail = await readApiError(res, "Unable to open this secret.");
      if (res.status === 401) {
        passwordError.textContent = detail;
        const remaining = res.headers.get("X-Attempts-Remaining");
        attemptsNote.textContent = remaining
          ? `${remaining} attempt(s) remaining.`
          : "";
        return false;
      }

      passwordCard.style.display = "none";
      secretCard.style.display = "none";
      setStatus(detail, res.status === 404 ? "gone" : "error");
      return false;
    }

    const envelope = await res.json();
    await displayPlaintext(envelope, rawKey);
    return true;
  }

  async function openFragmentKeySecret() {
    const fragmentKey = captureFragmentKey();
    if (!fragmentKey) {
      setStatus(
        "The decryption key is missing. Open the complete original link.",
        "error"
      );
      return;
    }

    let rawKey;
    try {
      rawKey = ZK.fragmentKeyToBytes(fragmentKey);
      const confirmation = await ZK.computeKeyConfirmation(rawKey);
      if (
        !ZK.constantTimeEqualBase64Url(
          confirmation,
          statusMetadata.key_confirmation || ""
        )
      ) {
        throw new Error("The link contains the wrong decryption key.");
      }
    } catch (error) {
      setStatus(`${error.message} The secret was not consumed.`, "error");
      return;
    }

    setStatus("Retrieving the one-time secret...");
    await consumeAndDecrypt(null, rawKey);
  }

  async function checkStatus() {
    try {
      requireBrowserCrypto();
      const res = await fetch(`/api/secrets/${token}`);
      statusMetadata = await res.json();

      if (!statusMetadata.exists) {
        setStatus(
          "This secret is gone — it was already opened, expired, or the link is wrong.",
          "gone"
        );
        return;
      }

      if (
        statusMetadata.version !== ZK.VERSION ||
        statusMetadata.algorithm !== ZK.ALGORITHM
      ) {
        setStatus("This encrypted link uses an unsupported format.", "error");
        return;
      }

      if (statusMetadata.password_required) {
        statusCard.style.display = "none";
        passwordCard.style.display = "block";
      } else {
        await openFragmentKeySecret();
      }
    } catch (error) {
      setStatus(error.message || "Could not check this link.", "error");
    }
  }

  if (unlockBtn) {
    unlockBtn.addEventListener("click", async () => {
      const passwordInput = document.getElementById("password");
      const password = passwordInput.value;
      passwordError.textContent = "";
      attemptsNote.textContent = "";

      if (!password) {
        passwordError.textContent = "Enter the separately shared password.";
        return;
      }

      unlockBtn.disabled = true;
      unlockBtn.innerHTML = `<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M12 2a10 10 0 0 1 10 10"/></svg><span>Unlocking...</span>`;

      try {
        requireBrowserCrypto();
        const salt = ZK.base64UrlToBytes(statusMetadata.kdf_salt);
        const material = await ZK.derivePasswordMaterial(
          password,
          salt,
          statusMetadata.kdf_iterations
        );

        passwordInput.value = "";
        await consumeAndDecrypt(
          material.passwordVerifier,
          material.encryptionKeyBytes
        );
      } catch (error) {
        passwordError.textContent = error.message || "Could not unlock the secret.";
      } finally {
        unlockBtn.disabled = false;
        unlockBtn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>Reveal secret`;
      }
    });
  }

  document.getElementById("password")?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") unlockBtn?.click();
  });

  checkStatus();
}

// ────────────────────────────────────────────────────────────────
// PAGE 3: sender management page (manage.html)
// ────────────────────────────────────────────────────────────────
const manageStatus = document.getElementById("manage-status");
if (manageStatus) {
  const managementToken = document.body.dataset.managementToken;
  const destroyBtn = document.getElementById("destroy-btn");
  const manageDot = document.getElementById("manage-dot");

  function setDot(kind) {
    if (!manageDot) return;
    manageDot.className = `dot ${kind}`;
  }

  async function refreshStatus() {
    const res = await fetch(`/api/manage/${managementToken}`);
    const data = await res.json();

    if (data.status === "active") {
      manageStatus.textContent = `Still active. Expires in ~${Math.round(
        data.expires_in_seconds / 60
      )} minute(s).`;
      destroyBtn.style.display = "flex";
      setDot("success");
    } else if (data.status === "opened_or_expired") {
      manageStatus.textContent =
        "This secret has already been opened or has expired.";
      destroyBtn.style.display = "none";
      setDot("warn");
    } else {
      manageStatus.textContent = "This secret no longer exists.";
      destroyBtn.style.display = "none";
      setDot("muted");
    }
  }

  destroyBtn.addEventListener("click", async () => {
    destroyBtn.disabled = true;
    try {
      await fetch(`/api/manage/${managementToken}`, { method: "DELETE" });
      await refreshStatus();
      await loadEvents();
      showToast("Secret destroyed");
    } finally {
      destroyBtn.disabled = false;
    }
  });

  const EVENT_META = {
    OPEN_ATTEMPT: {
      label: "Someone attempted to open the link",
      icon: ICONS.eye,
      tone: "neutral",
    },
    PASSWORD_PROOF_MISSING: {
      label: "The protected link was opened without a password",
      icon: ICONS.key,
      tone: "warn",
    },
    WRONG_PASSWORD: {
      label: "A wrong password was entered",
      icon: ICONS.alertTriangle,
      tone: "warn",
    },
    LOCKED_TOO_MANY_ATTEMPTS: {
      label: "Too many password attempts — secret destroyed",
      icon: ICONS.lock,
      tone: "danger",
    },
    OPENED: {
      label: "Secret was successfully opened and revealed",
      icon: ICONS.checkCircle,
      tone: "success",
    },
    SECRET_NOT_FOUND: {
      label: "An attempt was made after the secret was gone",
      icon: ICONS.alertTriangle,
      tone: "neutral",
    },
    ALREADY_OPENED_BY_SOMEONE_ELSE: {
      label: "A simultaneous second open was blocked",
      icon: ICONS.alertTriangle,
      tone: "warn",
    },
    DESTROYED_BY_SENDER: {
      label: "You destroyed the secret early",
      icon: ICONS.trash,
      tone: "neutral",
    },
  };

  async function loadEvents() {
    const listEl = document.getElementById("events-list");
    try {
      const res = await fetch(`/api/manage/${managementToken}/events`);
      if (!res.ok) {
        listEl.innerHTML = `<div class="empty-state">No activity to show yet.</div>`;
        return;
      }
      const data = await res.json();
      if (!data.events.length) {
        listEl.innerHTML = `<div class="empty-state">No one has accessed this link yet.</div>`;
        return;
      }
      listEl.innerHTML = "";
      data.events.forEach((event) => {
        const meta = EVENT_META[event.event] || {
          label: event.event,
          icon: ICONS.activity,
          tone: "neutral",
        };
        const time = new Date(event.timestamp).toLocaleString();
        const row = document.createElement("div");
        row.className = "event-row";

        const icon = document.createElement("div");
        icon.className = `event-icon ${meta.tone}`;
        icon.innerHTML = meta.icon;

        const textWrap = document.createElement("div");
        const label = document.createElement("div");
        label.textContent = meta.label;
        const timeElement = document.createElement("div");
        timeElement.className = "event-time";
        timeElement.textContent = time;
        textWrap.append(label, timeElement);
        row.append(icon, textWrap);
        listEl.appendChild(row);
      });
    } catch (_error) {
      listEl.innerHTML = `<div class="empty-state">Could not load activity.</div>`;
    }
  }

  refreshStatus();
  loadEvents();
}
