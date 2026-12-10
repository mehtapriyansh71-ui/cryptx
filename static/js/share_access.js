"use strict";

(function () {
  if (window.location.search && window.location.pathname === "/share/access") {
    window.history.replaceState({}, document.title, "/share/access");
  }

  var banner = document.getElementById("share-access-banner");
  var bannerLabel = document.getElementById("share-access-label");
  var bannerMsg = document.getElementById("share-access-message");

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showStatus(kind, label, message) {
    if (!banner || !bannerLabel || !bannerMsg) return;
    banner.className = "status-box " + kind;
    bannerLabel.textContent = label;
    bannerMsg.textContent = message;
    banner.hidden = false;
  }

  async function postJson(url, payload) {
    var res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      credentials: "same-origin",
      body: JSON.stringify(payload || {}),
    });
    var data = null;
    try {
      data = await res.json();
    } catch (_e) {
      data = null;
    }
    if (!res.ok || !data || data.success !== true) {
      var err = new Error(
        (data && data.error && data.error.message) || "Request failed."
      );
      err.code = (data && data.error && data.error.code) || "ACCESS_ERROR";
      throw err;
    }
    return data;
  }

  document.querySelectorAll("[data-toggle-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-toggle-target"));
      if (!target) return;
      var show = target.type === "password";
      target.type = show ? "text" : "password";
      btn.textContent = show ? "Hide" : "Show";
    });
  });

  var signedInBtn = document.getElementById("verify-signed-in-btn");
  if (signedInBtn) {
    signedInBtn.addEventListener("click", async function () {
      signedInBtn.disabled = true;
      showStatus("is-info", "Verifying", "Binding recipient verification grant...");
      try {
        await postJson("/api/share/verify-account", {});
        window.location.assign("/share/access");
      } catch (err) {
        showStatus("is-error", err.code, err.message);
        signedInBtn.disabled = false;
      }
    });
  }

  var stagedBtn = document.getElementById("confirm-staged-token-btn");
  if (stagedBtn) {
    stagedBtn.addEventListener("click", async function () {
      stagedBtn.disabled = true;
      showStatus("is-info", "Verifying", "Confirming staged email verification link...");
      try {
        await postJson("/api/share/verify-email", {});
        window.location.assign("/share/access");
      } catch (err) {
        showStatus("is-error", err.code, err.message);
        stagedBtn.disabled = false;
      }
    });
  }

  var reqForm = document.getElementById("recipient-request-form");
  if (reqForm) {
    reqForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var emailEl = document.getElementById("recipient-email-input");
      var btn = document.getElementById("recipient-request-btn");
      var email = emailEl ? emailEl.value.trim() : "";
      if (!email) {
        showStatus("is-error", "Email Required", "Enter the invited email address.");
        return;
      }
      if (btn) btn.disabled = true;
      showStatus("is-info", "Requesting", "Sending recipient verification challenge...");
      try {
        var data = await postJson("/api/share/request-verification", { email: email });
        var confirmEl = document.getElementById("recipient-confirm-email");
        if (confirmEl && !confirmEl.value.trim()) confirmEl.value = email;
        showStatus("is-success", "Verification Sent", data.message);
      } catch (err) {
        showStatus("is-error", err.code, err.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  var codeForm = document.getElementById("recipient-code-form");
  if (codeForm) {
    codeForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var emailEl = document.getElementById("recipient-confirm-email");
      var codeEl = document.getElementById("recipient-code-input");
      var btn = document.getElementById("recipient-code-btn");
      var email = emailEl ? emailEl.value.trim() : "";
      var code = codeEl ? codeEl.value.trim() : "";
      if (!email || !code) {
        showStatus("is-error", "Input Required", "Enter both email and code.");
        return;
      }
      if (btn) btn.disabled = true;
      showStatus("is-info", "Verifying", "Validating recipient email code...");
      try {
        await postJson("/api/share/verify-email", { email: email, code: code });
        if (codeEl) codeEl.value = "";
        window.location.assign("/share/access");
      } catch (err) {
        showStatus("is-error", err.code, err.message);
        if (btn) btn.disabled = false;
      }
    });
  }

  var pwForm = document.getElementById("recipient-password-form");
  if (pwForm) {
    pwForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var pwEl = document.getElementById("share-unlock-password");
      var btn = document.getElementById("share-unlock-btn");
      var pw = pwEl ? pwEl.value : "";
      if (!pw) {
        showStatus("is-error", "Password Required", "Enter the original file password.");
        return;
      }
      if (btn) btn.disabled = true;
      showStatus("is-info", "Authenticating", "Deriving key and verifying AES-GCM tag...");
      try {
        var data = await postJson("/api/share/verify-password", { password: pw });
        var stateEl = document.getElementById("recipient-verify-state");
        if (stateEl) stateEl.textContent = "Email + File Password Verified";
        showStatus("is-success", "Password Verified", data.message);
      } catch (err) {
        showStatus("is-error", err.code, err.message);
      } finally {
        if (pwEl) {
          pwEl.value = "";
          pwEl.type = "password";
        }
        if (btn) btn.disabled = false;
      }
    });
  }
})();
