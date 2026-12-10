"use strict";

(function () {
  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function setCsrfToken(token) {
    if (!token) return;
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) {
      meta.setAttribute("content", token);
    }
  }

  function showStatus(kind, label, message) {
    var banner = document.getElementById("auth-status-banner");
    var labelEl = document.getElementById("auth-status-label");
    var msgEl = document.getElementById("auth-status-message");
    if (!banner || !labelEl || !msgEl) return;

    banner.className = "status-box " + kind;
    labelEl.textContent = label;
    msgEl.textContent = message;
    banner.hidden = false;
  }

  async function postJson(url, payload) {
    var response = await fetch(url, {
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
      data = await response.json();
    } catch (_err) {
      data = null;
    }

    if (!response.ok || !data || data.success !== true) {
      var errMsg =
        (data && data.error && data.error.message) ||
        "Request failed with status " + response.status + ".";
      var errCode = (data && data.error && data.error.code) || "REQUEST_FAILED";
      var err = new Error(errMsg);
      err.code = errCode;
      throw err;
    }

    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    return data;
  }

  var requestForm = document.getElementById("auth-request-form");
  if (requestForm) {
    requestForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var emailInput = document.getElementById("auth-email-input");
      var submitBtn = document.getElementById("request-link-btn");
      var email = emailInput ? emailInput.value.trim() : "";

      if (!email) {
        showStatus("is-error", "Email Required", "Please enter an email address.");
        return;
      }

      if (submitBtn) submitBtn.disabled = true;
      showStatus("is-info", "Processing", "Preparing verification challenge...");

      try {
        var data = await postJson("/api/auth/request-link", { email: email });
        var verifyEmail = document.getElementById("verify-email-input");
        if (verifyEmail && !verifyEmail.value.trim()) {
          verifyEmail.value = email;
        }
        var kind = data.delivery_mode === "dev_outbox" ? "is-warning" : "is-success";
        var label =
          data.delivery_mode === "dev_outbox"
            ? "Local Development Outbox"
            : "Verification Requested";
        showStatus(kind, label, data.message || "Check your inbox.");
      } catch (err) {
        showStatus(
          "is-error",
          err.code || "Request Failed",
          err.message || "Unable to send verification link."
        );
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  var codeForm = document.getElementById("auth-code-form");
  if (codeForm) {
    codeForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var emailInput = document.getElementById("verify-email-input");
      var codeInput = document.getElementById("verify-code-input");
      var verifyBtn = document.getElementById("verify-code-btn");

      var email = emailInput ? emailInput.value.trim() : "";
      var code = codeInput ? codeInput.value.trim() : "";
      if (!email || !code) {
        showStatus(
          "is-error",
          "Missing Input",
          "Enter both your email address and verification code."
        );
        return;
      }

      if (verifyBtn) verifyBtn.disabled = true;
      showStatus("is-info", "Verifying", "Validating one-time code...");

      try {
        await postJson("/api/auth/verify", { email: email, code: code });
        if (codeInput) codeInput.value = "";
        showStatus("is-success", "Signed In", "Email verified. Loading your session...");
        window.location.assign("/auth");
      } catch (err) {
        showStatus("is-error", "Verification Failed", err.message);
      } finally {
        if (verifyBtn) verifyBtn.disabled = false;
      }
    });
  }

  var linkConfirmForm = document.getElementById("auth-link-confirm-form");
  if (linkConfirmForm) {
    linkConfirmForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var btn = document.getElementById("confirm-link-btn");
      var token = linkConfirmForm.getAttribute("data-token") || "";
      if (btn) btn.disabled = true;
      showStatus("is-info", "Verifying", "Validating your verification link...");

      try {
        await postJson("/api/auth/verify", { token: token });
        showStatus("is-success", "Signed In", "Verification complete. Redirecting...");
        window.location.assign("/auth");
      } catch (err) {
        showStatus("is-error", "Verification Failed", err.message);
        if (btn) btn.disabled = false;
      }
    });
  }

  var rotateBtn = document.getElementById("rotate-session-btn");
  if (rotateBtn) {
    rotateBtn.addEventListener("click", async function () {
      rotateBtn.disabled = true;
      showStatus("is-info", "Rotating", "Issuing a fresh session token...");
      try {
        var data = await postJson("/api/auth/rotate-session", {});
        var rotEl = document.getElementById("session-rotated-at");
        var idleEl = document.getElementById("session-idle-at");
        if (rotEl && data.session) rotEl.textContent = data.session.last_rotated_at;
        if (idleEl && data.session) idleEl.textContent = data.session.idle_expires_at;
        showStatus(
          "is-success",
          "Session Rotated",
          "Your session token and CSRF secret were rotated server-side."
        );
      } catch (err) {
        showStatus("is-error", "Rotation Failed", err.message);
      } finally {
        rotateBtn.disabled = false;
      }
    });
  }

  var logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async function () {
      logoutBtn.disabled = true;
      showStatus("is-info", "Signing Out", "Revoking server-side session...");
      try {
        await postJson("/api/auth/logout", {});
        window.location.assign("/auth");
      } catch (err) {
        showStatus("is-error", "Sign Out Failed", err.message);
        logoutBtn.disabled = false;
      }
    });
  }
})();
