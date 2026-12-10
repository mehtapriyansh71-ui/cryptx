"use strict";

(function () {
  if (window.location.search && window.location.pathname === "/share/access") {
    window.history.replaceState({}, document.title, "/share/access");
  }

  var viewer = window.CryptXShareViewer;
  var banner = document.getElementById("share-access-banner");
  var bannerLabel = document.getElementById("share-access-label");
  var bannerMsg = document.getElementById("share-access-message");

  function getCsrfToken() {
    if (viewer) return viewer.getCsrfToken();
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

  if (viewer) {
    viewer.wirePasswordToggles(document);
  }

  function revealDocumentPanel(data) {
    var panel = document.getElementById("stage7e-document-panel");
    if (!panel) return;
    panel.hidden = false;
    panel.setAttribute("data-allow-view", data.allow_view ? "1" : "0");
    panel.setAttribute("data-allow-download", data.allow_download ? "1" : "0");
    panel.setAttribute("data-is-pdf", data.is_pdf_previewable ? "1" : "0");
    if (data.filename) {
      panel.setAttribute("data-filename", data.filename);
    }

    var viewActions = document.getElementById("stage7e-view-actions");
    var viewDisabledNote = document.getElementById("stage7e-view-disabled-note");
    var nonPdfNote = document.getElementById("stage7e-nonpdf-note");
    var refreshForm = document.getElementById("inline-pdf-refresh-form");
    var dlForm = document.getElementById("recipient-download-form");
    var dlDisabledNote = document.getElementById("stage7e-download-disabled-note");

    if (viewActions) viewActions.hidden = !data.allow_view;
    if (viewDisabledNote) viewDisabledNote.hidden = Boolean(data.allow_view);
    if (nonPdfNote) nonPdfNote.hidden = !data.allow_view || Boolean(data.is_pdf_previewable);
    if (refreshForm) refreshForm.hidden = !(data.allow_view && data.is_pdf_previewable);
    if (dlForm) dlForm.hidden = !data.allow_download;
    if (dlDisabledNote) dlDisabledNote.hidden = Boolean(data.allow_download);
  }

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
        revealDocumentPanel(data);
        if (viewer && data.allow_view && data.is_pdf_previewable) {
          viewer.submitPdfFrameForm("cryptx-pdf-frame", pw);
          showStatus("is-success", "Document Unlocked", "Password verified. Protected PDF opened inline.");
        } else if (viewer && !data.allow_view && data.allow_download) {
          var saved = await viewer.requestProtectedDownload(pw, data.filename);
          showStatus("is-success", "Download Ready", "Password verified. Downloaded " + saved + ".");
        } else {
          showStatus("is-success", "Password Verified", data.message);
        }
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

  var inlinePdfForm = document.getElementById("inline-pdf-refresh-form");
  if (inlinePdfForm) {
    inlinePdfForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var pwEl = document.getElementById("inline-pdf-password");
      var btn = document.getElementById("inline-pdf-btn");
      var pw = pwEl ? pwEl.value : "";
      if (!pw) {
        showStatus("is-error", "Password Required", "Confirm the original file password.");
        return;
      }
      if (btn) btn.disabled = true;
      try {
        if (viewer) {
          viewer.submitPdfFrameForm("cryptx-pdf-frame", pw);
          showStatus("is-success", "PDF Rendered", "Protected PDF requested inside same-origin viewer.");
        }
      } finally {
        if (pwEl) {
          pwEl.value = "";
          pwEl.type = "password";
        }
        if (btn) btn.disabled = false;
      }
    });
  }

  var dlForm = document.getElementById("recipient-download-form");
  if (dlForm) {
    dlForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var pwEl = document.getElementById("recipient-download-password");
      var btn = document.getElementById("recipient-download-btn");
      var panel = document.getElementById("stage7e-document-panel");
      var fallbackName = panel ? panel.getAttribute("data-filename") || "document" : "document";
      var pw = pwEl ? pwEl.value : "";
      if (!pw) {
        showStatus("is-error", "Password Required", "Confirm the original file password to download.");
        return;
      }
      if (btn) btn.disabled = true;
      showStatus("is-info", "Decrypting", "Verifying authorization and preparing attachment download...");
      try {
        if (viewer) {
          var savedName = await viewer.requestProtectedDownload(pw, fallbackName);
          showStatus("is-success", "Download Ready", "Decrypted file downloaded safely as " + savedName + ".");
        }
      } catch (err) {
        showStatus("is-error", err.code || "DOWNLOAD_FAILED", err.message);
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
