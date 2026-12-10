"use strict";

(function () {
  var MAX_PLAINTEXT_BYTES = 20 * 1024 * 1024;
  var form = document.getElementById("share-create-form");
  if (!form) return;

  var fileInput = document.getElementById("share-file-input");
  var fileSummary = document.getElementById("share-file-summary");
  var pwInput = document.getElementById("share-password-input");
  var confirmInput = document.getElementById("share-password-confirm");
  var recipientsInput = document.getElementById("share-recipients-input");
  var expirySelect = document.getElementById("share-expiry-select");
  var customGroup = document.getElementById("share-custom-expiry-group");
  var customInput = document.getElementById("share-custom-expiry-input");
  var viewCheck = document.getElementById("share-allow-view");
  var downloadCheck = document.getElementById("share-allow-download");
  var submitBtn = document.getElementById("share-submit-btn");

  var banner = document.getElementById("share-status-banner");
  var bannerLabel = document.getElementById("share-status-label");
  var bannerMsg = document.getElementById("share-status-message");
  var resultsPanel = document.getElementById("share-results-panel");
  var resultsList = document.getElementById("share-results-list");

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showStatus(kind, label, msg) {
    banner.className = "status-box " + kind;
    bannerLabel.textContent = label;
    bannerMsg.textContent = msg;
    banner.hidden = false;
  }

  if (fileInput) {
    fileInput.addEventListener("change", function () {
      var file = fileInput.files && fileInput.files[0];
      if (!file) {
        fileSummary.textContent = "No file selected yet.";
        return;
      }
      fileSummary.textContent =
        file.name + " (" + file.size.toLocaleString() + " bytes)";
    });
  }

  if (expirySelect) {
    expirySelect.addEventListener("change", function () {
      customGroup.hidden = expirySelect.value !== "custom";
    });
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

  function renderInvitations(invitations) {
    resultsList.textContent = "";
    if (!Array.isArray(invitations) || invitations.length === 0) {
      resultsPanel.hidden = true;
      return;
    }
    invitations.forEach(function (inv) {
      var li = document.createElement("li");
      li.className = "rule-item";
      var badge = document.createElement("span");
      badge.className = "rule-badge";
      badge.textContent =
        inv.delivery_status === "delivered"
          ? "[SENT]"
          : inv.delivery_status === "dev_outbox"
          ? "[DEV]"
          : "[FAILED]";

      var detail = document.createElement("span");
      var text = inv.recipient_email + " — status: " + inv.invitation_status;
      if (inv.invitation_url) {
        text += " | One-time link: " + inv.invitation_url;
      }
      detail.textContent = text;
      li.appendChild(badge);
      li.appendChild(detail);
      resultsList.appendChild(li);
    });
    resultsPanel.hidden = false;
  }

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    var file = fileInput.files && fileInput.files[0];
    if (!file) {
      showStatus("is-error", "File Required", "Select a file to encrypt and share.");
      return;
    }
    if (file.size > MAX_PLAINTEXT_BYTES) {
      showStatus("is-error", "File Too Large", "Selected file exceeds the 20 MiB limit.");
      return;
    }

    var pw = pwInput.value;
    var pwConfirm = confirmInput.value;
    if (pw.length < 12) {
      showStatus("is-error", "Weak Password", "Password must be at least 12 characters.");
      return;
    }
    if (pw !== pwConfirm) {
      showStatus("is-error", "Mismatch", "Password and confirmation must match.");
      return;
    }
    if (!recipientsInput.value.trim()) {
      showStatus("is-error", "Recipients Required", "Enter at least one recipient email.");
      return;
    }
    if (!viewCheck.checked && !downloadCheck.checked) {
      showStatus("is-error", "Permissions Required", "Enable View and/or Download.");
      return;
    }

    var fd = new FormData();
    fd.append("file", file);
    fd.append("password", pw);
    fd.append("recipients", recipientsInput.value.trim());
    fd.append("expiry_option", expirySelect.value);
    if (expirySelect.value === "custom") {
      fd.append("custom_expires_at", customInput.value.trim());
    }
    fd.append("allow_view", viewCheck.checked ? "true" : "false");
    fd.append("allow_download", downloadCheck.checked ? "true" : "false");

    submitBtn.disabled = true;
    showStatus("is-info", "Processing", "Encrypting privately and preparing invitations...");

    try {
      var res = await fetch("/api/shares", {
        method: "POST",
        headers: { "X-CSRF-Token": getCsrfToken() },
        credentials: "same-origin",
        body: fd,
      });
      var data = await res.json();
      if (data && Array.isArray(data.invitations)) {
        renderInvitations(data.invitations);
      }
      if (!res.ok || !data.success) {
        var msg = (data && data.error && data.error.message) || "Share creation failed.";
        showStatus("is-error", (data && data.error && data.error.code) || "Share Error", msg);
      } else {
        showStatus(
          "is-success",
          "Share Created",
          "Encrypted package stored privately and invitations dispatched."
        );
      }
    } catch (_err) {
      showStatus("is-error", "Network Error", "Unable to communicate with CryptX server.");
    } finally {
      pwInput.value = "";
      confirmInput.value = "";
      pwInput.type = "password";
      confirmInput.type = "password";
      submitBtn.disabled = false;
    }
  });
})();
