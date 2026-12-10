"use strict";

(function () {
  var viewer = window.CryptXShareViewer;
  if (!viewer) return;

  viewer.wirePasswordToggles(document);

  var banner = document.getElementById("share-view-banner");
  var bannerLabel = document.getElementById("share-view-label");
  var bannerMsg = document.getElementById("share-view-message");

  function showStatus(kind, label, message) {
    if (!banner || !bannerLabel || !bannerMsg) return;
    banner.className = "status-box " + kind;
    bannerLabel.textContent = label;
    bannerMsg.textContent = message;
    banner.hidden = false;
  }

  var pdfForm = document.getElementById("viewer-pdf-form");
  if (pdfForm) {
    pdfForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var pwEl = document.getElementById("viewer-pdf-password");
      var btn = document.getElementById("viewer-pdf-btn");
      var pw = pwEl ? pwEl.value : "";
      if (!pw) {
        showStatus("is-error", "Password Required", "Enter the original file password.");
        return;
      }
      if (btn) btn.disabled = true;
      showStatus("is-info", "Decrypting PDF", "Verifying authorization and rendering protected PDF...");
      try {
        viewer.submitPdfFrameForm("cryptx-pdf-frame", pw);
        showStatus("is-success", "PDF Viewer Updated", "Request dispatched to the same-origin PDF viewer frame.");
      } finally {
        if (pwEl) {
          pwEl.value = "";
          pwEl.type = "password";
        }
        if (btn) btn.disabled = false;
      }
    });
  }

  var downloadForm = document.getElementById("viewer-download-form");
  if (downloadForm) {
    downloadForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var pwEl = document.getElementById("viewer-download-password");
      var btn = document.getElementById("viewer-download-btn");
      var fnameEl = document.getElementById("viewer-filename");
      var fallbackName = fnameEl ? fnameEl.textContent.trim() : "document";
      var pw = pwEl ? pwEl.value : "";
      if (!pw) {
        showStatus("is-error", "Password Required", "Enter the original file password to download.");
        return;
      }
      if (btn) btn.disabled = true;
      showStatus("is-info", "Decrypting", "Verifying authorization and decrypting file for download...");
      try {
        var savedName = await viewer.requestProtectedDownload(pw, fallbackName);
        showStatus("is-success", "Download Ready", "Decrypted file downloaded safely as " + savedName + ".");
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
