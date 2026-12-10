"use strict";

(function () {
  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function extractDownloadFilename(dispositionHeader, fallbackName) {
    if (typeof dispositionHeader === "string" && dispositionHeader) {
      var utfMatch = /filename\*=UTF-8''([^;\r\n]+)/i.exec(dispositionHeader);
      if (utfMatch && utfMatch[1]) {
        try {
          return decodeURIComponent(utfMatch[1].trim());
        } catch (_e) {
          return fallbackName || "document";
        }
      }
      var asciiMatch = /filename="([^"]+)"/i.exec(dispositionHeader) || /filename=([^;\r\n]+)/i.exec(dispositionHeader);
      if (asciiMatch && asciiMatch[1]) {
        return asciiMatch[1].trim();
      }
    }
    return fallbackName || "document";
  }

  function submitPdfFrameForm(targetFrameName, passwordValue) {
    var frameWrap = document.getElementById("pdf-viewer-shell");
    if (frameWrap) {
      frameWrap.hidden = false;
    }

    var form = document.createElement("form");
    form.method = "POST";
    form.action = "/api/share/view";
    form.target = targetFrameName || "cryptx-pdf-frame";
    form.hidden = true;

    var csrfInput = document.createElement("input");
    csrfInput.type = "hidden";
    csrfInput.name = "csrf_token";
    csrfInput.value = getCsrfToken();

    var pwInput = document.createElement("input");
    pwInput.type = "hidden";
    pwInput.name = "password";
    pwInput.value = passwordValue;

    form.appendChild(csrfInput);
    form.appendChild(pwInput);
    document.body.appendChild(form);
    form.submit();

    pwInput.value = "";
    csrfInput.value = "";
    form.remove();
  }

  async function requestProtectedDownload(passwordValue, fallbackFilename) {
    var response = await fetch("/api/share/download", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": getCsrfToken(),
      },
      credentials: "same-origin",
      body: JSON.stringify({ password: passwordValue }),
    });

    var contentType = (response.headers.get("Content-Type") || "").toLowerCase();
    if (!response.ok || contentType.indexOf("application/json") !== -1) {
      var errData = null;
      try {
        errData = await response.json();
      } catch (_e) {
        errData = null;
      }
      var err = new Error(
        (errData && errData.error && errData.error.message) ||
          "Unable to download this shared file."
      );
      err.code = (errData && errData.error && errData.error.code) || "DOWNLOAD_FAILED";
      throw err;
    }

    var blob = await response.blob();
    var filename = extractDownloadFilename(
      response.headers.get("Content-Disposition") || "",
      fallbackFilename
    );
    var objectUrl = URL.createObjectURL(blob);
    try {
      var anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = filename;
      anchor.rel = "noopener";
      anchor.hidden = true;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
    } finally {
      window.setTimeout(function () {
        URL.revokeObjectURL(objectUrl);
      }, 1500);
    }
    return filename;
  }

  function wirePasswordToggles(root) {
    (root || document).querySelectorAll("[data-toggle-target]").forEach(function (btn) {
      if (btn.getAttribute("data-toggle-wired") === "1") return;
      btn.setAttribute("data-toggle-wired", "1");
      btn.addEventListener("click", function () {
        var target = document.getElementById(btn.getAttribute("data-toggle-target"));
        if (!target) return;
        var show = target.type === "password";
        target.type = show ? "text" : "password";
        btn.textContent = show ? "Hide" : "Show";
      });
    });
  }

  window.CryptXShareViewer = {
    getCsrfToken: getCsrfToken,
    submitPdfFrameForm: submitPdfFrameForm,
    requestProtectedDownload: requestProtectedDownload,
    wirePasswordToggles: wirePasswordToggles,
  };
})();
