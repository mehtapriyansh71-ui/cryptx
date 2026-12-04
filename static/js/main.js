/* Shared UI helpers for CryptX (navigation, password toggles, dropzone, status rendering) */

(function () {
  "use strict";

  var MAX_PLAINTEXT_BYTES = 20 * 1024 * 1024;
  var MAX_PACKAGE_BYTES = MAX_PLAINTEXT_BYTES + 8 + 4 + 16 * 1024 + 16;
  var MIN_PACKAGE_BYTES = 29;
  var MIN_PASSWORD_CHARS = 12;
  var MAX_PASSWORD_BYTES = 1024;

  var encoder = typeof TextEncoder !== "undefined" ? new TextEncoder() : null;

  function utf8ByteLength(text) {
    if (encoder) {
      return encoder.encode(text).length;
    }
    return unescape(encodeURIComponent(text)).length;
  }

  function formatBytes(bytes) {
    if (typeof bytes !== "number" || Number.isNaN(bytes) || bytes < 0) {
      return "0 B";
    }
    var exact = bytes.toLocaleString("en-US") + " bytes";
    if (bytes === 0) {
      return "0 B (0 bytes, empty file)";
    }
    if (bytes < 1024) {
      return bytes + " B (" + exact + ")";
    }
    if (bytes < 1024 * 1024) {
      return (bytes / 1024).toFixed(1) + " KiB (" + exact + ")";
    }
    return (bytes / (1024 * 1024)).toFixed(2) + " MiB (" + exact + ")";
  }

  function getFileExtension(filename) {
    if (!filename || typeof filename !== "string") {
      return "(none)";
    }
    var lastDot = filename.lastIndexOf(".");
    if (lastDot <= 0 || lastDot === filename.length - 1) {
      return "(no extension)";
    }
    return filename.slice(lastDot).toLowerCase();
  }

  function initMobileNav() {
    var toggle = document.getElementById("nav-toggle");
    var navList = document.getElementById("primary-nav");
    if (!toggle || !navList) {
      return;
    }

    toggle.addEventListener("click", function () {
      var isOpen = navList.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", String(isOpen));
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && navList.classList.contains("is-open")) {
        navList.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
        toggle.focus();
      }
    });
  }

  function bindPasswordToggles() {
    var buttons = document.querySelectorAll("[data-toggle-password]");
    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        var targetId = button.getAttribute("data-toggle-password");
        var input = document.getElementById(targetId);
        if (!input) {
          return;
        }
        var willShow = input.type === "password";
        input.type = willShow ? "text" : "password";
        button.setAttribute("aria-pressed", String(willShow));
        var labelText = button.querySelector(".toggle-text");
        if (labelText) {
          labelText.textContent = willShow ? "Hide" : "Show";
        }
        var currentLabel = button.getAttribute("aria-label") || "password";
        if (willShow) {
          button.setAttribute("aria-label", currentLabel.replace(/^Show/i, "Hide"));
        } else {
          button.setAttribute("aria-label", currentLabel.replace(/^Hide/i, "Show"));
        }
      });
    });
  }

  function bindDropzone(options) {
    var dropzone = options.dropzone;
    var input = options.input;
    var browseBtn = options.browseBtn;
    var replaceBtn = options.replaceBtn;
    var removeBtn = options.removeBtn;
    var onSelect = options.onSelect;
    var onClear = options.onClear;

    if (!dropzone || !input) {
      return;
    }

    function openPicker() {
      input.click();
    }

    if (browseBtn) {
      browseBtn.addEventListener("click", function (event) {
        event.stopPropagation();
        openPicker();
      });
    }

    if (replaceBtn) {
      replaceBtn.addEventListener("click", function () {
        openPicker();
      });
    }

    if (removeBtn) {
      removeBtn.addEventListener("click", function () {
        input.value = "";
        onClear();
      });
    }

    dropzone.addEventListener("click", function () {
      openPicker();
    });

    dropzone.addEventListener("keydown", function (event) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openPicker();
      }
    });

    input.addEventListener("change", function () {
      var file = input.files && input.files[0];
      if (file) {
        onSelect(file);
      }
    });

    ["dragenter", "dragover"].forEach(function (eventName) {
      dropzone.addEventListener(eventName, function (event) {
        event.preventDefault();
        event.stopPropagation();
        dropzone.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach(function (eventName) {
      dropzone.addEventListener(eventName, function (event) {
        event.preventDefault();
        event.stopPropagation();
        dropzone.classList.remove("is-dragover");
      });
    });

    dropzone.addEventListener("drop", function (event) {
      var dt = event.dataTransfer;
      if (dt && dt.files && dt.files.length > 0) {
        onSelect(dt.files[0]);
      }
    });
  }

  function statusIconMarkup(kind) {
    if (kind === "success") {
      return '<path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/>';
    }
    if (kind === "error") {
      return '<circle cx="12" cy="12" r="9"/><path stroke-linecap="round" d="M12 8v5m0 3.5h.01"/>';
    }
    if (kind === "warning") {
      return '<path stroke-linecap="round" stroke-linejoin="round" d="M12 3l9 16H3L12 3z"/><path stroke-linecap="round" d="M12 10v4m0 3h.01"/>';
    }
    return '<circle cx="12" cy="12" r="9"/><path stroke-linecap="round" d="M12 10v6m0-9h.01"/>';
  }

  function renderStatus(elements, kind, title, message) {
    var box = elements.box;
    box.classList.remove("is-info", "is-success", "is-warning", "is-error");
    box.classList.add("is-" + kind);
    if (elements.icon) {
      elements.icon.innerHTML = statusIconMarkup(kind);
    }
    elements.title.textContent = title;
    elements.message.textContent = message;
    box.hidden = false;
  }

  function clearStatus(elements) {
    elements.box.hidden = true;
    elements.title.textContent = "";
    elements.message.textContent = "";
  }

  function parseDownloadFilename(contentDisposition, fallback) {
    var safeFallback = fallback || "download";
    if (!contentDisposition || typeof contentDisposition !== "string") {
      return safeFallback;
    }

    var utf8Match = contentDisposition.match(/filename\*\s*=\s*UTF-8''([^;\r\n]+)/i);
    if (utf8Match && utf8Match[1]) {
      try {
        var decoded = decodeURIComponent(utf8Match[1].trim().replace(/^["']|["']$/g, ""));
        var decodedBase = decoded.replace(/\\/g, "/").split("/").pop();
        if (decodedBase) {
          return decodedBase;
        }
      } catch (_err) {
        // Ignore malformed percent encoding and fall back below.
      }
    }

    var quotedMatch = contentDisposition.match(/filename\s*=\s*"([^"\r\n]+)"/i);
    if (quotedMatch && quotedMatch[1]) {
      var quotedBase = quotedMatch[1].replace(/\\/g, "/").split("/").pop();
      if (quotedBase) {
        return quotedBase;
      }
    }

    var plainMatch = contentDisposition.match(/filename\s*=\s*([^;\r\n]+)/i);
    if (plainMatch && plainMatch[1]) {
      var plainBase = plainMatch[1].trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/").split("/").pop();
      if (plainBase) {
        return plainBase;
      }
    }

    return safeFallback;
  }

  function triggerBlobDownload(blob, filename) {
    var url = window.URL.createObjectURL(blob);
    var anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.style.display = "none";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    window.setTimeout(function () {
      window.URL.revokeObjectURL(url);
    }, 1500);
  }

  function extractApiError(response) {
    var contentType = (response.headers.get("Content-Type") || "").toLowerCase();
    var fallback = {
      code: "REQUEST_FAILED",
      message: "Request failed with HTTP status " + response.status + "."
    };

    if (contentType.indexOf("application/json") === -1) {
      return response.text().then(function () {
        return fallback;
      }).catch(function () {
        return fallback;
      });
    }

    return response.json().then(function (data) {
      if (data && data.error && data.error.message) {
        return {
          code: data.error.code || fallback.code,
          message: data.error.message
        };
      }
      return fallback;
    }).catch(function () {
      return fallback;
    });
  }

  function clearPasswordInput(input) {
    if (!input) {
      return;
    }
    input.value = "";
    input.type = "password";
    var toggle = document.querySelector('[data-toggle-password="' + input.id + '"]');
    if (toggle) {
      toggle.setAttribute("aria-pressed", "false");
      var labelText = toggle.querySelector(".toggle-text");
      if (labelText) {
        labelText.textContent = "Show";
      }
      var currentLabel = toggle.getAttribute("aria-label") || "Hide password";
      toggle.setAttribute("aria-label", currentLabel.replace(/^Hide/i, "Show"));
    }
  }

  window.CryptX = {
    MAX_PLAINTEXT_BYTES: MAX_PLAINTEXT_BYTES,
    MAX_PACKAGE_BYTES: MAX_PACKAGE_BYTES,
    MIN_PACKAGE_BYTES: MIN_PACKAGE_BYTES,
    MIN_PASSWORD_CHARS: MIN_PASSWORD_CHARS,
    MAX_PASSWORD_BYTES: MAX_PASSWORD_BYTES,
    utf8ByteLength: utf8ByteLength,
    formatBytes: formatBytes,
    getFileExtension: getFileExtension,
    bindDropzone: bindDropzone,
    renderStatus: renderStatus,
    clearStatus: clearStatus,
    clearPasswordInput: clearPasswordInput,
    parseDownloadFilename: parseDownloadFilename,
    triggerBlobDownload: triggerBlobDownload,
    extractApiError: extractApiError
  };

  document.addEventListener("DOMContentLoaded", function () {
    initMobileNav();
    bindPasswordToggles();
  });
})();
