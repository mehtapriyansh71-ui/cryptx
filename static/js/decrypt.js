/* Client-side .cryptx validation and /api/decrypt integration for /decrypt */

(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    var CX = window.CryptX;
    var form = document.getElementById("decrypt-form");
    if (!form || !CX) {
      return;
    }

    var fileInput = document.getElementById("decrypt-file-input");
    var dropzone = document.getElementById("decrypt-dropzone");
    var browseBtn = document.getElementById("decrypt-browse-btn");
    var replaceBtn = document.getElementById("decrypt-replace-btn");
    var removeBtn = document.getElementById("decrypt-remove-btn");
    var metaCard = document.getElementById("decrypt-file-meta");
    var fileNameEl = document.getElementById("decrypt-file-name");
    var fileSizeEl = document.getElementById("decrypt-file-size");
    var fileExtEl = document.getElementById("decrypt-file-ext");
    var fileValidityEl = document.getElementById("decrypt-file-validity");
    var passwordInput = document.getElementById("decrypt-password");
    var submitBtn = document.getElementById("decrypt-submit-btn");
    var idleSubmitHtml = submitBtn.innerHTML;

    var statusEls = {
      box: document.getElementById("decrypt-status"),
      icon: document.getElementById("decrypt-status-icon"),
      title: document.getElementById("decrypt-status-title"),
      message: document.getElementById("decrypt-status-message")
    };

    var selectedFile = null;
    var isSubmitting = false;

    function validatePackageFile(file) {
      var lowerName = (file.name || "").toLowerCase();
      if (!lowerName.endsWith(".cryptx")) {
        return {
          valid: false,
          code: "INVALID_PACKAGE",
          badge: "Invalid extension",
          message: 'Expected a ".cryptx" encrypted package file, got "' + file.name + '".'
        };
      }
      if (file.size < CX.MIN_PACKAGE_BYTES) {
        return {
          valid: false,
          code: "INVALID_PACKAGE",
          badge: "Package truncated",
          message: 'File "' + file.name + '" is too small (' + file.size + " bytes) to be a valid .cryptx package."
        };
      }
      if (file.size > CX.MAX_PACKAGE_BYTES) {
        return {
          valid: false,
          code: "FILE_TOO_LARGE",
          badge: "Exceeds limit",
          message: 'Package "' + file.name + '" exceeds the maximum supported .cryptx package size.'
        };
      }
      return {
        valid: true,
        code: null,
        badge: "Valid .cryptx extension",
        message: ""
      };
    }

    function setProcessingState(busy) {
      isSubmitting = busy;
      submitBtn.disabled = busy;
      submitBtn.setAttribute("aria-busy", String(busy));
      if (busy) {
        submitBtn.textContent = "Decrypting...";
      } else {
        submitBtn.innerHTML = idleSubmitHtml;
      }
    }

    function handleFileSelected(file) {
      selectedFile = file;
      var check = validatePackageFile(file);

      fileNameEl.textContent = file.name;
      fileSizeEl.textContent = CX.formatBytes(file.size);
      fileExtEl.textContent = "Ext: " + CX.getFileExtension(file.name);
      fileValidityEl.textContent = check.badge;
      metaCard.hidden = false;

      if (!check.valid) {
        CX.renderStatus(
          statusEls,
          "error",
          "Invalid Package (" + check.code + ")",
          check.message
        );
      } else {
        CX.clearStatus(statusEls);
      }
    }

    function handleFileCleared() {
      selectedFile = null;
      metaCard.hidden = true;
      fileNameEl.textContent = "";
      fileSizeEl.textContent = "";
      fileExtEl.textContent = "";
      fileValidityEl.textContent = "";
      CX.clearStatus(statusEls);
    }

    CX.bindDropzone({
      dropzone: dropzone,
      input: fileInput,
      browseBtn: browseBtn,
      replaceBtn: replaceBtn,
      removeBtn: removeBtn,
      onSelect: handleFileSelected,
      onClear: handleFileCleared
    });

    passwordInput.addEventListener("input", function () {
      passwordInput.classList.remove("is-invalid");
    });

    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (isSubmitting) {
        return;
      }

      if (!selectedFile) {
        CX.renderStatus(
          statusEls,
          "error",
          "No Package Selected (NO_FILE)",
          "Choose or drop a .cryptx file to decrypt."
        );
        dropzone.focus();
        return;
      }

      var check = validatePackageFile(selectedFile);
      if (!check.valid) {
        CX.renderStatus(
          statusEls,
          "error",
          "Invalid Package (" + check.code + ")",
          check.message
        );
        return;
      }

      var password = passwordInput.value;
      var byteLen = CX.utf8ByteLength(password);
      if (byteLen === 0) {
        passwordInput.classList.add("is-invalid");
        CX.renderStatus(
          statusEls,
          "error",
          "Password Required (INVALID_PASSWORD)",
          "Enter the password used to protect this .cryptx package."
        );
        passwordInput.focus();
        return;
      }

      if (byteLen > CX.MAX_PASSWORD_BYTES) {
        passwordInput.classList.add("is-invalid");
        CX.renderStatus(
          statusEls,
          "error",
          "Password Too Long (INVALID_PASSWORD)",
          "Password must not exceed 1,024 UTF-8 bytes."
        );
        passwordInput.focus();
        return;
      }

      passwordInput.classList.remove("is-invalid");

      var formData = new FormData();
      formData.append("file", selectedFile, selectedFile.name);
      formData.append("password", password);

      setProcessingState(true);
      CX.renderStatus(
        statusEls,
        "info",
        "Verifying & Decrypting...",
        "Validating package structure, deriving key with Argon2id, and checking AES-GCM authentication tag."
      );

      try {
        var response = await fetch("/api/decrypt", {
          method: "POST",
          body: formData,
          cache: "no-store"
        });

        var contentType = (response.headers.get("Content-Type") || "").toLowerCase();
        if (!response.ok || contentType.indexOf("application/json") !== -1) {
          var apiErr = await CX.extractApiError(response);
          CX.renderStatus(
            statusEls,
            "error",
            "Decryption Failed (" + apiErr.code + ")",
            apiErr.message
          );
          return;
        }

        var decryptedBlob = await response.blob();
        var fallbackName = selectedFile.name.replace(/\.cryptx$/i, "") || "decrypted-file";
        var downloadName = CX.parseDownloadFilename(
          response.headers.get("Content-Disposition"),
          fallbackName
        );
        CX.triggerBlobDownload(decryptedBlob, downloadName);

        CX.renderStatus(
          statusEls,
          "success",
          "Decryption & Integrity Verified",
          'Authenticated and restored original file "' +
            downloadName +
            '" (' +
            CX.formatBytes(decryptedBlob.size) +
            ")."
        );
      } catch (_err) {
        CX.renderStatus(
          statusEls,
          "error",
          "Connection Error",
          "Unable to reach the local CryptX decryption service. Verify the server is running."
        );
      } finally {
        CX.clearPasswordInput(passwordInput);
        setProcessingState(false);
      }
    });
  });
})();
