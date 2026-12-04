/* File selection, password validation, and /api/encrypt integration for /encrypt */

(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    var CX = window.CryptX;
    var form = document.getElementById("encrypt-form");
    if (!form || !CX) {
      return;
    }

    var fileInput = document.getElementById("encrypt-file-input");
    var dropzone = document.getElementById("encrypt-dropzone");
    var browseBtn = document.getElementById("encrypt-browse-btn");
    var replaceBtn = document.getElementById("encrypt-replace-btn");
    var removeBtn = document.getElementById("encrypt-remove-btn");
    var metaCard = document.getElementById("encrypt-file-meta");
    var fileNameEl = document.getElementById("encrypt-file-name");
    var fileSizeEl = document.getElementById("encrypt-file-size");
    var fileExtEl = document.getElementById("encrypt-file-ext");

    var passwordInput = document.getElementById("encrypt-password");
    var confirmInput = document.getElementById("encrypt-confirm-password");
    var submitBtn = document.getElementById("encrypt-submit-btn");
    var idleSubmitHtml = submitBtn.innerHTML;

    var ruleLenEl = document.getElementById("rule-length");
    var ruleLenBadge = document.getElementById("rule-length-badge");
    var ruleCharCount = document.getElementById("rule-char-count");
    var ruleBytesEl = document.getElementById("rule-bytes");
    var ruleBytesBadge = document.getElementById("rule-bytes-badge");
    var ruleByteCount = document.getElementById("rule-byte-count");
    var ruleMatchEl = document.getElementById("rule-match");
    var ruleMatchBadge = document.getElementById("rule-match-badge");

    var statusEls = {
      box: document.getElementById("encrypt-status"),
      icon: document.getElementById("encrypt-status-icon"),
      title: document.getElementById("encrypt-status-title"),
      message: document.getElementById("encrypt-status-message")
    };

    var selectedFile = null;
    var isSubmitting = false;

    function setRuleState(row, badge, state, label) {
      row.classList.remove("is-valid", "is-error");
      if (state === "valid") {
        row.classList.add("is-valid");
      } else if (state === "error") {
        row.classList.add("is-error");
      }
      badge.textContent = label;
    }

    function updatePasswordRules(showErrors) {
      var pwd = passwordInput.value;
      var confirm = confirmInput.value;
      var charLen = pwd.length;
      var byteLen = CX.utf8ByteLength(pwd);

      ruleCharCount.textContent = String(charLen);
      ruleByteCount.textContent = String(byteLen);

      var lengthValid = charLen >= CX.MIN_PASSWORD_CHARS;
      var bytesValid = byteLen > 0 && byteLen <= CX.MAX_PASSWORD_BYTES;
      var matchValid = confirm.length > 0 && pwd === confirm;

      if (charLen === 0 && !showErrors) {
        setRuleState(ruleLenEl, ruleLenBadge, "wait", "[WAIT]");
      } else if (lengthValid) {
        setRuleState(ruleLenEl, ruleLenBadge, "valid", "[PASS]");
      } else {
        setRuleState(ruleLenEl, ruleLenBadge, showErrors ? "error" : "wait", showErrors ? "[FAIL]" : "[WAIT]");
      }

      if (byteLen <= CX.MAX_PASSWORD_BYTES) {
        setRuleState(ruleBytesEl, ruleBytesBadge, "valid", "[OK]");
      } else {
        setRuleState(ruleBytesEl, ruleBytesBadge, "error", "[FAIL]");
      }

      if (confirm.length === 0 && !showErrors) {
        setRuleState(ruleMatchEl, ruleMatchBadge, "wait", "[WAIT]");
      } else if (matchValid) {
        setRuleState(ruleMatchEl, ruleMatchBadge, "valid", "[PASS]");
      } else {
        setRuleState(ruleMatchEl, ruleMatchBadge, "error", "[FAIL]");
      }

      passwordInput.classList.toggle("is-invalid", Boolean(showErrors && (!lengthValid || byteLen > CX.MAX_PASSWORD_BYTES)));
      confirmInput.classList.toggle("is-invalid", Boolean(showErrors && !matchValid));

      return {
        lengthValid: lengthValid,
        bytesValid: bytesValid,
        matchValid: matchValid,
        charLen: charLen,
        byteLen: byteLen
      };
    }

    function setProcessingState(busy) {
      isSubmitting = busy;
      submitBtn.disabled = busy;
      submitBtn.setAttribute("aria-busy", String(busy));
      if (busy) {
        submitBtn.textContent = "Encrypting...";
      } else {
        submitBtn.innerHTML = idleSubmitHtml;
      }
    }

    function handleFileSelected(file) {
      selectedFile = file;
      fileNameEl.textContent = file.name;
      fileSizeEl.textContent = CX.formatBytes(file.size);
      fileExtEl.textContent = "Ext: " + CX.getFileExtension(file.name);
      metaCard.hidden = false;

      if (file.size > CX.MAX_PLAINTEXT_BYTES) {
        CX.renderStatus(
          statusEls,
          "error",
          "File Too Large (FILE_TOO_LARGE)",
          'Selected file "' + file.name + '" is ' + CX.formatBytes(file.size) + ", which exceeds the 20 MiB MVP limit."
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
      updatePasswordRules(false);
    });
    confirmInput.addEventListener("input", function () {
      updatePasswordRules(false);
    });

    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (isSubmitting) {
        return;
      }

      var pwdState = updatePasswordRules(true);

      if (!selectedFile) {
        CX.renderStatus(
          statusEls,
          "error",
          "No File Selected (NO_FILE)",
          "Choose or drop a file to encrypt before submitting."
        );
        dropzone.focus();
        return;
      }

      if (selectedFile.size > CX.MAX_PLAINTEXT_BYTES) {
        CX.renderStatus(
          statusEls,
          "error",
          "File Too Large (FILE_TOO_LARGE)",
          "The selected file exceeds the 20 MiB maximum upload limit."
        );
        return;
      }

      if (pwdState.charLen === 0) {
        CX.renderStatus(
          statusEls,
          "error",
          "Password Required (INVALID_PASSWORD)",
          "Enter an encryption password of at least 12 characters."
        );
        passwordInput.focus();
        return;
      }

      if (!pwdState.lengthValid) {
        CX.renderStatus(
          statusEls,
          "error",
          "Password Too Short (INVALID_PASSWORD)",
          "Password must contain at least 12 characters."
        );
        passwordInput.focus();
        return;
      }

      if (!pwdState.bytesValid) {
        CX.renderStatus(
          statusEls,
          "error",
          "Password Too Long (INVALID_PASSWORD)",
          "Password must not exceed 1,024 UTF-8 bytes."
        );
        passwordInput.focus();
        return;
      }

      if (!pwdState.matchValid) {
        CX.renderStatus(
          statusEls,
          "error",
          "Password Mismatch (INVALID_PASSWORD)",
          "Password and Confirm Password must match before submitting."
        );
        confirmInput.focus();
        return;
      }

      var formData = new FormData();
      formData.append("file", selectedFile, selectedFile.name);
      formData.append("password", passwordInput.value);

      setProcessingState(true);
      CX.renderStatus(
        statusEls,
        "info",
        "Encrypting File...",
        "Deriving a 256-bit key with Argon2id and encrypting with AES-256-GCM."
      );

      try {
        var response = await fetch("/api/encrypt", {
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
            "Encryption Failed (" + apiErr.code + ")",
            apiErr.message
          );
          return;
        }

        var encryptedBlob = await response.blob();
        var fallbackName = selectedFile.name + ".cryptx";
        var downloadName = CX.parseDownloadFilename(
          response.headers.get("Content-Disposition"),
          fallbackName
        );
        CX.triggerBlobDownload(encryptedBlob, downloadName);

        CX.renderStatus(
          statusEls,
          "success",
          "Encryption Complete",
          'Encrypted package "' +
            downloadName +
            '" (' +
            CX.formatBytes(encryptedBlob.size) +
            ") created and downloaded."
        );
      } catch (_err) {
        CX.renderStatus(
          statusEls,
          "error",
          "Connection Error",
          "Unable to reach the local CryptX encryption service. Verify the server is running."
        );
      } finally {
        CX.clearPasswordInput(passwordInput);
        CX.clearPasswordInput(confirmInput);
        updatePasswordRules(false);
        setProcessingState(false);
      }
    });
  });
})();
