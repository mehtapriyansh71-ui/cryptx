/* Educational Math Lab calculations for /mathlab (BigInt search-space + mod-26 Caesar cipher) */

(function () {
  "use strict";

  function formatBigIntWithCommas(value) {
    var str = value.toString();
    var formatted = str.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    if (str.length <= 24) {
      return formatted;
    }
    var lead = str[0] + "." + str.slice(1, 4);
    var exponent = str.length - 1;
    return formatted + " (~" + lead + " x 10^" + exponent + ")";
  }

  function caesarTransform(text, shift, mode) {
    var effectiveShift = mode === "decrypt" ? (26 - shift) % 26 : shift;
    var result = "";
    for (var i = 0; i < text.length; i += 1) {
      var code = text.charCodeAt(i);
      if (code >= 65 && code <= 90) {
        result += String.fromCharCode(((code - 65 + effectiveShift) % 26) + 65);
      } else if (code >= 97 && code <= 122) {
        result += String.fromCharCode(((code - 97 + effectiveShift) % 26) + 97);
      } else {
        result += text[i];
      }
    }
    return result;
  }

  document.addEventListener("DOMContentLoaded", function () {
    // 1. Password Search-Space Calculator
    var lengthInput = document.getElementById("ss-length");
    var charsetInputs = document.querySelectorAll("[data-charset-size]");
    var alphabetOut = document.getElementById("ss-alphabet-size");
    var bitsOut = document.getElementById("ss-bits");
    var combosOut = document.getElementById("ss-combinations");
    var ssErrorBox = document.getElementById("ss-error");
    var ssErrorMsg = document.getElementById("ss-error-message");

    function updateSearchSpace() {
      if (!lengthInput || !alphabetOut || !bitsOut || !combosOut) {
        return;
      }

      var rawLength = lengthInput.value.trim();
      var parsedLength = Number(rawLength);
      var alphabetSize = 0;

      charsetInputs.forEach(function (box) {
        if (box.checked) {
          alphabetSize += Number(box.getAttribute("data-charset-size") || "0");
        }
      });

      if (!rawLength || !Number.isInteger(parsedLength) || parsedLength < 1 || parsedLength > 256) {
        lengthInput.classList.add("is-invalid");
        ssErrorBox.hidden = false;
        ssErrorMsg.textContent = "Password length L must be a whole number from 1 to 256.";
        alphabetOut.textContent = String(alphabetSize);
        bitsOut.textContent = "-";
        combosOut.textContent = "-";
        return;
      }

      if (alphabetSize <= 0) {
        lengthInput.classList.remove("is-invalid");
        ssErrorBox.hidden = false;
        ssErrorMsg.textContent = "Select at least one character set so alphabet size N > 0.";
        alphabetOut.textContent = "0";
        bitsOut.textContent = "-";
        combosOut.textContent = "-";
        return;
      }

      lengthInput.classList.remove("is-invalid");
      ssErrorBox.hidden = true;
      ssErrorMsg.textContent = "";

      var totalCombinations = BigInt(alphabetSize) ** BigInt(parsedLength);
      var searchSpaceBits = parsedLength * Math.log2(alphabetSize);

      alphabetOut.textContent = String(alphabetSize);
      bitsOut.textContent = searchSpaceBits.toFixed(2) + " bits";
      combosOut.textContent = formatBigIntWithCommas(totalCombinations);
    }

    if (lengthInput) {
      lengthInput.addEventListener("input", updateSearchSpace);
      charsetInputs.forEach(function (box) {
        box.addEventListener("change", updateSearchSpace);
      });
      updateSearchSpace();
    }

    // 2. Caesar Cipher Demonstration
    var caesarInput = document.getElementById("caesar-input");
    var caesarShift = document.getElementById("caesar-shift");
    var encryptBtn = document.getElementById("caesar-encrypt-btn");
    var decryptBtn = document.getElementById("caesar-decrypt-btn");
    var caesarOutput = document.getElementById("caesar-output");
    var caesarModeLabel = document.getElementById("caesar-mode-label");
    var caesarErrorBox = document.getElementById("caesar-error");
    var caesarErrorMsg = document.getElementById("caesar-error-message");

    var currentMode = "encrypt";

    function updateCaesar(mode) {
      if (!caesarInput || !caesarShift || !caesarOutput) {
        return;
      }
      if (mode) {
        currentMode = mode;
      }

      var rawShift = caesarShift.value.trim();
      var shift = Number(rawShift);

      if (!rawShift || !Number.isInteger(shift) || shift < 0 || shift > 25) {
        caesarShift.classList.add("is-invalid");
        caesarErrorBox.hidden = false;
        caesarErrorMsg.textContent = "Shift key k must be an integer between 0 and 25.";
        caesarOutput.textContent = "-";
        return;
      }

      caesarShift.classList.remove("is-invalid");
      caesarErrorBox.hidden = true;
      caesarErrorMsg.textContent = "";

      var transformed = caesarTransform(caesarInput.value, shift, currentMode);
      caesarOutput.textContent = transformed;
      caesarModeLabel.textContent =
        (currentMode === "encrypt" ? "Encrypt" : "Decrypt") + ", k = " + shift;
    }

    if (encryptBtn && decryptBtn) {
      encryptBtn.addEventListener("click", function () {
        updateCaesar("encrypt");
      });
      decryptBtn.addEventListener("click", function () {
        updateCaesar("decrypt");
      });
      caesarInput.addEventListener("input", function () {
        updateCaesar(currentMode);
      });
      caesarShift.addEventListener("input", function () {
        updateCaesar(currentMode);
      });
      updateCaesar("encrypt");
    }
  });
})();
