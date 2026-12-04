/* Educational Math Lab calculations for /mathlab (BigInt search-space + mod-26 Caesar cipher) */

(function () {
  "use strict";

  function formatScientificBigInt(str) {
    var exponent = str.length - 1;
    var sliceLen = Math.min(6, str.length);
    var sigDigits = Number(str.slice(0, sliceLen));
    var scaled = sigDigits / Math.pow(10, sliceLen - 1);
    var rounded = scaled.toFixed(2);
    if (Number(rounded) >= 10) {
      rounded = (Number(rounded) / 10).toFixed(2);
      exponent += 1;
    }
    return "~" + rounded + " x 10^" + exponent;
  }

  function formatBigIntWithCommas(value) {
    var str = value.toString();
    var formatted = str.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    if (str.length <= 24) {
      return formatted;
    }
    return formatted + " (" + formatScientificBigInt(str) + ")";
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

  function firstAlphaTrace(text, shift, mode) {
    for (var i = 0; i < text.length; i += 1) {
      var ch = text[i];
      var code = text.charCodeAt(i);
      if (code >= 65 && code <= 90) {
        var x = code - 65;
        var y = mode === "decrypt" ? ((x - shift) % 26 + 26) % 26 : (x + shift) % 26;
        var outCh = String.fromCharCode(y + 65);
        var op = mode === "decrypt" ? "-" : "+";
        return "'" + ch + "' (x=" + x + "): (" + x + " " + op + " " + shift + ") mod 26 = " + y + " -> '" + outCh + "'";
      }
      if (code >= 97 && code <= 122) {
        var xl = code - 97;
        var yl = mode === "decrypt" ? ((xl - shift) % 26 + 26) % 26 : (xl + shift) % 26;
        var outLow = String.fromCharCode(yl + 97);
        var opl = mode === "decrypt" ? "-" : "+";
        return "'" + ch + "' (x=" + xl + "): (" + xl + " " + opl + " " + shift + ") mod 26 = " + yl + " -> '" + outLow + "'";
      }
    }
    return "Enter alphabetic characters A-Z or a-z to see the modular residue step.";
  }

  document.addEventListener("DOMContentLoaded", function () {
    // 1. Password Search-Space Calculator
    var lengthInput = document.getElementById("ss-length");
    var charsetInputs = document.querySelectorAll("[data-charset-size]");
    var alphabetOut = document.getElementById("ss-alphabet-size");
    var bitsOut = document.getElementById("ss-bits");
    var combosOut = document.getElementById("ss-combinations");
    var formulaLive = document.getElementById("ss-formula-live");
    var ssErrorBox = document.getElementById("ss-error");
    var ssErrorMsg = document.getElementById("ss-error-message");

    function updateSearchSpace() {
      if (!lengthInput || !alphabetOut || !bitsOut || !combosOut) {
        return;
      }

      var rawLength = lengthInput.value.trim();
      var isWholeDigits = /^\d+$/.test(rawLength);
      var parsedLength = isWholeDigits ? Number(rawLength) : NaN;
      var alphabetSize = 0;

      charsetInputs.forEach(function (box) {
        if (box.checked) {
          alphabetSize += Number(box.getAttribute("data-charset-size") || "0");
        }
      });

      if (!isWholeDigits || !Number.isInteger(parsedLength) || parsedLength < 1 || parsedLength > 256) {
        lengthInput.classList.add("is-invalid");
        ssErrorBox.hidden = false;
        ssErrorMsg.textContent = "Password length L must be a whole integer from 1 to 256.";
        alphabetOut.textContent = String(alphabetSize);
        bitsOut.textContent = "-";
        combosOut.textContent = "-";
        if (formulaLive) {
          formulaLive.textContent = "S = N^L | H = L x log2(N)";
        }
        return;
      }

      if (alphabetSize <= 0) {
        lengthInput.classList.remove("is-invalid");
        ssErrorBox.hidden = false;
        ssErrorMsg.textContent = "Select at least one character set so alphabet size N > 0.";
        alphabetOut.textContent = "0";
        bitsOut.textContent = "-";
        combosOut.textContent = "-";
        if (formulaLive) {
          formulaLive.textContent = "Select at least one character set (N > 0).";
        }
        return;
      }

      lengthInput.classList.remove("is-invalid");
      ssErrorBox.hidden = true;
      ssErrorMsg.textContent = "";

      var totalCombinations = BigInt(alphabetSize) ** BigInt(parsedLength);
      var searchSpaceBits = parsedLength * Math.log2(alphabetSize);
      var formattedCombos = formatBigIntWithCommas(totalCombinations);
      var formattedBits = searchSpaceBits.toFixed(2);

      alphabetOut.textContent = String(alphabetSize);
      bitsOut.textContent = formattedBits + " bits";
      combosOut.textContent = formattedCombos;
      if (formulaLive) {
        formulaLive.textContent =
          "S = " +
          alphabetSize +
          "^" +
          parsedLength +
          " | H = " +
          parsedLength +
          " x log2(" +
          alphabetSize +
          ") = " +
          formattedBits +
          " bits";
      }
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
    var caesarTraceEl = document.getElementById("caesar-step-trace");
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
      var isWholeDigits = /^\d+$/.test(rawShift);
      var shift = isWholeDigits ? Number(rawShift) : NaN;

      if (!isWholeDigits || !Number.isInteger(shift) || shift < 0 || shift > 25) {
        caesarShift.classList.add("is-invalid");
        caesarErrorBox.hidden = false;
        caesarErrorMsg.textContent = "Shift key k must be a whole integer between 0 and 25.";
        caesarOutput.textContent = "-";
        if (caesarTraceEl) {
          caesarTraceEl.textContent = "Invalid shift value.";
        }
        return;
      }

      caesarShift.classList.remove("is-invalid");
      caesarErrorBox.hidden = true;
      caesarErrorMsg.textContent = "";

      var text = caesarInput.value;
      var transformed = caesarTransform(text, shift, currentMode);
      caesarOutput.textContent = transformed;
      caesarModeLabel.textContent =
        (currentMode === "encrypt" ? "Encrypt" : "Decrypt") + ", k = " + shift;
      if (caesarTraceEl) {
        caesarTraceEl.textContent = text.length === 0
          ? "Empty input produces empty output."
          : firstAlphaTrace(text, shift, currentMode);
      }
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
