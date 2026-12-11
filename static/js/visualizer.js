/* Interactive Encryption & Decryption Process Visualizer for /visualizer */

(function () {
  "use strict";

  document.addEventListener("DOMContentLoaded", function () {
    var CX = window.CryptX;
    if (!CX) {
      return;
    }

    var ENCRYPT_BLUEPRINT = [
      {
        step: 1,
        id: "file_selection",
        title: "File Selection",
        status: "pending",
        summary: "Select a plaintext file (up to 20 MiB) to inspect inputs.",
        beginner_explanation:
          "You choose an ordinary file from your computer. In cryptography, the original readable data is called plaintext.",
        technical_explanation:
          "The uploaded stream is bounded at <= 20 MiB (20,971,520 bytes) and sanitized to a safe basename without permanent plaintext storage.",
        details: [
          { label: "Role", value: "Plaintext Input" },
          { label: "Size Limit", value: "20 MiB (20,971,520 bytes)" }
        ]
      },
      {
        step: 2,
        id: "salt_generation",
        title: "Salt Generation",
        status: "pending",
        summary: "Generates a unique 16-byte random salt per encryption.",
        beginner_explanation:
          "A salt adds fresh randomness so encrypting with the same password twice never yields matching keys. The salt is public metadata, not your encryption key.",
        technical_explanation:
          "secrets.token_bytes(16) generates 128 bits of CSPRNG salt entropy passed to Argon2id and stored Base64-encoded inside the authenticated header.",
        details: [
          { label: "Salt Length", value: "16 bytes (128 bits)" },
          { label: "Source", value: "CSPRNG (secrets.token_bytes)" }
        ]
      },
      {
        step: 3,
        id: "key_derivation",
        title: "Password-Based Key Derivation",
        status: "pending",
        summary: "Derives a 256-bit key via Argon2id (never exposes raw derived keys).",
        beginner_explanation:
          "Passwords are stretched through Argon2id using memory and CPU work so guessing passwords offline is slow. CryptX keeps the final key strictly hidden.",
        technical_explanation:
          "Argon2id Type.ID v19 (memory_cost_kib=19456, time_cost=2, parallelism=1) maps strict UTF-8 password bytes + 16-byte salt to 32 ephemeral key bytes.",
        details: [
          { label: "Algorithm", value: "Argon2id (Type.ID, v19)" },
          { label: "Profile", value: "19,456 KiB · t=2 · p=1" },
          { label: "Derived Key Length", value: "256 bits (Withheld)" }
        ]
      },
      {
        step: 4,
        id: "nonce_generation",
        title: "Nonce Generation",
        status: "pending",
        summary: "Generates a unique 96-bit (12-byte) AES-GCM nonce.",
        beginner_explanation:
          "A nonce ('number used once') ensures AES-GCM starts from a fresh state every time. Reusing a nonce with the same key compromises security.",
        technical_explanation:
          "secrets.token_bytes(12) creates the 96-bit NIST SP 800-38D IV. Unique nonces preserve AES-CTR confidentiality and GHASH authentication key secrecy.",
        details: [
          { label: "Nonce Length", value: "12 bytes (96 bits)" },
          { label: "Uniqueness", value: "Fresh CSPRNG nonce per file" }
        ]
      },
      {
        step: 5,
        id: "aes_gcm_encryption",
        title: "AES-256-GCM Encryption",
        status: "pending",
        summary: "Encrypts plaintext and produces a 16-byte authentication tag.",
        beginner_explanation:
          "AES-256-GCM locks the file content into unreadable ciphertext and creates a cryptographic tamper seal (authentication tag) over both data and metadata.",
        technical_explanation:
          "AESGCM(key).encrypt(nonce, plaintext, aad) generates ciphertext plus a 16-byte tag authenticating both the encrypted payload and raw container header prefix.",
        details: [
          { label: "Cipher", value: "AES-256-GCM" },
          { label: "Auth Tag", value: "16 bytes (128 bits)" }
        ]
      },
      {
        step: 6,
        id: "container_creation",
        title: "Container Creation",
        status: "pending",
        summary: "Packs MAGIC, header length, JSON header, ciphertext, and GCM tag.",
        beginner_explanation:
          "Everything needed to verify and restore the file—except your password—is bundled neatly into one portable .cryptx container.",
        technical_explanation:
          "Layout: MAGIC (8 B CRYPTX\\r\\n) | uint32 BE header_len (4 B) | UTF-8 JSON header (<= 16 KiB) | ciphertext || 16 B tag.",
        details: [
          { label: "Container Format", value: ".cryptx v1" },
          { label: "Max Header Size", value: "16 KiB" }
        ]
      },
      {
        step: 7,
        id: "download_ready",
        title: "Download Encrypted Package",
        status: "pending",
        summary: "Outputs the real downloadable <filename>.cryptx file.",
        beginner_explanation:
          "Once encryption finishes, you receive the actual protected .cryptx download ready for storage or sharing.",
        technical_explanation:
          "Produces the exact binary output generated by crypto.encrypt_bytes(), verified without persisting secrets or plaintext.",
        details: [
          { label: "Output Extension", value: ".cryptx" },
          { label: "Download Readiness", value: "Pending encryption run" }
        ]
      }
    ];

    var DECRYPT_BLUEPRINT = [
      {
        step: 1,
        id: "select_package",
        title: "Select .cryptx File",
        status: "pending",
        summary: "Select an encrypted .cryptx file and supply its password.",
        beginner_explanation: "Choose a .cryptx package created by CryptX and type its encryption password.",
        technical_explanation: "Validates .cryptx extension and enforces MAX_PACKAGE_BYTES bounds on upload.",
        details: [{ label: "Expected Extension", value: ".cryptx" }]
      },
      {
        step: 2,
        id: "parse_header",
        title: "Parse & Validate Header",
        status: "pending",
        summary: "Validates MAGIC bytes, header length, strict JSON, and v1 format pre-KDF.",
        beginner_explanation:
          "CryptX inspects the file wrapper first to make sure the package is valid and undamaged before deriving keys.",
        technical_explanation:
          "parse_package() enforces MAGIC, bounds, strict UTF-8 JSON (no BOM/duplicate keys/NaN), format_version == 1, and cipher == AES-256-GCM before KDF.",
        details: [{ label: "Magic Prefix", value: "CRYPTX\\r\\n (4352595054580d0a)" }]
      },
      {
        step: 3,
        id: "extract_salt_kdf",
        title: "Extract Salt & KDF Params",
        status: "pending",
        summary: "Reads the 16-byte salt and enforces approved Argon2id cost settings.",
        beginner_explanation: "Retrieves the public random salt and checks that Argon2id settings match CryptX security rules.",
        technical_explanation: "Checks exact APPROVED_KDF_PROFILE equality before key derivation to stop downgrade/DoS parameters.",
        details: [{ label: "KDF Enforcement", value: "Allowlisted Argon2id v19" }]
      },
      {
        step: 4,
        id: "derive_key",
        title: "Derive Key via Argon2id",
        status: "pending",
        summary: "Recomputes the 256-bit AES key from supplied password + extracted salt.",
        beginner_explanation: "Runs Argon2id on the password you typed and the file's salt to try recreating the secret key.",
        technical_explanation: "Derives 32 raw key bytes transiently in server memory (never revealed or logged).",
        details: [{ label: "Key Length", value: "256 bits (Withheld)" }]
      },
      {
        step: 5,
        id: "extract_nonce_ciphertext",
        title: "Extract Nonce & Ciphertext",
        status: "pending",
        summary: "Splits the 12-byte nonce, raw header AAD slice, ciphertext, and 16-byte tag.",
        beginner_explanation: "Separates the file's 12-byte nonce, scrambled data, tamper seal, and raw header prefix.",
        technical_explanation: "Uses raw sliced AAD (raw[:12 + header_len]) without JSON reserialization.",
        details: [{ label: "Nonce / Tag", value: "12 B nonce · 16 B tag" }]
      },
      {
        step: 6,
        id: "aes_gcm_decryption",
        title: "AES-256-GCM Decryption",
        status: "pending",
        summary: "Performs authenticated AES-256-GCM decryption using key, nonce, and raw AAD.",
        beginner_explanation: "Attempts to unlock the encrypted payload and checks integrity simultaneously.",
        technical_explanation: "Calls AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad).",
        details: [{ label: "Cipher", value: "AES-256-GCM" }]
      },
      {
        step: 7,
        id: "validate_auth_tag",
        title: "Validate Authentication Tag",
        status: "pending",
        summary: "Fails closed on wrong password, modified ciphertext, or tampered header.",
        beginner_explanation:
          "Verifies the 16-byte cryptographic seal. Wrong passwords or modified files stop right here and never produce a file.",
        technical_explanation:
          "Raises generic DecryptionFailedError on InvalidTag without distinguishing password mismatch from ciphertext/AAD tampering; verifies len(plaintext) == original_size.",
        details: [{ label: "Failure Policy", value: "Generic DECRYPTION_FAILED · zero plaintext" }]
      },
      {
        step: 8,
        id: "recover_original",
        title: "Recover Original File",
        status: "pending",
        summary: "Releases the original file download strictly after authentication passes.",
        beginner_explanation: "Downloads your verified file with its original filename and extension restored.",
        technical_explanation: "Re-sanitizes original_filename and exposes plaintext download only on verified success.",
        details: [{ label: "Output Policy", value: "Released only after AES-GCM verification" }]
      }
    ];

    var DEFAULT_CONTAINER_SEGMENTS = [
      { id: "magic", label: "MAGIC", bytes: 8, offset_start: 0, offset_end: 8, preview: "CRYPTX\\r\\n (8 B)", authenticated_as_aad: true },
      { id: "header_length", label: "Header Len", bytes: 4, offset_start: 8, offset_end: 12, preview: "uint32 BE (4 B)", authenticated_as_aad: true },
      { id: "json_header", label: "UTF-8 JSON Header", bytes: 0, offset_start: 12, offset_end: 12, preview: "Metadata + Salt + Nonce", authenticated_as_aad: true },
      { id: "ciphertext", label: "Ciphertext", bytes: 0, offset_start: 12, offset_end: 12, preview: "Encrypted payload", authenticated_as_aad: false },
      { id: "gcm_tag", label: "GCM Tag", bytes: 16, offset_start: 0, offset_end: 16, preview: "16 B Auth Tag", authenticated_as_aad: false }
    ];

    var tabEncrypt = document.getElementById("viz-tab-encrypt");
    var tabDecrypt = document.getElementById("viz-tab-decrypt");
    var encPanel = document.getElementById("viz-encrypt-panel");
    var decPanel = document.getElementById("viz-decrypt-panel");
    var viewBeginnerBtn = document.getElementById("viz-view-beginner");
    var viewTechBtn = document.getElementById("viz-view-technical");

    var encForm = document.getElementById("viz-encrypt-form");
    var encInput = document.getElementById("viz-enc-file-input");
    var encDropzone = document.getElementById("viz-enc-dropzone");
    var encBrowseBtn = document.getElementById("viz-enc-browse-btn");
    var encReplaceBtn = document.getElementById("viz-enc-replace-btn");
    var encRemoveBtn = document.getElementById("viz-enc-remove-btn");
    var encMeta = document.getElementById("viz-enc-meta");
    var encNameEl = document.getElementById("viz-enc-file-name");
    var encSizeEl = document.getElementById("viz-enc-file-size");
    var encExtEl = document.getElementById("viz-enc-file-ext");
    var encTypeEl = document.getElementById("viz-enc-file-type");
    var encPw = document.getElementById("viz-enc-password");
    var encConfirm = document.getElementById("viz-enc-confirm");
    var encSubmit = document.getElementById("viz-enc-submit");

    var decForm = document.getElementById("viz-decrypt-form");
    var decInput = document.getElementById("viz-dec-file-input");
    var decDropzone = document.getElementById("viz-dec-dropzone");
    var decBrowseBtn = document.getElementById("viz-dec-browse-btn");
    var decReplaceBtn = document.getElementById("viz-dec-replace-btn");
    var decRemoveBtn = document.getElementById("viz-dec-remove-btn");
    var decMeta = document.getElementById("viz-dec-meta");
    var decNameEl = document.getElementById("viz-dec-file-name");
    var decSizeEl = document.getElementById("viz-dec-file-size");
    var decExtEl = document.getElementById("viz-dec-file-ext");
    var decSourceEl = document.getElementById("viz-dec-file-source");
    var decPw = document.getElementById("viz-dec-password");
    var decSubmit = document.getElementById("viz-dec-submit");

    var statusEls = {
      box: document.getElementById("viz-status"),
      icon: document.getElementById("viz-status-icon"),
      title: document.getElementById("viz-status-title"),
      message: document.getElementById("viz-status-message")
    };

    var progressSummary = document.getElementById("viz-progress-summary");
    var progressBar = document.getElementById("viz-progress-bar");
    var progressFill = document.getElementById("viz-progress-fill");
    var prevStepBtn = document.getElementById("viz-prev-step-btn");
    var nextStepBtn = document.getElementById("viz-next-step-btn");
    var walkthroughCounter = document.getElementById("viz-walkthrough-counter");

    var timelineHeading = document.getElementById("viz-timeline-heading");
    var stepListEl = document.getElementById("viz-step-list");
    var detailStepNumEl = document.getElementById("viz-detail-step-num");
    var detailTitleEl = document.getElementById("viz-detail-title");
    var detailStatusBadge = document.getElementById("viz-detail-status-badge");
    var detailSummaryEl = document.getElementById("viz-detail-summary");
    var detailViewTag = document.getElementById("viz-detail-view-tag");
    var detailExplanationEl = document.getElementById("viz-detail-explanation");
    var detailMetricsEl = document.getElementById("viz-detail-metrics");
    var techDeepCopyEl = document.getElementById("viz-tech-deep-copy");
    var techDetailsEl = document.getElementById("viz-tech-details");

    var containerTotalEl = document.getElementById("viz-container-total");
    var containerBarsEl = document.getElementById("viz-container-bars");
    var headerJsonPre = document.getElementById("viz-header-json-pre");
    var headerJsonDetails = document.getElementById("viz-header-json-details");

    var outcomeCard = document.getElementById("viz-outcome-card");
    var outcomeHeading = document.getElementById("viz-outcome-heading");
    var outcomeCopy = document.getElementById("viz-outcome-copy");
    var outcomeBadge = document.getElementById("viz-outcome-badge");
    var downloadBtn = document.getElementById("viz-download-btn");
    var sendToDecryptBtn = document.getElementById("viz-send-to-decrypt-btn");

    var state = {
      mode: "encrypt",
      detailView: "beginner",
      activeStepIndex: 0,
      busy: false,
      encFile: null,
      decFile: null,
      encResult: null,
      decResult: null,
      encBytes: null,
      encDownloadName: null,
      decBytes: null,
      decDownloadName: null
    };

    function decodeBase64Bytes(b64) {
      var binary = window.atob(b64);
      var bytes = new Uint8Array(binary.length);
      for (var i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    }

    function statusMeta(status) {
      if (status === "completed") {
        return { tag: "[DONE]", cls: "is-ok", stepCls: "is-done" };
      }
      if (status === "failed") {
        return { tag: "[FAILED]", cls: "is-danger", stepCls: "is-failed" };
      }
      if (status === "blocked") {
        return { tag: "[BLOCKED]", cls: "is-warn", stepCls: "is-blocked" };
      }
      if (status === "skipped") {
        return { tag: "[SKIPPED]", cls: "is-warn", stepCls: "is-blocked" };
      }
      return { tag: "[READY]", cls: "is-info", stepCls: "is-pending" };
    }

    function currentPipelineData() {
      if (state.mode === "encrypt") {
        return state.encResult;
      }
      return state.decResult;
    }

    function currentSteps() {
      var data = currentPipelineData();
      if (data && Array.isArray(data.steps) && data.steps.length > 0) {
        return data.steps;
      }
      return state.mode === "encrypt" ? ENCRYPT_BLUEPRINT : DECRYPT_BLUEPRINT;
    }

    function renderModeTabs() {
      var isEnc = state.mode === "encrypt";
      tabEncrypt.classList.toggle("is-active", isEnc);
      tabEncrypt.setAttribute("aria-selected", String(isEnc));
      tabDecrypt.classList.toggle("is-active", !isEnc);
      tabDecrypt.setAttribute("aria-selected", String(!isEnc));
      encPanel.hidden = !isEnc;
      decPanel.hidden = isEnc;
      timelineHeading.textContent = isEnc ? "Encryption Stages (7 Steps)" : "Decryption Stages (8 Steps)";
    }

    function renderDetailViewToggle() {
      var isBeg = state.detailView === "beginner";
      viewBeginnerBtn.classList.toggle("is-active", isBeg);
      viewBeginnerBtn.setAttribute("aria-pressed", String(isBeg));
      viewTechBtn.classList.toggle("is-active", !isBeg);
      viewTechBtn.setAttribute("aria-pressed", String(!isBeg));
      if (techDetailsEl && !isBeg) {
        techDetailsEl.open = true;
      }
      if (headerJsonDetails && !isBeg && currentPipelineData() && currentPipelineData().container) {
        headerJsonDetails.open = true;
      }
    }

    function renderProgress() {
      var steps = currentSteps();
      var total = steps.length;
      var completedCount = 0;
      var failedStep = null;
      for (var i = 0; i < steps.length; i += 1) {
        if (steps[i].status === "completed") {
          completedCount += 1;
        } else if (steps[i].status === "failed" && failedStep === null) {
          failedStep = steps[i];
        }
      }

      var data = currentPipelineData();
      var pct = total > 0 ? Math.round((completedCount / total) * 100) : 0;
      progressBar.setAttribute("aria-valuemax", String(total));
      progressBar.setAttribute("aria-valuenow", String(completedCount));
      progressFill.style.width = pct + "%";
      progressFill.classList.toggle("is-failed", Boolean(failedStep));

      if (!data) {
        progressSummary.textContent =
          "Blueprint ready (" + total + " stages). Submit a file and password to run real cryptography.";
      } else if (failedStep) {
        progressSummary.textContent =
          "Halted at Step " + failedStep.step + " (" + (data.failure_code || "FAILED") + ") — " +
          completedCount + " of " + total + " stages completed.";
      } else {
        var elapsed = typeof data.elapsed_ms === "number" ? " in " + data.elapsed_ms.toFixed(2) + " ms" : "";
        progressSummary.textContent =
          completedCount + " of " + total + " stages completed" + elapsed + ".";
      }

      if (state.activeStepIndex >= total) {
        state.activeStepIndex = 0;
      }
      walkthroughCounter.textContent = "Step " + (state.activeStepIndex + 1) + " of " + total;
      prevStepBtn.disabled = state.activeStepIndex <= 0;
      nextStepBtn.disabled = state.activeStepIndex >= total - 1;
    }

    function renderStepList() {
      var steps = currentSteps();
      stepListEl.textContent = "";

      for (var i = 0; i < steps.length; i += 1) {
        (function (idx, step) {
          var meta = statusMeta(step.status);
          var li = document.createElement("li");
          li.className = "viz-step-item";

          var btn = document.createElement("button");
          btn.type = "button";
          btn.className = "viz-step-btn " + meta.stepCls + (idx === state.activeStepIndex ? " is-selected" : "");
          btn.setAttribute("data-viz-step", String(step.step));
          if (idx === state.activeStepIndex) {
            btn.setAttribute("aria-current", "step");
          }

          var topRow = document.createElement("div");
          topRow.className = "viz-step-top";

          var numSpan = document.createElement("span");
          numSpan.className = "viz-step-badge-num mono";
          numSpan.textContent = String(step.step);

          var titleSpan = document.createElement("span");
          titleSpan.className = "viz-step-btn-title";
          titleSpan.textContent = step.title;

          var stateSpan = document.createElement("span");
          stateSpan.className = "dash-badge " + meta.cls;
          stateSpan.textContent = meta.tag;

          topRow.appendChild(numSpan);
          topRow.appendChild(titleSpan);
          topRow.appendChild(stateSpan);

          var sumEl = document.createElement("span");
          sumEl.className = "viz-step-btn-summary";
          sumEl.textContent = step.summary;

          btn.appendChild(topRow);
          btn.appendChild(sumEl);
          btn.addEventListener("click", function () {
            state.activeStepIndex = idx;
            renderAll();
          });

          li.appendChild(btn);
          stepListEl.appendChild(li);
        })(i, steps[i]);
      }
    }

    function renderInspector() {
      var steps = currentSteps();
      var step = steps[state.activeStepIndex] || steps[0];
      var meta = statusMeta(step.status);

      detailStepNumEl.textContent = "Step " + step.step + " of " + steps.length;
      detailTitleEl.textContent = step.title;
      detailStatusBadge.className = "dash-badge " + meta.cls;
      detailStatusBadge.textContent = meta.tag;
      detailSummaryEl.textContent = step.summary;

      if (state.detailView === "technical") {
        detailViewTag.textContent = "Technical View";
        detailExplanationEl.textContent = step.technical_explanation;
      } else {
        detailViewTag.textContent = "Beginner View";
        detailExplanationEl.textContent = step.beginner_explanation;
      }
      techDeepCopyEl.textContent = step.technical_explanation;

      detailMetricsEl.textContent = "";
      var details = Array.isArray(step.details) ? step.details : [];
      for (var i = 0; i < details.length; i += 1) {
        var box = document.createElement("div");
        box.className = "auth-meta-item";
        var dt = document.createElement("dt");
        dt.textContent = details[i].label;
        var dd = document.createElement("dd");
        dd.className = "mono";
        dd.textContent = details[i].value;
        box.appendChild(dt);
        box.appendChild(dd);
        detailMetricsEl.appendChild(box);
      }
    }

    function renderContainer() {
      var data = currentPipelineData();
      var container = data && data.container ? data.container : null;
      var segments = container && Array.isArray(container.segments) ? container.segments : DEFAULT_CONTAINER_SEGMENTS;

      containerTotalEl.textContent = container
        ? container.total_bytes.toLocaleString("en-US") + " total bytes"
        : "Blueprint (.cryptx v1)";

      containerBarsEl.textContent = "";
      for (var i = 0; i < segments.length; i += 1) {
        var seg = segments[i];
        var card = document.createElement("div");
        card.className = "viz-segment-card " + (seg.authenticated_as_aad ? "is-aad" : "is-payload");
        card.setAttribute("role", "listitem");

        var head = document.createElement("div");
        head.className = "viz-segment-head";
        var name = document.createElement("strong");
        name.textContent = seg.label;
        var tag = document.createElement("span");
        tag.className = "meta-badge mono";
        tag.textContent = seg.authenticated_as_aad ? "AAD" : (seg.id === "gcm_tag" ? "16B TAG" : "AES-GCM");
        head.appendChild(name);
        head.appendChild(tag);

        var prev = document.createElement("p");
        prev.className = "viz-segment-preview mono";
        prev.textContent = seg.preview;

        var offset = document.createElement("p");
        offset.className = "viz-segment-offset mono";
        offset.textContent = container
          ? "[" + seg.offset_start + " .. " + seg.offset_end + ") (" + seg.bytes + " B)"
          : "Container field";

        card.appendChild(head);
        card.appendChild(prev);
        card.appendChild(offset);
        containerBarsEl.appendChild(card);
      }

      if (container && container.header_metadata) {
        headerJsonPre.textContent = JSON.stringify(container.header_metadata, null, 2);
      } else if (data && data.prefix_diagnostics) {
        headerJsonPre.textContent =
          "Header parsing rejected pre-KDF:\n" + JSON.stringify(data.prefix_diagnostics, null, 2);
      } else {
        headerJsonPre.textContent =
          "Run Encryption or Decryption above to inspect real serialized header JSON metadata.";
      }
    }

    function renderOutcome() {
      var isEnc = state.mode === "encrypt";
      downloadBtn.hidden = true;
      sendToDecryptBtn.hidden = true;

      if (isEnc) {
        if (!state.encResult || !state.encBytes) {
          outcomeCard.hidden = true;
          return;
        }
        outcomeCard.hidden = false;
        outcomeHeading.textContent = "Encrypted Package Ready";
        outcomeCopy.textContent =
          'Generated "' + state.encDownloadName + '" (' + CX.formatBytes(state.encBytes.length) +
          ") using Argon2id + AES-256-GCM. Download the package below or test decrypting it.";
        outcomeBadge.className = "dash-badge is-ok";
        outcomeBadge.textContent = "[STEP 7 READY]";
        downloadBtn.textContent = "Download .cryptx File";
        downloadBtn.hidden = false;
        sendToDecryptBtn.hidden = false;
        return;
      }

      if (!state.decResult) {
        outcomeCard.hidden = true;
        return;
      }

      if (state.decResult.outcome === "success" && state.decBytes) {
        outcomeCard.hidden = false;
        outcomeHeading.textContent = "Authentication Passed · Original File Recovered";
        outcomeCopy.textContent =
          'AES-256-GCM verified integrity and restored "' + state.decDownloadName + '" (' +
          CX.formatBytes(state.decBytes.length) + ").";
        outcomeBadge.className = "dash-badge is-ok";
        outcomeBadge.textContent = "[AUTHENTICATED]";
        downloadBtn.textContent = "Download Original File";
        downloadBtn.hidden = false;
      } else {
        outcomeCard.hidden = false;
        outcomeHeading.textContent = "Decryption Blocked · Zero Plaintext Released";
        outcomeCopy.textContent =
          (state.decResult.failure_message || "Verification failed.") +
          " Unauthenticated bytes are never released or downloadable.";
        outcomeBadge.className = "dash-badge is-danger";
        outcomeBadge.textContent = "[" + (state.decResult.failure_code || "FAILED") + "]";
        downloadBtn.hidden = true;
      }
    }

    function renderAll() {
      renderModeTabs();
      renderDetailViewToggle();
      renderProgress();
      renderStepList();
      renderInspector();
      renderContainer();
      renderOutcome();
    }

    function switchMode(newMode) {
      if (state.mode === newMode) {
        return;
      }
      state.mode = newMode;
      var steps = currentSteps();
      if (state.activeStepIndex >= steps.length) {
        state.activeStepIndex = 0;
      } else {
        state.activeStepIndex = 0;
        var data = currentPipelineData();
        if (data && data.outcome === "failed" && typeof data.failed_stage === "number") {
          state.activeStepIndex = Math.max(0, Math.min(steps.length - 1, data.failed_stage - 1));
        } else if (data && data.outcome === "success") {
          state.activeStepIndex = steps.length - 1;
        }
      }
      CX.clearStatus(statusEls);
      renderAll();
    }

    tabEncrypt.addEventListener("click", function () {
      switchMode("encrypt");
    });

    tabDecrypt.addEventListener("click", function () {
      switchMode("decrypt");
    });

    viewBeginnerBtn.addEventListener("click", function () {
      state.detailView = "beginner";
      renderAll();
    });

    viewTechBtn.addEventListener("click", function () {
      state.detailView = "technical";
      renderAll();
    });

    prevStepBtn.addEventListener("click", function () {
      if (state.activeStepIndex > 0) {
        state.activeStepIndex -= 1;
        renderAll();
      }
    });

    nextStepBtn.addEventListener("click", function () {
      var steps = currentSteps();
      if (state.activeStepIndex < steps.length - 1) {
        state.activeStepIndex += 1;
        renderAll();
      }
    });

    function setBusy(busy, label) {
      state.busy = busy;
      encSubmit.disabled = busy;
      decSubmit.disabled = busy;
      if (busy) {
        if (state.mode === "encrypt") {
          encSubmit.textContent = label || "Running Cryptography...";
        } else {
          decSubmit.textContent = label || "Verifying & Decrypting...";
        }
      } else {
        encSubmit.textContent = "Encrypt & Visualize Pipeline";
        decSubmit.textContent = "Decrypt & Verify Pipeline";
      }
    }

    function focusErrorAlert(title, message) {
      statusEls.box.setAttribute("role", "alert");
      CX.renderStatus(statusEls, "error", title, message);
      statusEls.box.focus();
    }

    CX.bindDropzone({
      dropzone: encDropzone,
      input: encInput,
      browseBtn: encBrowseBtn,
      replaceBtn: encReplaceBtn,
      removeBtn: encRemoveBtn,
      onSelect: function (file) {
        state.encFile = file;
        encNameEl.textContent = file.name;
        encSizeEl.textContent = CX.formatBytes(file.size);
        encExtEl.textContent = "Ext: " + CX.getFileExtension(file.name);
        encTypeEl.textContent = file.type || "application/octet-stream";
        encMeta.hidden = false;
        CX.clearStatus(statusEls);
        if (file.size > CX.MAX_PLAINTEXT_BYTES) {
          focusErrorAlert(
            "File Too Large (FILE_TOO_LARGE)",
            'Selected file exceeds the 20 MiB plaintext upload limit.'
          );
        }
      },
      onClear: function () {
        state.encFile = null;
        encMeta.hidden = true;
        CX.clearStatus(statusEls);
      }
    });

    CX.bindDropzone({
      dropzone: decDropzone,
      input: decInput,
      browseBtn: decBrowseBtn,
      replaceBtn: decReplaceBtn,
      removeBtn: decRemoveBtn,
      onSelect: function (file) {
        state.decFile = file;
        decNameEl.textContent = file.name;
        decSizeEl.textContent = CX.formatBytes(file.size);
        decExtEl.textContent = "Ext: " + CX.getFileExtension(file.name);
        decSourceEl.textContent = "Selected from device";
        decMeta.hidden = false;
        CX.clearStatus(statusEls);
      },
      onClear: function () {
        state.decFile = null;
        decMeta.hidden = true;
        CX.clearStatus(statusEls);
      }
    });

    encForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (state.busy) {
        return;
      }

      if (!state.encFile) {
        focusErrorAlert("No File Selected (NO_FILE)", "Choose a plaintext file before running encryption.");
        return;
      }
      if (state.encFile.size > CX.MAX_PLAINTEXT_BYTES) {
        focusErrorAlert("File Too Large (FILE_TOO_LARGE)", "Selected file exceeds the 20 MiB limit.");
        return;
      }

      var pw = encPw.value;
      var confirm = encConfirm.value;
      var byteLen = CX.utf8ByteLength(pw);
      if (pw.length < CX.MIN_PASSWORD_CHARS) {
        focusErrorAlert("Password Too Short (INVALID_PASSWORD)", "Use at least 12 characters.");
        return;
      }
      if (byteLen > CX.MAX_PASSWORD_BYTES) {
        focusErrorAlert("Password Too Long (INVALID_PASSWORD)", "Password must not exceed 1,024 UTF-8 bytes.");
        return;
      }
      if (pw !== confirm) {
        focusErrorAlert("Password Mismatch", "Confirm password does not match.");
        return;
      }

      var formData = new FormData();
      formData.append("file", state.encFile, state.encFile.name);
      formData.append("password", pw);

      setBusy(true, "Encrypting via Argon2id + AES-GCM...");
      statusEls.box.setAttribute("role", "status");
      CX.renderStatus(
        statusEls,
        "info",
        "Running Backend Cryptography",
        "Generating CSPRNG salt and nonce, running Argon2id key derivation, and encrypting with AES-256-GCM."
      );

      try {
        var res = await fetch("/api/visualizer/encrypt", {
          method: "POST",
          body: formData,
          cache: "no-store"
        });
        var data = await res.json().catch(function () { return null; });
        if (!res.ok || !data || !data.success) {
          var errCode = (data && data.error && data.error.code) || "REQUEST_FAILED";
          var errMsg = (data && data.error && data.error.message) || ("HTTP " + res.status);
          focusErrorAlert("Encryption Failed (" + errCode + ")", errMsg);
          return;
        }

        state.encResult = data.visualization;
        state.encBytes = decodeBase64Bytes(data.package_base64);
        state.encDownloadName = data.download_filename || (state.encFile.name + ".cryptx");
        state.activeStepIndex = state.encResult.steps.length - 1;

        statusEls.box.setAttribute("role", "status");
        CX.renderStatus(
          statusEls,
          "success",
          "Encryption Pipeline Completed",
          'Real .cryptx container "' + state.encDownloadName + '" generated in ' +
            state.encResult.elapsed_ms.toFixed(2) + " ms. Inspect any stage below or download the package."
        );
        renderAll();
      } catch (_err) {
        focusErrorAlert("Connection Error", "Unable to reach the CryptX backend visualizer endpoint.");
      } finally {
        CX.clearPasswordInput(encPw);
        CX.clearPasswordInput(encConfirm);
        setBusy(false);
      }
    });

    decForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (state.busy) {
        return;
      }

      if (!state.decFile) {
        focusErrorAlert("No Package Selected (NO_FILE)", "Choose or load a .cryptx package first.");
        return;
      }
      if (!state.decFile.name.toLowerCase().endsWith(".cryptx")) {
        focusErrorAlert("Invalid Package (INVALID_PACKAGE)", 'Expected a ".cryptx" encrypted container.');
        return;
      }
      if (state.decFile.size > CX.MAX_PACKAGE_BYTES) {
        focusErrorAlert("Package Too Large (FILE_TOO_LARGE)", "Uploaded .cryptx package exceeds maximum size.");
        return;
      }

      var pw = decPw.value;
      var byteLen = CX.utf8ByteLength(pw);
      if (byteLen === 0) {
        focusErrorAlert("Password Required (INVALID_PASSWORD)", "Enter the decryption password.");
        return;
      }
      if (byteLen > CX.MAX_PASSWORD_BYTES) {
        focusErrorAlert("Password Too Long (INVALID_PASSWORD)", "Password exceeds 1,024 UTF-8 bytes.");
        return;
      }

      state.decBytes = null;
      state.decDownloadName = null;

      var formData = new FormData();
      formData.append("file", state.decFile, state.decFile.name);
      formData.append("password", pw);

      setBusy(true, "Verifying Container & Decrypting...");
      statusEls.box.setAttribute("role", "status");
      CX.renderStatus(
        statusEls,
        "info",
        "Running Backend Verification",
        "Validating container prefix, parsing header metadata, deriving Argon2id key, and verifying AES-GCM tag."
      );

      try {
        var res = await fetch("/api/visualizer/decrypt", {
          method: "POST",
          body: formData,
          cache: "no-store"
        });
        var data = await res.json().catch(function () { return null; });
        if (data && data.visualization) {
          state.decResult = data.visualization;
        }

        if (!res.ok || !data || !data.success) {
          var errCode = (data && data.error && data.error.code) || "DECRYPTION_FAILED";
          var errMsg = (data && data.error && data.error.message) || "Verification failed.";
          if (state.decResult && typeof state.decResult.failed_stage === "number") {
            state.activeStepIndex = Math.max(0, state.decResult.failed_stage - 1);
          }
          renderAll();
          focusErrorAlert("Decryption Halted (" + errCode + ")", errMsg);
          return;
        }

        state.decBytes = decodeBase64Bytes(data.plaintext_base64);
        state.decDownloadName = data.download_filename || "decrypted-file";
        state.activeStepIndex = state.decResult.steps.length - 1;

        statusEls.box.setAttribute("role", "status");
        CX.renderStatus(
          statusEls,
          "success",
          "Decryption & Authentication Verified",
          'Restored "' + state.decDownloadName + '" (' + CX.formatBytes(state.decBytes.length) +
            ") cleanly after full AES-GCM tag validation."
        );
        renderAll();
      } catch (_err) {
        focusErrorAlert("Connection Error", "Unable to reach the CryptX backend visualizer endpoint.");
      } finally {
        CX.clearPasswordInput(decPw);
        setBusy(false);
      }
    });

    downloadBtn.addEventListener("click", function () {
      if (state.mode === "encrypt" && state.encBytes && state.encDownloadName) {
        CX.triggerBlobDownload(
          new Blob([state.encBytes], { type: "application/octet-stream" }),
          state.encDownloadName
        );
      } else if (state.mode === "decrypt" && state.decBytes && state.decDownloadName) {
        CX.triggerBlobDownload(
          new Blob([state.decBytes], { type: "application/octet-stream" }),
          state.decDownloadName
        );
      }
    });

    sendToDecryptBtn.addEventListener("click", function () {
      if (!state.encBytes || !state.encDownloadName || typeof File === "undefined") {
        return;
      }
      var pkgFile = new File([state.encBytes], state.encDownloadName, { type: "application/octet-stream" });
      state.decFile = pkgFile;
      state.decResult = null;
      state.decBytes = null;
      state.decDownloadName = null;
      decNameEl.textContent = pkgFile.name;
      decSizeEl.textContent = CX.formatBytes(pkgFile.size);
      decExtEl.textContent = "Ext: .cryptx";
      decSourceEl.textContent = "Loaded from Step 7";
      decMeta.hidden = false;
      switchMode("decrypt");
      statusEls.box.setAttribute("role", "status");
      CX.renderStatus(
        statusEls,
        "info",
        "Package Loaded for Decryption Walkthrough",
        'Enter the encryption password to watch the 8 decryption verification steps run on "' + pkgFile.name + '".'
      );
      decPw.focus();
    });

    renderAll();
  });
})();
