"use strict";

(function () {
  var listEl = document.getElementById("invitations-list");
  if (!listEl) return;

  var state = { page: 1, perPage: 10, busy: false };
  var totalBadge = document.getElementById("inv-total-badge");
  var refreshBtn = document.getElementById("inv-refresh-btn");
  var banner = document.getElementById("inv-banner");
  var bannerLabel = document.getElementById("inv-banner-label");
  var bannerMsg = document.getElementById("inv-banner-message");
  var loadingBox = document.getElementById("inv-loading-box");
  var emptyBox = document.getElementById("inv-empty-box");
  var paginationBar = document.getElementById("inv-pagination");
  var pageInfo = document.getElementById("inv-page-info");
  var prevBtn = document.getElementById("inv-prev-btn");
  var nextBtn = document.getElementById("inv-next-btn");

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

  function formatBytes(num) {
    if (typeof num !== "number" || num < 0) return "Hidden until verified";
    if (num < 1024) return num + " B";
    if (num < 1024 * 1024) return (num / 1024).toFixed(1) + " KiB";
    return (num / (1024 * 1024)).toFixed(2) + " MiB";
  }

  function makeBadge(text, tone) {
    var span = document.createElement("span");
    span.className = "dash-badge" + (tone ? " " + tone : "");
    span.textContent = text;
    return span;
  }

  function statusTone(st) {
    if (st === "verified" || st === "password_unlocked") return "is-ok";
    if (st === "pending" || st === "pending_confirmation") return "is-warn";
    if (st === "revoked" || st === "expired" || st === "unavailable" || st === "delivery_failed") {
      return "is-danger";
    }
    return "is-info";
  }

  function addMeta(parent, label, value) {
    var wrap = document.createElement("div");
    var dt = document.createElement("dt");
    dt.textContent = label;
    var dd = document.createElement("dd");
    dd.className = "mono";
    dd.textContent = value;
    wrap.appendChild(dt);
    wrap.appendChild(dd);
    parent.appendChild(wrap);
  }

  async function loadInvitations() {
    loadingBox.hidden = false;
    try {
      var res = await fetch(
        "/api/invitations?page=" + state.page + "&per_page=" + state.perPage,
        { credentials: "same-origin" }
      );
      var data = await res.json();
      loadingBox.hidden = true;
      if (!res.ok || !data.success) {
        showStatus("is-error", (data && data.error && data.error.code) || "ERROR", (data && data.error && data.error.message) || "Unable to load invitations.");
        return;
      }

      listEl.textContent = "";
      totalBadge.textContent = data.pagination.total + " invitation(s)";
      if (!data.invitations || data.invitations.length === 0) {
        emptyBox.hidden = false;
        paginationBar.hidden = true;
        return;
      }
      emptyBox.hidden = true;

      data.invitations.forEach(function (inv) {
        var card = document.createElement("article");
        card.className = "dash-card";

        var header = document.createElement("div");
        header.className = "dash-card-header";
        var title = document.createElement("h3");
        title.className = "dash-card-title mono";
        title.textContent = inv.original_filename;

        var badges = document.createElement("div");
        badges.className = "badge-row";
        badges.appendChild(makeBadge(inv.effective_status, statusTone(inv.effective_status)));
        badges.appendChild(makeBadge(inv.verification_status, statusTone(inv.verification_status)));
        badges.appendChild(makeBadge(inv.allow_view ? "View" : "No View", inv.allow_view ? "is-ok" : "is-warn"));
        badges.appendChild(makeBadge(inv.allow_download ? "Download" : "No DL", inv.allow_download ? "is-info" : "is-warn"));
        header.appendChild(title);
        header.appendChild(badges);
        card.appendChild(header);

        var grid = document.createElement("dl");
        grid.className = "auth-meta-grid";
        addMeta(grid, "Sender", inv.sender_email || "Disclosed after confirmation");
        addMeta(grid, "File Size", formatBytes(inv.original_file_size));
        addMeta(grid, "Expires (UTC)", inv.expires_at);
        addMeta(grid, "Last Access", inv.last_access_at || "None");
        card.appendChild(grid);

        var isOpenable =
          inv.file_storage_status === "active" &&
          (inv.effective_status === "pending" || inv.effective_status === "verified");
        if (isOpenable) {
          var row = document.createElement("div");
          row.className = "action-row";
          var openBtn = document.createElement("button");
          openBtn.type = "button";
          openBtn.className = "btn btn-primary btn-sm";
          openBtn.textContent =
            inv.effective_status === "verified" ? "Open Protected Gate" : "Confirm & Open Gate";
          openBtn.setAttribute("data-open-invitation", inv.id);
          openBtn.addEventListener("click", function () {
            openInvitation(inv.id, openBtn);
          });
          row.appendChild(openBtn);
          card.appendChild(row);
        }

        listEl.appendChild(card);
      });

      if (data.pagination.total_pages > 1) {
        paginationBar.hidden = false;
        pageInfo.textContent = "Page " + data.pagination.page + " of " + data.pagination.total_pages;
        prevBtn.disabled = data.pagination.page <= 1;
        nextBtn.disabled = data.pagination.page >= data.pagination.total_pages;
      } else {
        paginationBar.hidden = true;
      }
    } catch (_err) {
      loadingBox.hidden = true;
      showStatus("is-error", "NETWORK_ERROR", "Unable to reach server.");
    }
  }

  async function openInvitation(shareId, btn) {
    if (state.busy) return;
    state.busy = true;
    btn.disabled = true;
    showStatus("is-info", "Opening", "Verifying recipient access grant...");
    try {
      var res = await fetch("/api/invitations/" + encodeURIComponent(shareId) + "/open", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        credentials: "same-origin",
        body: JSON.stringify({}),
      });
      var data = await res.json();
      if (!res.ok || !data.success) {
        showStatus("is-error", (data && data.error && data.error.code) || "OPEN_FAILED", (data && data.error && data.error.message) || "Cannot open invitation.");
        state.busy = false;
        btn.disabled = false;
        await loadInvitations();
        return;
      }
      window.location.assign(data.redirect_url || "/share/access");
    } catch (_err) {
      showStatus("is-error", "NETWORK_ERROR", "Unable to open invitation.");
      state.busy = false;
      btn.disabled = false;
    }
  }

  if (refreshBtn) refreshBtn.addEventListener("click", loadInvitations);
  if (prevBtn) prevBtn.addEventListener("click", function () { if (state.page > 1) { state.page -= 1; loadInvitations(); } });
  if (nextBtn) nextBtn.addEventListener("click", function () { state.page += 1; loadInvitations(); });

  loadInvitations();
})();
