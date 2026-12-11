"use strict";

(function () {
  var listEl = document.getElementById("shared-files-list");
  if (!listEl) return;

  var state = {
    filesPage: 1,
    filesPerPage: 10,
    selectedFileId: null,
    recipientsPage: 1,
    eventsPage: 1,
    busy: false,
    confirmDeleteFileId: null,
  };

  var totalBadge = document.getElementById("shared-total-badge");
  var refreshBtn = document.getElementById("shared-refresh-btn");
  var banner = document.getElementById("shared-banner");
  var bannerLabel = document.getElementById("shared-banner-label");
  var bannerMsg = document.getElementById("shared-banner-message");
  var loadingBox = document.getElementById("shared-loading-box");
  var emptyBox = document.getElementById("shared-empty-box");
  var paginationBar = document.getElementById("shared-pagination");
  var pageInfo = document.getElementById("shared-page-info");
  var prevBtn = document.getElementById("shared-prev-btn");
  var nextBtn = document.getElementById("shared-next-btn");

  var detailPlaceholder = document.getElementById("detail-placeholder");
  var detailContent = document.getElementById("detail-content");
  var detailMetaGrid = document.getElementById("detail-meta-grid");
  var reissueBox = document.getElementById("detail-reissue-box");
  var reissueText = document.getElementById("detail-reissue-text");
  var recipsList = document.getElementById("detail-recipients-list");
  var recipsPagination = document.getElementById("detail-recipients-pagination");
  var recipsPageInfo = document.getElementById("detail-recipients-page-info");
  var recipsPrevBtn = document.getElementById("detail-recips-prev");
  var recipsNextBtn = document.getElementById("detail-recips-next");
  var addSection = document.getElementById("detail-add-recipient-section");
  var addForm = document.getElementById("detail-add-recipient-form");
  var eventsList = document.getElementById("detail-events-list");
  var eventsPagination = document.getElementById("detail-events-pagination");
  var eventsPageInfo = document.getElementById("detail-events-page-info");
  var eventsPrevBtn = document.getElementById("detail-events-prev");
  var eventsNextBtn = document.getElementById("detail-events-next");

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
    if (typeof num !== "number" || num < 0) return "—";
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
    if (st === "active" || st === "verified" || st === "delivered") return "is-ok";
    if (st === "pending" || st === "dev_outbox" || st === "deleting") return "is-warn";
    if (st === "revoked" || st === "deleted" || st === "expired" || st === "delivery_failed" || st === "failed") {
      return "is-danger";
    }
    return "is-info";
  }

  async function apiJson(url, options) {
    var opts = options || {};
    var headers = Object.assign({}, opts.headers || {});
    if (opts.method && opts.method !== "GET") {
      headers["X-CSRF-Token"] = getCsrfToken();
      if (opts.body && typeof opts.body === "object" && !(opts.body instanceof FormData)) {
        headers["Content-Type"] = "application/json";
        opts.body = JSON.stringify(opts.body);
      }
    }
    opts.headers = headers;
    opts.credentials = "same-origin";

    var res = await fetch(url, opts);
    var data = null;
    try {
      data = await res.json();
    } catch (_e) {
      data = null;
    }
    if (!res.ok || !data || data.success !== true) {
      var err = new Error((data && data.error && data.error.message) || "Request failed.");
      err.code = (data && data.error && data.error.code) || "DASHBOARD_ERROR";
      err.payload = data;
      throw err;
    }
    return data;
  }

  function addMetaItem(parent, label, value) {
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

  function renderFiles(files, pagination) {
    loadingBox.hidden = true;
    listEl.textContent = "";
    totalBadge.textContent = pagination.total + " shared file(s)";

    if (!files || files.length === 0) {
      emptyBox.hidden = false;
      paginationBar.hidden = true;
      return;
    }
    emptyBox.hidden = true;

    files.forEach(function (item) {
      var card = document.createElement("article");
      card.className =
        "dash-card" + (state.selectedFileId === item.id ? " is-selected" : "");

      var header = document.createElement("div");
      header.className = "dash-card-header";
      var title = document.createElement("h3");
      title.className = "dash-card-title mono";
      title.textContent = item.original_filename;

      var badges = document.createElement("div");
      badges.className = "badge-row";
      badges.appendChild(makeBadge(item.effective_state, statusTone(item.effective_state)));
      badges.appendChild(makeBadge(item.recipient_count + " recipients", "is-info"));
      if (item.any_view) badges.appendChild(makeBadge("View", "is-ok"));
      if (item.any_download) badges.appendChild(makeBadge("Download", "is-info"));
      header.appendChild(title);
      header.appendChild(badges);
      card.appendChild(header);

      var grid = document.createElement("dl");
      grid.className = "auth-meta-grid";
      addMetaItem(grid, "Original Size", formatBytes(item.original_file_size));
      addMetaItem(grid, "Created (UTC)", item.created_at);
      addMetaItem(grid, "Delivery Status", item.delivery_summary);
      addMetaItem(grid, "Latest Expiry", item.latest_expiry_at || "—");
      card.appendChild(grid);

      var actions = document.createElement("div");
      actions.className = "action-row";

      var inspectBtn = document.createElement("button");
      inspectBtn.type = "button";
      inspectBtn.className = "btn btn-secondary btn-sm";
      inspectBtn.textContent = "Inspect Recipients & History";
      inspectBtn.setAttribute("data-inspect-file", item.id);
      inspectBtn.addEventListener("click", function () {
        state.selectedFileId = item.id;
        state.recipientsPage = 1;
        state.eventsPage = 1;
        loadDetail();
        loadFiles();
      });
      actions.appendChild(inspectBtn);

      if (item.storage_status !== "deleted") {
        var delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger btn-sm";
        delBtn.textContent =
          item.storage_status === "deleting" ? "Retry Delete" : "Delete Shared File";
        delBtn.setAttribute("data-delete-prompt", item.id);
        delBtn.addEventListener("click", function () {
          state.confirmDeleteFileId =
            state.confirmDeleteFileId === item.id ? null : item.id;
          renderFiles(files, pagination);
        });
        actions.appendChild(delBtn);
      }
      card.appendChild(actions);

      if (state.confirmDeleteFileId === item.id) {
        var confirmBox = document.createElement("div");
        confirmBox.className = "inline-confirm-box";
        var msg = document.createElement("p");
        msg.className = "status-message";
        msg.textContent =
          "Deleting permanently removes the encrypted package and immediately blocks all recipients. Continue?";
        var confirmActions = document.createElement("div");
        confirmActions.className = "action-row";

        var yesBtn = document.createElement("button");
        yesBtn.type = "button";
        yesBtn.className = "btn btn-danger btn-sm";
        yesBtn.textContent = "Confirm Permanent Delete";
        yesBtn.setAttribute("data-delete-confirm", item.id);
        yesBtn.addEventListener("click", function () {
          deleteFile(item.id, yesBtn);
        });

        var cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "btn btn-secondary btn-sm";
        cancelBtn.textContent = "Cancel";
        cancelBtn.addEventListener("click", function () {
          state.confirmDeleteFileId = null;
          renderFiles(files, pagination);
        });

        confirmActions.appendChild(yesBtn);
        confirmActions.appendChild(cancelBtn);
        confirmBox.appendChild(msg);
        confirmBox.appendChild(confirmActions);
        card.appendChild(confirmBox);
      }

      listEl.appendChild(card);
    });

    if (pagination.total_pages > 1) {
      paginationBar.hidden = false;
      pageInfo.textContent = "Page " + pagination.page + " of " + pagination.total_pages;
      prevBtn.disabled = pagination.page <= 1;
      nextBtn.disabled = pagination.page >= pagination.total_pages;
    } else {
      paginationBar.hidden = true;
    }
  }

  function renderDetail(data) {
    var file = data.file;
    detailPlaceholder.hidden = true;
    detailContent.hidden = false;

    detailMetaGrid.textContent = "";
    addMetaItem(detailMetaGrid, "File", file.original_filename);
    addMetaItem(detailMetaGrid, "Status", file.effective_state + " (" + file.storage_status + ")");
    addMetaItem(detailMetaGrid, "Size", formatBytes(file.original_file_size) + " / pkg " + formatBytes(file.encrypted_file_size));
    addMetaItem(detailMetaGrid, "Last Activity", file.last_activity_at || file.created_at);

    addSection.hidden = file.storage_status !== "active";

    recipsList.textContent = "";
    if (!data.recipients || data.recipients.length === 0) {
      var none = document.createElement("p");
      none.className = "form-hint";
      none.textContent = "No recipient invitations recorded for this file.";
      recipsList.appendChild(none);
    } else {
      data.recipients.forEach(function (r) {
        var box = document.createElement("div");
        box.className = "recipient-item";

        var top = document.createElement("div");
        top.className = "dash-card-header";
        var emailEl = document.createElement("strong");
        emailEl.className = "mono";
        emailEl.textContent = r.recipient_email;
        var bRow = document.createElement("div");
        bRow.className = "badge-row";
        bRow.appendChild(makeBadge(r.effective_status, statusTone(r.effective_status)));
        bRow.appendChild(makeBadge("mail: " + r.delivery_status, statusTone(r.delivery_status)));
        bRow.appendChild(makeBadge(r.allow_view ? "View" : "No View", r.allow_view ? "is-ok" : "is-warn"));
        bRow.appendChild(makeBadge(r.allow_download ? "Download" : "No DL", r.allow_download ? "is-info" : "is-warn"));
        top.appendChild(emailEl);
        top.appendChild(bRow);
        box.appendChild(top);

        var sub = document.createElement("div");
        sub.className = "form-hint mono";
        sub.textContent =
          "Expires: " + r.expires_at + " | Last access: " + (r.last_access_at || "none");
        box.appendChild(sub);

        var canMutate =
          file.storage_status === "active" &&
          r.effective_status !== "revoked" &&
          r.effective_status !== "expired";
        if (canMutate) {
          var controls = document.createElement("div");
          controls.className = "recipient-controls";

          var sel = document.createElement("select");
          sel.className = "input-control";
          sel.setAttribute("aria-label", "Extend expiry for " + r.recipient_email);
          [
            ["7d", "Extend 7d"],
            ["30d", "Extend 30d"],
          ].forEach(function (pair) {
            var opt = document.createElement("option");
            opt.value = pair[0];
            opt.textContent = pair[1];
            sel.appendChild(opt);
          });

          var extBtn = document.createElement("button");
          extBtn.type = "button";
          extBtn.className = "btn btn-secondary btn-sm";
          extBtn.textContent = "Extend Expiry";
          extBtn.addEventListener("click", function () {
            extendExpiry(file.id, r.id, sel.value, extBtn);
          });

          var reissueBtn = document.createElement("button");
          reissueBtn.type = "button";
          reissueBtn.className = "btn btn-secondary btn-sm";
          reissueBtn.textContent = "Reissue Link";
          reissueBtn.addEventListener("click", function () {
            reissueRecipient(file.id, r.id, reissueBtn);
          });

          var revokeBtn = document.createElement("button");
          revokeBtn.type = "button";
          revokeBtn.className = "btn btn-danger btn-sm";
          revokeBtn.textContent = "Revoke";
          revokeBtn.addEventListener("click", function () {
            revokeRecipient(file.id, r.id, revokeBtn);
          });

          controls.appendChild(sel);
          controls.appendChild(extBtn);
          controls.appendChild(reissueBtn);
          controls.appendChild(revokeBtn);
          box.appendChild(controls);
        }
        recipsList.appendChild(box);
      });
    }

    var rPag = data.recipients_pagination;
    if (rPag && rPag.total_pages > 1) {
      recipsPagination.hidden = false;
      recipsPageInfo.textContent = "Recipients " + rPag.page + " / " + rPag.total_pages;
      recipsPrevBtn.disabled = rPag.page <= 1;
      recipsNextBtn.disabled = rPag.page >= rPag.total_pages;
    } else {
      recipsPagination.hidden = true;
    }

    eventsList.textContent = "";
    if (!data.events || data.events.length === 0) {
      var emptyEv = document.createElement("li");
      emptyEv.className = "event-row";
      emptyEv.textContent = "No audit events recorded yet.";
      eventsList.appendChild(emptyEv);
    } else {
      data.events.forEach(function (ev) {
        var li = document.createElement("li");
        li.className = "event-row mono";
        li.textContent =
          ev.created_at +
          " · " +
          ev.event_type +
          " (" +
          ev.outcome +
          ")" +
          (ev.reason_code ? " [" + ev.reason_code + "]" : "") +
          (ev.actor_email ? " · " + ev.actor_email : "");
        eventsList.appendChild(li);
      });
    }

    var ePag = data.events_pagination;
    if (ePag && ePag.total_pages > 1) {
      eventsPagination.hidden = false;
      eventsPageInfo.textContent = "Events " + ePag.page + " / " + ePag.total_pages;
      eventsPrevBtn.disabled = ePag.page <= 1;
      eventsNextBtn.disabled = ePag.page >= ePag.total_pages;
    } else {
      eventsPagination.hidden = true;
    }
  }

  async function loadFiles() {
    try {
      var data = await apiJson(
        "/api/shared/files?page=" + state.filesPage + "&per_page=" + state.filesPerPage
      );
      renderFiles(data.files, data.pagination);
    } catch (err) {
      loadingBox.hidden = true;
      showStatus("is-error", err.code, err.message);
    }
  }

  async function loadDetail() {
    if (!state.selectedFileId) return;
    try {
      var url =
        "/api/shared/files/" +
        encodeURIComponent(state.selectedFileId) +
        "?recipients_page=" +
        state.recipientsPage +
        "&events_page=" +
        state.eventsPage;
      var data = await apiJson(url);
      renderDetail(data);
    } catch (err) {
      showStatus("is-error", err.code, err.message);
    }
  }

  async function extendExpiry(fileId, invId, option, btn) {
    if (state.busy) return;
    state.busy = true;
    btn.disabled = true;
    try {
      await apiJson(
        "/api/shares/" + encodeURIComponent(fileId) + "/recipients/" + encodeURIComponent(invId) + "/extend-expiry",
        { method: "POST", body: { expiry_option: option } }
      );
      showStatus("is-success", "Expiry Extended", "Invitation expiration updated safely.");
      await Promise.all([loadFiles(), loadDetail()]);
    } catch (err) {
      showStatus("is-error", err.code, err.message);
    } finally {
      state.busy = false;
      btn.disabled = false;
    }
  }

  async function reissueRecipient(fileId, invId, btn) {
    if (state.busy) return;
    state.busy = true;
    btn.disabled = true;
    reissueBox.hidden = true;
    try {
      var data = await apiJson(
        "/api/shares/" + encodeURIComponent(fileId) + "/recipients/" + encodeURIComponent(invId) + "/reissue",
        { method: "POST", body: {} }
      );
      if (data.invitation && data.invitation.invitation_url) {
        reissueText.textContent = data.invitation.invitation_url;
        reissueBox.hidden = false;
      }
      showStatus("is-success", "Invitation Reissued", "Old link invalidated and fresh invitation sent.");
      await Promise.all([loadFiles(), loadDetail()]);
    } catch (err) {
      showStatus("is-error", err.code, err.message);
      await loadDetail();
    } finally {
      state.busy = false;
      btn.disabled = false;
    }
  }

  async function revokeRecipient(fileId, invId, btn) {
    if (state.busy) return;
    state.busy = true;
    btn.disabled = true;
    try {
      await apiJson(
        "/api/shares/" + encodeURIComponent(fileId) + "/recipients/" + encodeURIComponent(invId) + "/revoke",
        { method: "POST", body: {} }
      );
      showStatus("is-success", "Access Revoked", "Recipient access revoked immediately.");
      await Promise.all([loadFiles(), loadDetail()]);
    } catch (err) {
      showStatus("is-error", err.code, err.message);
    } finally {
      state.busy = false;
      btn.disabled = false;
    }
  }

  async function deleteFile(fileId, btn) {
    if (state.busy) return;
    state.busy = true;
    btn.disabled = true;
    try {
      await apiJson("/api/shares/" + encodeURIComponent(fileId), {
        method: "DELETE",
        body: {},
      });
      state.confirmDeleteFileId = null;
      showStatus("is-success", "Shared File Deleted", "Encrypted package removed and all invitations revoked.");
      await Promise.all([loadFiles(), state.selectedFileId === fileId ? loadDetail() : Promise.resolve()]);
    } catch (err) {
      state.confirmDeleteFileId = null;
      showStatus("is-error", err.code, err.message);
      await loadFiles();
    } finally {
      state.busy = false;
      btn.disabled = false;
    }
  }

  if (addForm) {
    addForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (!state.selectedFileId || state.busy) return;
      var emailsEl = document.getElementById("detail-add-emails");
      var expEl = document.getElementById("detail-add-expiry");
      var viewEl = document.getElementById("detail-add-view");
      var dlEl = document.getElementById("detail-add-download");
      var submitBtn = document.getElementById("detail-add-submit");
      var rawEmails = emailsEl ? emailsEl.value.trim() : "";
      if (!rawEmails) {
        showStatus("is-error", "Email Required", "Enter at least one recipient email address.");
        return;
      }

      state.busy = true;
      submitBtn.disabled = true;
      reissueBox.hidden = true;
      try {
        var data = await apiJson(
          "/api/shares/" + encodeURIComponent(state.selectedFileId) + "/recipients",
          {
            method: "POST",
            body: {
              recipients: rawEmails,
              expiry_option: expEl ? expEl.value : "7d",
              allow_view: Boolean(viewEl && viewEl.checked),
              allow_download: Boolean(dlEl && dlEl.checked),
            },
          }
        );
        if (emailsEl) emailsEl.value = "";
        if (data.invitations && data.invitations[0] && data.invitations[0].invitation_url) {
          reissueText.textContent = data.invitations[0].invitation_url;
          reissueBox.hidden = false;
        }
        showStatus("is-success", "Recipient Invited", "New invitation recorded and sent.");
        await Promise.all([loadFiles(), loadDetail()]);
      } catch (err) {
        showStatus("is-error", err.code, err.message);
      } finally {
        state.busy = false;
        submitBtn.disabled = false;
      }
    });
  }

  if (refreshBtn) refreshBtn.addEventListener("click", function () { loadFiles(); if (state.selectedFileId) loadDetail(); });
  if (prevBtn) prevBtn.addEventListener("click", function () { if (state.filesPage > 1) { state.filesPage -= 1; loadFiles(); } });
  if (nextBtn) nextBtn.addEventListener("click", function () { state.filesPage += 1; loadFiles(); });
  if (recipsPrevBtn) recipsPrevBtn.addEventListener("click", function () { if (state.recipientsPage > 1) { state.recipientsPage -= 1; loadDetail(); } });
  if (recipsNextBtn) recipsNextBtn.addEventListener("click", function () { state.recipientsPage += 1; loadDetail(); });
  if (eventsPrevBtn) eventsPrevBtn.addEventListener("click", function () { if (state.eventsPage > 1) { state.eventsPage -= 1; loadDetail(); } });
  if (eventsNextBtn) eventsNextBtn.addEventListener("click", function () { state.eventsPage += 1; loadDetail(); });

  loadFiles();
})();
