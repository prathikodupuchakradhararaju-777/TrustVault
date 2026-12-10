/* TrustVault client behavior (CSP-safe: zero inline scripts or innerHTML injection) */
(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function showToast(message, type) {
    var area = document.getElementById("tv-toast-area");
    if (!area) return;
    area.innerHTML = "";
    var div = document.createElement("div");
    div.className = "alert " + (type === "error" ? "alert-error" : "alert-success");
    div.setAttribute("role", "status");
    div.textContent = message;
    area.appendChild(div);
  }

  async function apiFetch(url, options) {
    var opts = Object.assign({}, options || {});
    opts.credentials = "same-origin";
    var headers = new Headers(opts.headers || {});
    headers.set("Accept", "application/json");
    if (opts.method && opts.method.toUpperCase() !== "GET") {
      headers.set("X-CSRFToken", getCsrfToken());
    }
    opts.headers = headers;
    var response = await fetch(url, opts);
    var payload = null;
    try {
      payload = await response.json();
    } catch (_e) {
      payload = null;
    }
    return { response: response, payload: payload };
  }

  // Accessible confirmation modal
  var modal = document.getElementById("tv-confirm-modal");
  var modalTitle = document.getElementById("tv-modal-title");
  var modalMessage = document.getElementById("tv-modal-message");
  var modalConfirm = document.getElementById("tv-modal-confirm");
  var modalCancel = document.getElementById("tv-modal-cancel");
  var pendingCallback = null;

  function openConfirmModal(title, message, onConfirm) {
    if (!modal) {
      if (window.confirm(message)) onConfirm();
      return;
    }
    modalTitle.textContent = title;
    modalMessage.textContent = message;
    pendingCallback = onConfirm;
    modal.classList.add("open");
    modal.setAttribute("aria-hidden", "false");
    modalConfirm.focus();
  }

  function closeConfirmModal() {
    if (!modal) return;
    modal.classList.remove("open");
    modal.setAttribute("aria-hidden", "true");
    pendingCallback = null;
  }

  if (modalCancel) {
    modalCancel.addEventListener("click", closeConfirmModal);
  }
  if (modalConfirm) {
    modalConfirm.addEventListener("click", function () {
      var cb = pendingCallback;
      closeConfirmModal();
      if (cb) cb();
    });
  }
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && modal && modal.classList.contains("open")) {
      closeConfirmModal();
    }
  });

  // Mobile sidebar toggle
  var menuBtn = document.getElementById("tv-mobile-menu");
  var sidebar = document.getElementById("tv-sidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  // Document Upload Form & Drag-and-Drop
  var uploadForm = document.getElementById("tv-upload-form");
  if (uploadForm) {
    var dropzone = document.getElementById("tv-dropzone");
    var fileInput = document.getElementById("id_file");
    var fileLabel = document.getElementById("tv-selected-file");
    var uploadBtn = document.getElementById("tv-upload-submit");

    function updateFileLabel() {
      if (fileInput.files && fileInput.files.length > 0) {
        var f = fileInput.files[0];
        var mb = (f.size / (1024 * 1024)).toFixed(2);
        fileLabel.textContent = "Selected: " + f.name + " (" + mb + " MB)";
      } else {
        fileLabel.textContent = "No file selected yet.";
      }
    }

    if (dropzone && fileInput) {
      dropzone.addEventListener("click", function () {
        fileInput.click();
      });
      dropzone.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          fileInput.click();
        }
      });
      fileInput.addEventListener("change", updateFileLabel);
      dropzone.addEventListener("dragover", function (e) {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
      dropzone.addEventListener("dragleave", function () {
        dropzone.classList.remove("dragover");
      });
      dropzone.addEventListener("drop", function (e) {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files.length > 0) {
          fileInput.files = e.dataTransfer.files;
          updateFileLabel();
        }
      });
    }

    uploadForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      if (!fileInput.files || fileInput.files.length === 0) {
        showToast("Please select a supported file to upload.", "error");
        return;
      }
      uploadBtn.disabled = true;
      uploadBtn.textContent = "Uploading securely...";
      try {
        var fd = new FormData(uploadForm);
        var result = await apiFetch("/api/documents/upload/", {
          method: "POST",
          body: fd,
        });
        if (result.response.ok && result.payload && result.payload.ok) {
          showToast("Document uploaded securely. Redirecting...", "success");
          window.location.href = "/documents/" + result.payload.document.id + "/";
        } else {
          var errMsg = (result.payload && result.payload.error) || "Upload failed.";
          showToast(errMsg, "error");
        }
      } catch (_err) {
        showToast("Network error while uploading document.", "error");
      } finally {
        uploadBtn.disabled = false;
        uploadBtn.textContent = "Upload Confidential Document";
      }
    });
  }

  // Document Delete Buttons
  document.querySelectorAll("[data-delete-doc]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var docId = btn.getAttribute("data-delete-doc");
      var docTitle = btn.getAttribute("data-doc-title") || "this document";
      var redirectTo = btn.getAttribute("data-redirect") || "";
      openConfirmModal(
        "Delete Confidential Document",
        "Permanently delete \"" + docTitle + "\"? Stored file bytes will be wiped and all active shares revoked immediately. Audit logs are preserved.",
        async function () {
          var result = await apiFetch("/api/documents/" + docId + "/", {
            method: "DELETE",
          });
          if (result.response.ok) {
            showToast((result.payload && result.payload.message) || "Document deleted.", "success");
            if (redirectTo) {
              window.location.href = redirectTo;
            } else {
              window.location.reload();
            }
          } else {
            showToast((result.payload && result.payload.error) || "Delete failed.", "error");
          }
        }
      );
    });
  });

  // Document Sharing Form & Permission Management
  var shareForm = document.getElementById("tv-share-form");
  if (shareForm) {
    shareForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var docId = shareForm.getAttribute("data-doc-id");
      var emailInput = document.getElementById("share-email");
      var permInput = document.getElementById("share-permission");
      var submitBtn = document.getElementById("tv-share-submit");
      submitBtn.disabled = true;
      try {
        var result = await apiFetch("/api/documents/" + docId + "/share/", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: emailInput.value.trim(),
            permission_level: permInput.value,
          }),
        });
        if (result.response.ok) {
          showToast(result.payload.message || "Access granted.", "success");
          window.location.reload();
        } else {
          showToast((result.payload && result.payload.error) || "Sharing failed.", "error");
        }
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  document.querySelectorAll("[data-perm-select]").forEach(function (sel) {
    sel.addEventListener("change", async function () {
      var docId = sel.getAttribute("data-doc-id");
      var userId = sel.getAttribute("data-user-id");
      var result = await apiFetch("/api/documents/" + docId + "/permissions/" + userId + "/", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ permission_level: sel.value }),
      });
      if (result.response.ok) {
        showToast(result.payload.message || "Permission updated.", "success");
      } else {
        showToast((result.payload && result.payload.error) || "Permission update failed.", "error");
        window.location.reload();
      }
    });
  });

  document.querySelectorAll("[data-revoke-btn]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var docId = btn.getAttribute("data-doc-id");
      var userId = btn.getAttribute("data-user-id");
      var email = btn.getAttribute("data-user-email") || "this recipient";
      openConfirmModal(
        "Confirm Immediate Revocation",
        "Immediately revoke access for " + email + "? All future preview, metadata, and download requests will be rejected immediately.",
        async function () {
          var result = await apiFetch("/api/documents/" + docId + "/permissions/" + userId + "/", {
            method: "DELETE",
          });
          if (result.response.ok) {
            showToast(result.payload.message || "Access revoked.", "success");
            window.location.reload();
          } else {
            showToast((result.payload && result.payload.error) || "Revocation failed.", "error");
          }
        }
      );
    });
  });

  // Secure Document Viewer
  var viewerConfigEl = document.getElementById("tv-viewer-config");
  if (viewerConfigEl) {
    var cfg = JSON.parse(viewerConfigEl.textContent);
    var currentPage = 1;
    var stage = document.getElementById("tv-viewer-stage");
    var pageIndicator = document.getElementById("tv-page-indicator");
    var prevBtn = document.getElementById("tv-prev-page");
    var nextBtn = document.getElementById("tv-next-page");

    async function loadPreviewPage(pageNum) {
      currentPage = pageNum;
      pageIndicator.textContent = "Page " + currentPage + " of " + cfg.pageCount;
      prevBtn.disabled = currentPage <= 1;
      nextBtn.disabled = currentPage >= cfg.pageCount;

      stage.innerHTML = "";
      var loading = document.createElement("div");
      loading.className = "alert alert-info";
      loading.textContent = "Loading protected preview page " + currentPage + "...";
      stage.appendChild(loading);

      var url = "/api/documents/" + cfg.documentId + "/preview/" + currentPage + "/";
      try {
        var resp = await fetch(url, { credentials: "same-origin" });
        if (!resp.ok) {
          stage.innerHTML = "";
          var errBox = document.createElement("div");
          errBox.className = "alert alert-error";
          errBox.textContent = "Access denied or preview unavailable (HTTP " + resp.status + ").";
          stage.appendChild(errBox);
          return;
        }
        var ctype = resp.headers.get("Content-Type") || "";
        stage.innerHTML = "";
        if (ctype.indexOf("application/json") !== -1) {
          var data = await resp.json();
          var pre = document.createElement("pre");
          pre.className = "viewer-text";
          // Strictly use textContent to prevent XSS from uploaded text
          pre.textContent = data.text || "";
          stage.appendChild(pre);
        } else {
          var blob = await resp.blob();
          var objUrl = URL.createObjectURL(blob);
          var img = document.createElement("img");
          img.className = "viewer-image";
          img.alt = "Protected preview page " + currentPage;
          img.onload = function () {
            URL.revokeObjectURL(objUrl);
          };
          img.src = objUrl;
          stage.appendChild(img);
        }
      } catch (_err) {
        stage.innerHTML = "";
        var netErr = document.createElement("div");
        netErr.className = "alert alert-error";
        netErr.textContent = "Unable to load preview page.";
        stage.appendChild(netErr);
      }
    }

    if (prevBtn && nextBtn) {
      prevBtn.addEventListener("click", function () {
        if (currentPage > 1) loadPreviewPage(currentPage - 1);
      });
      nextBtn.addEventListener("click", function () {
        if (currentPage < cfg.pageCount) loadPreviewPage(currentPage + 1);
      });
    }
    loadPreviewPage(1);
  }
})();
