(() => {
  const $ = (sel) => document.querySelector(sel);

  function showError(msg) {
    const el = $("#error-banner");
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function clearError() {
    $("#error-banner").classList.add("hidden");
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function downloadBase64(b64, filename) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function api(url, method = "GET", body = null) {
    const opts = { method, headers: {} };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(url, opts);
    const data = await resp.json();
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function updateKeyBadge(keys) {
    const badge = $("#key-status");
    const pub = keys && keys.public;
    const priv = keys && keys.private;
    if (pub && priv) {
      if (pub.n < 256) {
        badge.className = "key-pill warn";
        badge.textContent = `Key n=${pub.n} (<256)`;
      } else {
        badge.className = "key-pill ready";
        badge.textContent = `Keys ready · n=${pub.n}`;
      }
    } else {
      badge.className = "key-pill warn";
      badge.textContent = "Generating keys…";
    }
  }

  async function ensureKeys() {
    try {
      const status = await api("/api/status");
      const pub = status.keys && status.keys.public;
      const priv = status.keys && status.keys.private;
      if (!pub || !priv) {
        const gen = await api("/api/keys/generate", "POST", { mode: "safe8", save: true });
        updateKeyBadge(gen.project_keys);
      } else {
        updateKeyBadge(status.keys);
      }
    } catch (err) {
      showError(err.message);
    }
  }

  async function handleEncryptFile(file) {
    clearError();
    const dz = $("#enc-dropzone");
    const out = $("#enc-output");
    dz.classList.add("busy");
    try {
      const b64 = arrayBufferToBase64(await file.arrayBuffer());
      const res = await api("/api/encrypt", "POST", {
        filename: file.name,
        content_b64: b64,
        use_project_key: true,
      });
      const warnHtml =
        res.overflow_count > 0
          ? `<div class="out-warn">${res.overflow_count} byte(s) ≥ n (${res.n_used}). Click "New Keys" for byte-safe keys.</div>`
          : "";
      out.innerHTML = `
        <div class="out-file">${escapeHtml(res.output_filename)}</div>
        <div class="out-meta">${formatBytes(res.input_size)} → ${formatBytes(res.output_size)} (${res.elapsed_ms} ms)</div>
        ${warnHtml}
        <button type="button" class="btn-download" id="dl-enc">Download ${escapeHtml(res.output_filename)}</button>
      `;
      out.classList.remove("hidden");
      $("#dl-enc").addEventListener("click", () => {
        downloadBase64(res.output_b64, res.output_filename);
      });
    } catch (err) {
      showError(err.message);
    } finally {
      dz.classList.remove("busy");
    }
  }

  async function handleDecryptFile(file) {
    clearError();
    const dz = $("#dec-dropzone");
    const out = $("#dec-output");
    dz.classList.add("busy");
    try {
      const b64 = arrayBufferToBase64(await file.arrayBuffer());
      const res = await api("/api/decrypt", "POST", {
        filename: file.name,
        content_b64: b64,
        use_project_key: true,
      });
      const previewHtml = res.is_text && res.text_preview
        ? `<pre class="out-preview">${escapeHtml(res.text_preview)}</pre>`
        : "";
      out.innerHTML = `
        <div class="out-file">${escapeHtml(res.output_filename)}</div>
        <div class="out-meta">${formatBytes(res.input_size)} → ${formatBytes(res.output_size)} (${res.elapsed_ms} ms)</div>
        ${previewHtml}
        <button type="button" class="btn-download" id="dl-dec">Download ${escapeHtml(res.output_filename)}</button>
      `;
      out.classList.remove("hidden");
      $("#dl-dec").addEventListener("click", () => {
        downloadBase64(res.output_b64, res.output_filename);
      });
    } catch (err) {
      showError(err.message);
    } finally {
      dz.classList.remove("busy");
    }
  }

  function wireDropzone(zoneId, inputId, handler) {
    const dz = $(zoneId);
    const inp = $(inputId);
    dz.addEventListener("click", () => inp.click());
    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        inp.click();
      }
    });
    inp.addEventListener("change", () => {
      if (inp.files && inp.files[0]) handler(inp.files[0]);
      inp.value = "";
    });
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        handler(e.dataTransfer.files[0]);
      }
    });
  }

  wireDropzone("#enc-dropzone", "#enc-input", handleEncryptFile);
  wireDropzone("#dec-dropzone", "#dec-input", handleDecryptFile);

  $("#btn-new-keys").addEventListener("click", async () => {
    clearError();
    try {
      const res = await api("/api/keys/generate", "POST", { mode: "safe8", save: true });
      updateKeyBadge(res.project_keys);
    } catch (err) {
      showError(err.message);
    }
  });

  ensureKeys();
})();
