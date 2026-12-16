// Logika dashboard: kirim scan, polling status, tampilkan temuan, riwayat, dan hapus.

const state = {
  currentJobId: null,
  pollTimer: null,
  lastRawOutput: "",
  safeAcademicMode: false,
  allowModeSwitch: true,
  summaryJobId: null,
  categoryJobId: null,
};
const els = {
  infoPanel: document.getElementById("infoPanel"),
  toggleInfoBtn: document.getElementById("toggleInfoBtn"),
  logPanel: document.getElementById("logPanel"),
  toggleLogBtn: document.getElementById("toggleLogBtn"),
  closeLogBtn: document.getElementById("closeLogBtn"),
  modePolicyBadge: document.getElementById("modePolicyBadge"),
  policyNote: document.getElementById("policyNote"),
  scanForm: document.getElementById("scanForm"),
  targetInput: document.getElementById("targetInput"),
  modeSelect: document.getElementById("modeSelect"),
  builtinOnly: document.getElementById("builtinOnly"),
  noDnsCheck: document.getElementById("noDnsCheck"),
  authorizedCheck: document.getElementById("authorizedCheck"),
  scanBtn: document.getElementById("scanBtn"),
  statusBadge: document.getElementById("statusBadge"),
  findingsBody: document.getElementById("findingsBody"),
  solutionsContainer: document.getElementById("solutionsContainer"),
  outputBox: document.getElementById("outputBox"),
  historyBody: document.getElementById("historyBody"),
  refreshHistoryBtn: document.getElementById("refreshHistoryBtn"),
  deleteAllBtn: document.getElementById("deleteAllBtn"),
  downloadHtmlBtn: document.getElementById("downloadHtmlBtn"),
  downloadJsonBtn: document.getElementById("downloadJsonBtn"),
  downloadTxtBtn: document.getElementById("downloadTxtBtn"),
  downloadCsvBtn: document.getElementById("downloadCsvBtn"),
  downloadSarifBtn: document.getElementById("downloadSarifBtn"),
  summaryBox: document.getElementById("summaryBox"),
  categoryBox: document.getElementById("categoryBox"),
};

const REMEDIATION_KB = window.MODERNSCAN_SOLUSI || [];

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(path, opts = {}) {
  return fetch(path, opts);
}

async function downloadFile(url, filename) {
  try {
    const res = await api(url);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Gagal mengunduh file.");
      return;
    }
    const href = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = href;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(href);
  } catch (err) {
    alert(`Gagal terhubung ke server: ${err.message}`);
  }
}

function setStatus(status) {
  const s = (status || "idle").toLowerCase();
  const labelMap = {
    idle: "SIAP",
    queued: "ANTREAN",
    running: "MEMINDAI",
    completed: "SELESAI",
    failed: "GAGAL",
    timeout: "WAKTU HABIS",
  };
  els.statusBadge.textContent = labelMap[s] || s.toUpperCase();
  els.statusBadge.className = `badge st-${s}`;
}

els.toggleInfoBtn.addEventListener("click", () => {
  const hidden = els.infoPanel.classList.toggle("hidden");
  els.toggleInfoBtn.textContent = hidden ? "Tampilkan Info" : "Sembunyikan Info";
});

if (els.toggleLogBtn) els.toggleLogBtn.addEventListener("click", () => {
  els.logPanel.classList.toggle("hidden");
});

if (els.closeLogBtn) els.closeLogBtn.addEventListener("click", () => {
  els.logPanel.classList.add("hidden");
});

async function loadConfig() {
  try {
    const res = await api("/api/config");
    if (!res.ok) return;
    const cfg = await res.json();
    state.safeAcademicMode = Boolean(cfg.safe_academic_mode);
    state.allowModeSwitch = Boolean(cfg.allow_mode_switch);
    applyModeUI();
  } catch (_) {}
}

function applyModeUI() {
  const switchHint = state.allowModeSwitch ? " (Klik Ganti)" : "";
  els.modePolicyBadge.style.cursor = state.allowModeSwitch ? "pointer" : "default";
  els.modePolicyBadge.title = state.allowModeSwitch
    ? "Klik untuk ganti Mode Aman / Mode Lab Penuh (hanya dari mesin server)"
    : "Mode ditentukan oleh SAFE_ACADEMIC_MODE di file .env";

  if (state.safeAcademicMode) {
    els.modePolicyBadge.textContent = `Mode Aman${switchHint}`;
    els.modeSelect.value = "fast";
    Array.from(els.modeSelect.options).forEach((opt) => {
      if (opt.value !== "fast") opt.disabled = true;
    });
    els.builtinOnly.checked = true;
    els.builtinOnly.disabled = true;
    if (els.policyNote) els.policyNote.textContent = "Mode Aman aktif: hanya memeriksa pengaturan dasar tanpa menyerang server target.";
  } else {
    els.modePolicyBadge.textContent = `Mode Lab Penuh${switchHint}`;
    Array.from(els.modeSelect.options).forEach((opt) => {
      opt.disabled = false;
    });
    els.builtinOnly.disabled = false;
    if (els.policyNote) els.policyNote.textContent = "Mode Lab Penuh aktif: semua mode bisa dipilih (pastikan hanya digunakan di lab/website dengan izin).";
  }
}

els.modePolicyBadge.addEventListener("click", async () => {
  if (!state.allowModeSwitch) return;
  try {
    const res = await api("/api/config/mode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ safe_academic_mode: !state.safeAcademicMode }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Mode tidak dapat diganti.");
      return;
    }
    const cfg = await res.json();
    state.safeAcademicMode = Boolean(cfg.safe_academic_mode);
    applyModeUI();
  } catch (_) {}
});

function matchGuideKey(detail) {
  for (const item of REMEDIATION_KB) {
    if (item.match.test(detail)) return item.key;
  }
  return null;
}

function renderFindingsAndSolutions(findings) {
  if (!findings || findings.length === 0) {
    els.findingsBody.innerHTML = '<tr><td colspan="4" class="muted">Tidak ditemukan celah pada pemeriksaan ini.</td></tr>';
    els.solutionsContainer.innerHTML = '<p class="muted" style="margin:0;">Tidak ada temuan yang perlu diperbaiki.</p>';
    return;
  }

  const matchedKeys = new Set();

  els.findingsBody.innerHTML = findings
    .map((f) => {
      const key = matchGuideKey(`${f.module} ${f.detail}`);
      if (key) matchedKeys.add(key);
      const btn = key
        ? `<button class="btn btn-sm" type="button" data-action="solution" data-key="${escapeHtml(key)}">Solusi</button>`
        : '<span class="muted">-</span>';
      return `
        <tr>
          <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td>${escapeHtml(f.module)}</td>
          <td>
            <div>${escapeHtml(f.detail)}</div>
            ${f.recommendation ? `<div class="muted" style="margin-top:4px;">Saran: ${escapeHtml(f.recommendation)}</div>` : ""}
          </td>
          <td>${btn}</td>
        </tr>`;
    })
    .join("");

  const guides = REMEDIATION_KB.filter((g) => matchedKeys.has(g.key));
  if (guides.length === 0) {
    els.solutionsContainer.innerHTML = '<p class="muted" style="margin:0;">Ikuti saran perbaikan pada tiap baris temuan di tabel atas.</p>';
    return;
  }

  els.solutionsContainer.innerHTML = guides
    .map(
      (g) => `
      <div id="sol-${escapeHtml(g.key)}" class="solution-card">
        <div class="solution-head">
          <strong>${escapeHtml(g.title)}</strong>
          <button class="btn btn-sm" type="button" data-action="copy" data-key="${escapeHtml(g.key)}">Salin Kode</button>
        </div>
        <div class="muted">${escapeHtml(g.risk)}</div>
        <pre id="code-${escapeHtml(g.key)}" class="code">${escapeHtml(g.snippet)}</pre>
      </div>`
    )
    .join("");
}

function focusSolution(key) {
  document.querySelectorAll(".solution-card").forEach((c) => c.classList.remove("highlight"));
  const el = document.getElementById(`sol-${key}`);
  if (el) {
    el.classList.add("highlight");
    el.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

async function copySnippet(key) {
  const pre = document.getElementById(`code-${key}`);
  if (!pre) return;
  try {
    await navigator.clipboard.writeText(pre.textContent);
    alert("Kode konfigurasi berhasil disalin.");
  } catch (_) {}
}

async function loadScanDetail(jobId) {
  const res = await api(`/api/scans/${jobId}`);
  if (!res.ok) return null;
  const data = await res.json();

  state.currentJobId = jobId;
  setStatus(data.status);
  if (data.status === "queued" || data.status === "running") {
    els.findingsBody.innerHTML = '<tr><td colspan="4" class="muted">Sedang memeriksa target... Mohon tunggu hingga selesai.</td></tr>';
  } else if ((data.status === "failed" || data.status === "timeout") && (data.status === "failed" || !data.findings || data.findings.length === 0)) {
    const errMsg = data.error_output || (data.status === "timeout" ? "Waktu pemindaian habis." : "Pemindaian gagal dijalankan.");
    els.findingsBody.innerHTML = `<tr><td colspan="4" class="muted">Gagal: ${escapeHtml(errMsg)}</td></tr>`;
    els.solutionsContainer.innerHTML = '<p class="muted" style="margin:0;">Periksa kembali URL target atau koneksi internet/lab lokal Anda.</p>';
  } else {
    renderFindingsAndSolutions(data.findings);
  }

  const combined = [data.raw_output, data.error_output ? `[STDERR]\n${data.error_output}` : ""]
    .filter(Boolean)
    .join("\n");
  state.lastRawOutput = combined || "(Menunggu hasil dari mesin ModernScanWeb...)";
  if (els.outputBox) els.outputBox.textContent = state.lastRawOutput;

  els.downloadHtmlBtn.disabled = !data.has_html_report;
  els.downloadJsonBtn.disabled = !data.has_json_report;
  els.downloadTxtBtn.disabled = !combined;
  els.downloadCsvBtn.disabled = data.status !== "completed";
  els.downloadSarifBtn.disabled = data.status !== "completed";
  renderSummary(data);
  renderCoverage(data);
  loadCategories(data);
  return data;
}

function startPolling(jobId) {
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    const data = await loadScanDetail(jobId);
    if (!data) return;
    if (["completed", "failed", "timeout"].includes(data.status)) {
      clearInterval(state.pollTimer);
      els.scanBtn.disabled = false;
      loadHistory();
    }
  }, 2000);
}

els.scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.scanBtn.disabled = true;
  setStatus("queued");
  if (els.outputBox) els.outputBox.textContent = "Mengirim permintaan pemeriksaan ke server ModernScanWeb...";
  els.findingsBody.innerHTML = '<tr><td colspan="4" class="muted">Sedang memeriksa target...</td></tr>';

  try {
    const payload = {
      target: els.targetInput.value.trim(),
      mode: els.modeSelect.value,
      builtin_only: els.builtinOnly.checked,
      authorized: els.authorizedCheck.checked,
      no_dns: els.noDnsCheck.checked,
    };
    const res = await api("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = Array.isArray(data.detail)
        ? data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ")
        : (data.detail || `Server mengembalikan status HTTP ${res.status}.`);
      setStatus("failed");
      if (els.outputBox) els.outputBox.textContent = `Error: ${msg}`;
      els.findingsBody.innerHTML = `<tr><td colspan="4" class="muted">Gagal: ${escapeHtml(msg)}</td></tr>`;
      els.scanBtn.disabled = false;
      return;
    }
    if (els.outputBox) els.outputBox.textContent = `ID Tugas: ${data.id}\nStatus: ${data.status}\nMenjalankan pemeriksaan...`;
    loadHistory();
    startPolling(data.id);
  } catch (err) {
    setStatus("failed");
    if (els.outputBox) els.outputBox.textContent = `Gagal terhubung ke server: ${err.message}`;
    els.findingsBody.innerHTML = `<tr><td colspan="4" class="muted">Terjadi kesalahan: ${escapeHtml(err.message)}</td></tr>`;
    els.scanBtn.disabled = false;
  }
});

els.downloadHtmlBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/report/html`, `modernscanweb-laporan-${state.currentJobId.slice(0, 8)}.html`);
});

els.downloadJsonBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/report/json`, `modernscanweb-laporan-${state.currentJobId.slice(0, 8)}.json`);
});

els.downloadCsvBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/export.csv`, `modernscanweb-temuan-${state.currentJobId.slice(0, 8)}.csv`);
});

els.downloadSarifBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/export.sarif`, `modernscanweb-${state.currentJobId.slice(0, 8)}.sarif`);
});

els.downloadTxtBtn.addEventListener("click", () => {
  const blob = new Blob([state.lastRawOutput], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `modernscanweb-log-${(state.currentJobId || "hasil").slice(0, 8)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
});

function parseServerDate(value) {
  if (!value) return null;
  const str = String(value);
  // Server mengirim UTC. Jika zona waktu hilang, anggap UTC.
  const hasZone = /(Z|[+-]\d{2}:?\d{2})$/.test(str);
  const d = new Date(hasZone ? str : `${str}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

function formatDate(value) {
  const d = parseServerDate(value);
  return d ? d.toLocaleString("id-ID", { dateStyle: "medium", timeStyle: "short" }) : "-";
}

const ACTIVE_STATUSES = ["queued", "running"];

async function loadHistory() {
  try {
    const res = await api("/api/scans");
    if (!res.ok) return;
    const rows = await res.json();
    els.deleteAllBtn.disabled = rows.length === 0;
    if (!rows.length) {
      els.historyBody.innerHTML = '<tr><td colspan="6" class="muted">Belum ada riwayat pemindaian.</td></tr>';
      return;
    }
    els.historyBody.innerHTML = rows
      .map((r) => {
        const active = ACTIVE_STATUSES.includes(r.status);
        return `
        <tr>
          <td>${escapeHtml(r.target)}</td>
          <td>${escapeHtml(r.mode)}</td>
          <td><span class="badge st-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>${r.incomplete_modules?.length ? ' <span class="muted">(tidak lengkap)</span>' : ""}</td>
          <td>${r.total_findings} (C:${r.critical_count} H:${r.high_count} M:${r.medium_count})</td>
          <td class="muted">${escapeHtml(formatDate(r.created_at))}</td>
          <td class="row-actions">
            <button class="btn btn-sm" type="button" data-action="open" data-id="${escapeHtml(r.id)}">Buka</button>
            <button class="btn btn-sm btn-danger" type="button" data-action="delete" data-id="${escapeHtml(r.id)}"
              ${active ? 'disabled title="Tidak bisa dihapus saat masih berjalan"' : ""}>Hapus</button>
          </td>
        </tr>`;
      })
      .join("");
  } catch (_) {}
}

async function inspectJob(jobId) {
  await loadScanDetail(jobId);
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function resetResultPanels() {
  state.currentJobId = null;
  state.lastRawOutput = "";
  setStatus("idle");
  els.findingsBody.innerHTML = '<tr><td colspan="4" class="muted">Belum ada hasil. Masukkan link website di atas lalu klik Mulai Cek.</td></tr>';
  els.solutionsContainer.innerHTML = '<p class="muted" style="margin:0;">Panduan perbaikan akan muncul di sini setelah pemeriksaan selesai.</p>';
  if (els.outputBox) els.outputBox.textContent = "Belum ada log...";
  els.downloadHtmlBtn.disabled = true;
  els.downloadJsonBtn.disabled = true;
  els.downloadTxtBtn.disabled = true;
  els.downloadCsvBtn.disabled = true;
  els.downloadSarifBtn.disabled = true;
  state.summaryJobId = null;
  els.summaryBox.classList.add("hidden");
  els.categoryBox.classList.add("hidden");
  state.categoryJobId = null;
  document.getElementById("coverageBox")?.remove();
}

async function deleteJob(jobId) {
  if (!window.confirm("Hapus riwayat ini beserta temuan dan file laporannya? Tindakan ini tidak bisa dibatalkan.")) return;
  try {
    const res = await api(`/api/scans/${encodeURIComponent(jobId)}`, { method: "DELETE" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Gagal menghapus riwayat.");
      return;
    }
    if (state.currentJobId === jobId) {
      if (state.pollTimer) clearInterval(state.pollTimer);
      resetResultPanels();
    }
    await loadHistory();
  } catch (err) {
    alert(`Gagal terhubung ke server: ${err.message}`);
  }
}

async function deleteAllJobs() {
  if (!window.confirm("Hapus SEMUA riwayat pemindaian (kecuali yang sedang berjalan)? Tindakan ini tidak bisa dibatalkan.")) return;
  try {
    const res = await api("/api/scans", { method: "DELETE" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Gagal menghapus riwayat.");
      return;
    }
    const data = await res.json();
    resetResultPanels();
    await loadHistory();
    if (data.skipped_active) {
      alert(`${data.deleted} riwayat dihapus. ${data.skipped_active} pemindaian yang masih berjalan dilewati.`);
    }
  } catch (err) {
    alert(`Gagal terhubung ke server: ${err.message}`);
  }
}

// Satu pendengar klik untuk semua tombol dinamis (aman untuk CSP, tanpa onclick inline)
document.addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  const { action, id, key } = btn.dataset;
  if (action === "open") inspectJob(id);
  else if (action === "delete") deleteJob(id);
  else if (action === "solution") focusSolution(key);
  else if (action === "copy") copySnippet(key);
});

els.refreshHistoryBtn.addEventListener("click", loadHistory);
els.deleteAllBtn.addEventListener("click", deleteAllJobs);

// ---------- Ringkasan skor & perbandingan scan ----------

function renderSummary(data) {
  if (data.status !== "completed" || data.score == null) {
    els.summaryBox.classList.add("hidden");
    state.summaryJobId = null;
    return;
  }
  if (state.summaryJobId === data.id) return; // sudah tampil, jangan timpa hasil perbandingan
  state.summaryJobId = data.id;
  els.summaryBox.innerHTML = `
    <div class="grade-box grade-${gradeClass(data.grade)}">
      <div class="grade-letter">${escapeHtml(data.grade)}</div>
      <div class="grade-score">Skor ${data.score}/100</div>
    </div>
    <div id="compareBox" class="compare-box muted">Membandingkan dengan scan sebelumnya...</div>`;
  els.summaryBox.classList.remove("hidden");
  loadCompare(data.id);
}

function renderCoverage(data) {
  document.getElementById("coverageBox")?.remove();
  const gaps = data.incomplete_modules || [];
  let title = "";
  if (data.status === "timeout") title = "Waktu habis. Hasil di bawah hanya sebagian.";
  else if (data.status === "completed" && gaps.length) title = "Pemeriksaan TIDAK LENGKAP. Skor hanya berdasarkan bagian yang berjalan:";
  if (!title) return;
  const box = document.createElement("div");
  box.id = "coverageBox";
  box.className = "compare-box";
  box.innerHTML = `<strong>${escapeHtml(title)}</strong><ul>${gaps.map((g) => `<li>${escapeHtml(g)}</li>`).join("")}</ul>`;
  els.summaryBox.after(box);
}

function findingList(items) {
  return `<ul>${items
    .slice(0, 5)
    .map((f) => `<li><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span> ${escapeHtml(f.module)}: ${escapeHtml(f.detail)}</li>`)
    .join("")}${items.length > 5 ? `<li class="muted">dan ${items.length - 5} lainnya</li>` : ""}</ul>`;
}

async function loadCompare(jobId) {
  try {
    const res = await api(`/api/scans/${encodeURIComponent(jobId)}/compare`);
    const box = document.getElementById("compareBox");
    if (!res.ok || !box || state.summaryJobId !== jobId) return;
    const c = await res.json();
    if (!c.has_previous) {
      box.textContent = "Ini scan pertama untuk target ini. Scan lagi setelah perbaikan untuk melihat perkembangannya.";
      return;
    }
    const d = c.score_delta;
    const deltaText = d === 0 ? "skor tetap" : `skor ${d > 0 ? "naik" : "turun"} ${Math.abs(d)} poin`;
    const deltaClass = d > 0 ? "delta-up" : d < 0 ? "delta-down" : "";
    box.innerHTML = `
      <div>Dibanding scan ${escapeHtml(formatDate(c.previous_date))}:
        <strong>${c.new.length}</strong> temuan baru,
        <strong>${c.fixed.length}</strong> sudah diperbaiki,
        <strong>${c.unchanged}</strong> masih sama,
        <span class="${deltaClass}">${deltaText}</span>.</div>
      ${c.new.length ? `<div style="margin-top:8px;">Baru:${findingList(c.new)}</div>` : ""}
      ${c.fixed.length ? `<div style="margin-top:8px;">Sudah diperbaiki:${findingList(c.fixed)}</div>` : ""}`;
  } catch (_) {}
}

// Otomatis lepas centang "Cek Bawaan Saja" jika memilih mode selain Cek Cepat
els.modeSelect.addEventListener("change", () => {
  if (els.modeSelect.value !== "fast") {
    els.builtinOnly.checked = false;
  }
});

loadConfig();
loadHistory();


// ---- Hasil per kategori (12 kategori, status tiap tes) ----
const STATUS_LABEL = { kritis: "Kritis", peringatan: "Peringatan", informasi: "Informasi", lulus: "Lulus", dilewati: "Dilewati" };
const STATUS_ORDER = ["kritis", "peringatan", "informasi", "lulus", "dilewati"];

function gradeClass(grade) {
  return String(grade || "none").replace("+", "p");
}

function renderCategories(cats) {
  const total = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0]));
  cats.forEach((c) => STATUS_ORDER.forEach((s) => { total[s] += (c.jumlah || {})[s] || 0; }));
  const legend = STATUS_ORDER.filter((s) => total[s])
    .map((s) => `<span class="badge st-${s}">${total[s]} ${STATUS_LABEL[s]}</span>`).join("");

  const items = cats.map((c) => {
    const j = c.jumlah || {};
    const chips = STATUS_ORDER.filter((s) => j[s])
      .map((s) => `<span class="badge st-${s}">${j[s]} ${STATUS_LABEL[s]}</span>`).join("");
    const tests = (c.tes || []).map((t) => `
      <li class="cat-test">
        <span class="badge st-${escapeHtml(t.status)}">${escapeHtml(STATUS_LABEL[t.status] || t.status)}</span>
        <div>
          <div class="t-title">${escapeHtml(t.judul)}</div>
          <div class="t-evidence">${escapeHtml(t.bukti)}</div>
          ${t.saran ? `<div class="t-fix">Saran: ${escapeHtml(t.saran)}</div>` : ""}
        </div>
      </li>`).join("");
    const extra = (c.temuan_lain || []).map((f) => `
      <li class="cat-test">
        <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <div>
          <div class="t-title">${escapeHtml(f.detail)}</div>
          ${f.fix ? `<div class="t-fix">Saran: ${escapeHtml(f.fix)}</div>` : ""}
        </div>
      </li>`).join("");
    const open = j.kritis || j.peringatan ? " open" : "";
    const grade = c.nilai
      ? `<span class="cat-grade grade-${gradeClass(c.nilai)}" title="Skor ${c.skor}/100">${escapeHtml(c.nilai)}</span>`
      : `<span class="cat-grade grade-none" title="Semua tes pada kategori ini dilewati">-</span>`;
    return `
      <details class="cat"${open}>
        <summary><span class="cat-name">${escapeHtml(c.nama)}</span><span class="cat-chips">${chips}</span>${grade}</summary>
        <div class="cat-desc muted">${escapeHtml(c.deskripsi)}</div>
        <ul class="cat-tests">${tests}${extra}</ul>
      </details>`;
  }).join("");

  els.categoryBox.innerHTML = `<div class="cat-legend">${legend}</div>${items}`;
  els.categoryBox.classList.remove("hidden");
}

function renderOwasp(rows) {
  const items = rows.map((r) => `
      <li class="cat-test"><div>
        <div class="t-title">${escapeHtml(r.kode)} ${escapeHtml(r.nama)}: ${escapeHtml(r.status)}</div>
        ${r.temuan.map((t) => `<div class="t-evidence">${escapeHtml(t)}</div>`).join("")}
        <label class="t-fix"><input type="checkbox"> ${escapeHtml(r.manual)}</label>
      </div></li>`).join("");
  els.categoryBox.insertAdjacentHTML("beforeend",
    `<details class="cat"><summary><span class="cat-name">OWASP Top 10:2025</span></summary><ul class="cat-tests">${items}</ul></details>`);
}

async function loadCategories(data) {
  const done = ["completed", "timeout"].includes(data.status);
  if (!done) {
    els.categoryBox.classList.add("hidden");
    state.categoryJobId = null;
    return;
  }
  if (state.categoryJobId === data.id) return; // sudah tampil
  try {
    const res = await api(`/api/scans/${data.id}/categories`);
    if (!res.ok) return;
    const body = await res.json();
    if (!body.available || !body.categories.length) {
      els.categoryBox.classList.add("hidden");
      return;
    }
    state.categoryJobId = data.id;
    renderCategories(body.categories);
    renderOwasp(body.owasp || []);
  } catch (_) {
    els.categoryBox.classList.add("hidden");
  }
}
