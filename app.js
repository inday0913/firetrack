/* global L */
"use strict";

const API = "/api";
const DEMO_MODE = window.FIRETRACK_DEMO === true;
const MAX_EVIDENCE_BYTES = 8 * 1024 * 1024;
const ALLOWED_EVIDENCE = new Set(["image/jpeg", "image/png", "image/webp", "video/mp4", "video/webm"]);
const STATUS_FLOW = ["Submitted", "Under Verification", "Verified", "Responding", "Resolved"];
const STATUS_CLASS = {
  Submitted: "submitted", "Under Verification": "under-verification", Verified: "verified",
  Responding: "responding", Resolved: "resolved", Rejected: "rejected"
};
const state = { csrf: "", user: null, map: null, reportMap: null, mapMarkers: null, pin: null, selectedFiles: [], reports: [], activeSubmissionKey: null, toastTimer: null, progressTimer: null };
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function showToast(message, kind = "") {
  const toast = $("#toast");
  toast.textContent = message;
  toast.className = `toast visible ${kind}`.trim();
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => { toast.className = "toast"; }, 5000);
}

async function logout() {
  try {
    await api("/logout", { method: "POST" });
    state.user = null;
    state.csrf = "";
    state.reports = [];
    if (state.mapMarkers) state.mapMarkers.clearLayers();
    await refreshMap();
    $("#admin-login-open").textContent = "Personnel sign in ↗";
    $("#dashboard-content").innerHTML = `<div class="dashboard-locked"><span class="lock-emblem">⌑</span><div><strong>Sign in required</strong><p>Reporter contact information and evidence are visible only to authorized personnel.</p></div><button class="button button-dark button-small" id="dashboard-login-open" type="button">Sign in</button></div>`;
    $("#dashboard-login-open").addEventListener("click", () => openDialog($("#login-dialog")));
    showToast("You have signed out.");
  } catch (error) {
    showToast(error.message, "error");
  }
}

function updateNetwork() {
  const online = navigator.onLine;
  $("#network-indicator").classList.toggle("online", online);
  $("#network-label").textContent = DEMO_MODE ? "Frontend demo only" : online ? "Connection available" : "You are offline";
  $("#network-detail").textContent = DEMO_MODE
    ? "This preview has no report API. Reports are not delivered to administrators."
    : online
    ? "Reports are delivered only after the service confirms receipt."
    : "A saved draft stays on this device and has not reached responders.";
}

function openDialog(dialog) {
  if (typeof dialog.showModal === "function") dialog.showModal();
  else dialog.setAttribute("open", "");
}

function closeDialog(dialog) {
  if (typeof dialog.close === "function") dialog.close();
  else dialog.removeAttribute("open");
}

function safeText(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[char]));
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return "Time unavailable";
  return new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" }).format(date);
}

async function api(path, options = {}) {
  if (DEMO_MODE) throw new Error("This is a frontend-only preview. No reporting or administrator service is connected.");
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (state.csrf && options.method && options.method !== "GET") headers.set("X-CSRF-Token", state.csrf);
  const response = await fetch(`${API}${path}`, { credentials: "same-origin", ...options, headers });
  let data;
  try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) throw new Error(data.error || `The service returned ${response.status}.`);
  return data;
}

function newIdempotencyKey() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function openDraftDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("firetrack-local", 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains("drafts")) request.result.createObjectStore("drafts", { keyPath: "idempotency_key" });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Could not open local draft storage."));
  });
}

async function draftOperation(mode, operation) {
  const db = await openDraftDb();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction("drafts", mode);
    const store = transaction.objectStore("drafts");
    const result = operation(store);
    transaction.oncomplete = () => { db.close(); resolve(result?.result); };
    transaction.onerror = () => { const error = transaction.error; db.close(); reject(error || new Error("Local draft storage failed.")); };
    transaction.onabort = () => { const error = transaction.error; db.close(); reject(error || new Error("Local draft storage was interrupted.")); };
  });
}

const saveDraft = (draft) => draftOperation("readwrite", (store) => store.put(draft));
const getDraft = (key) => draftOperation("readonly", (store) => store.get(key));
const allDrafts = () => draftOperation("readonly", (store) => store.getAll());

function readFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve({ name: file.name, type: file.type, data: reader.result });
    reader.onerror = () => reject(new Error(`Could not read ${file.name}.`));
    reader.readAsDataURL(file);
  });
}

function renderEvidencePreview() {
  $("#evidence-preview").innerHTML = state.selectedFiles.map((file, index) => {
    const preview = file.type.startsWith("image/")
      ? `<img src="${file.data}" alt="Preview of ${safeText(file.name)}">`
      : `<video src="${file.data}" controls preload="metadata" aria-label="Preview of ${safeText(file.name)}"></video>`;
    return `<span class="evidence-item">${preview}<span>${safeText(file.name)}</span><button type="button" aria-label="Remove ${safeText(file.name)}" data-remove-file="${index}">×</button></span>`;
  }).join("");
  $$("[data-remove-file]").forEach((button) => button.addEventListener("click", () => {
    state.selectedFiles.splice(Number(button.dataset.removeFile), 1);
    renderEvidencePreview();
    $("#evidence").value = "";
  }));
}

async function uploadReport(payload, onProgress = () => {}) {
  if (DEMO_MODE) {
    const error = new Error("This frontend demo has no reporting server. Your report was not delivered to an administrator.");
    error.status = 503;
    return Promise.reject(error);
  }
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API}/reports`);
    xhr.withCredentials = true;
    xhr.setRequestHeader("Content-Type", "application/json");
    xhr.setRequestHeader("Idempotency-Key", payload.idempotency_key);
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) onProgress(Math.round((event.loaded / event.total) * 100));
    };
    xhr.onload = () => {
      let data = {};
      try { data = JSON.parse(xhr.responseText); } catch { /* Report the HTTP error below. */ }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data);
      else {
        const error = new Error(data.error || `The service returned ${xhr.status}.`);
        error.status = xhr.status;
        reject(error);
      }
    };
    xhr.onerror = () => reject(new Error("The reporting service could not be reached."));
    xhr.ontimeout = () => reject(new Error("The reporting service timed out."));
    xhr.timeout = 30000;
    xhr.send(JSON.stringify(payload));
  });
}

function currentFormPayload() {
  const form = $("#report-form");
  const values = Object.fromEntries(new FormData(form).entries());
  return {
    idempotency_key: newIdempotencyKey(),
    title: values.title.trim(),
    fire_type: values.fire_type,
    description: values.description.trim(),
    address: values.address.trim(),
    landmark: values.landmark.trim(),
    contact: values.contact.trim(),
    latitude: values.latitude ? Number(values.latitude) : null,
    longitude: values.longitude ? Number(values.longitude) : null,
    accuracy_m: values.accuracy_m ? Number(values.accuracy_m) : null,
    captured_at: values.captured_at,
    evidence: state.selectedFiles
  };
}

function statusTimeline(status) {
  if (status === "Rejected") return `<p class="tracking-notice">This report was rejected. Contact your local response office directly for clarification.</p>`;
  const currentIndex = STATUS_FLOW.indexOf(status);
  return `<div class="timeline">${STATUS_FLOW.map((step, index) => {
    const done = index < currentIndex;
    const current = index === currentIndex;
    return `<div class="timeline-step ${done ? "done" : ""} ${current ? "current" : ""}"><i>${done ? "✓" : index + 1}</i><span>${safeText(step)}</span></div>`;
  }).join("")}</div>`;
}

function trackingCard(report, local = false) {
  const reference = report.reference || "Not assigned yet";
  const status = local ? (report.needsAttention ? "Needs attention" : "Offline Pending") : report.status || report.serverStatus;
  const className = STATUS_CLASS[status] || "submitted";
  return `<article class="tracking-result-card card">
    <div class="tracking-result-header"><div><h3>${safeText(report.title || "Incident report")}</h3><p>${local ? "Saved on this device · not delivered" : `Last updated ${safeText(formatTime(report.updated_at || report.serverSubmittedAt))}`}</p></div>
      <span class="status-pill ${className}">${safeText(status)}</span></div>
    <div class="reference-chip">${safeText(reference)}</div>
    ${local ? `<p class="tracking-notice">This report is still on this device. It has not reached the response team. ${report.needsAttention ? `The service could not accept it: ${safeText(report.lastError)}. Correct the details in a new report or remove this saved draft.` : "Keep FIRETRACK open or return when online to retry synchronization."}</p>${report.needsAttention ? `<button class="button button-outline button-small" type="button" data-delete-draft="${safeText(report.idempotency_key)}">Remove saved draft</button>` : ""}` : statusTimeline(status)}
  </article>`;
}

async function trackReport(reference) {
  const output = $("#tracking-result");
  output.innerHTML = `<div class="empty-state">Checking report status…</div>`;
  try {
    const drafts = await allDrafts();
    const local = drafts.find((draft) => (draft.serverReference || "").toUpperCase() === reference.toUpperCase());
    if (local) {
      output.innerHTML = trackingCard(local, !local.synced);
      return;
    }
    const result = await api(`/track?reference=${encodeURIComponent(reference)}`);
    output.innerHTML = trackingCard(result.report);
  } catch (error) {
    output.innerHTML = `<div class="empty-state">${safeText(error.message)}</div>`;
  }
}

async function renderLocalDrafts() {
  try {
    const drafts = await allDrafts();
    const container = $("#local-reports");
    container.innerHTML = drafts.length
      ? `<h3 class="local-reports-title">Reports saved on this device</h3>${drafts.sort((a, b) => b.created_at.localeCompare(a.created_at)).map((draft) => trackingCard({ ...draft, reference: draft.serverReference }, !draft.synced)).join("")}`
      : "";
    $$("[data-delete-draft]", container).forEach((button) => button.addEventListener("click", async () => {
      try {
        await draftOperation("readwrite", (store) => store.delete(button.dataset.deleteDraft));
        await renderLocalDrafts();
      } catch (error) {
        showToast(`Could not remove the saved draft: ${error.message}`, "error");
      }
    }));
  } catch (error) {
    console.warn("Local report history is unavailable.", error);
  }
}

function resetReportForm() {
  $("#report-form").reset();
  state.selectedFiles = [];
  renderEvidencePreview();
  $("#captured-at").value = formatTime(new Date());
  $("#captured-at-iso").value = new Date().toISOString();
  if (state.pin) {
    state.pin.remove();
    state.pin = null;
    state.reportMap.setView([0, 0], 2);
  }
  $("#coordinates").textContent = "Coordinates not available";
  $("#accuracy").textContent = "";
  $("#location-title").textContent = "Location not set";
}

async function attemptSync() {
  if (!navigator.onLine || !window.indexedDB) return;
  let drafts;
  try { drafts = await allDrafts(); } catch (error) {
    console.error("Could not load local report drafts.", error);
    return;
  }
  for (const draft of drafts.filter((item) => !item.synced && !item.needsAttention)) {
    try {
      const result = await uploadReport(draft);
      await saveDraft({ ...draft, synced: true, serverReference: result.report.reference, serverStatus: result.report.status, serverSubmittedAt: result.report.submitted_at });
      await renderLocalDrafts();
      if (state.activeSubmissionKey === draft.idempotency_key && $("#review-dialog").open) {
        $("#submit-status").textContent = `The service accepted your report. Reference: ${result.report.reference}`;
        $("#submit-progress span").style.width = "100%";
        $("#tracking-reference").value = result.report.reference;
        $("#tracking-result").innerHTML = trackingCard({ ...draft, ...result.report, title: draft.title });
        closeDialog($("#review-dialog"));
        resetReportForm();
        state.activeSubmissionKey = null;
      }
      showToast(`Offline report accepted as ${result.report.reference}. Keep this reference to track it.`);
      const field = $("#tracking-reference");
      if (!field.value && location.hash === "#track") field.value = result.report.reference;
    } catch (error) {
      if (error.status >= 400 && error.status < 500) {
        try {
          await saveDraft({ ...draft, needsAttention: true, lastError: error.message });
          await renderLocalDrafts();
          showToast("An offline report was not accepted. Review the saved draft for the service error.", "warning");
        } catch (storageError) {
          console.error("Could not save the report synchronization error.", storageError);
        }
        continue;
      }
      console.warn("Offline report synchronization is still pending.", error.message);
    }
  }
}

function setLocation(latitude, longitude, accuracy = null, address = "") {
  $("#latitude").value = latitude.toFixed(6);
  $("#longitude").value = longitude.toFixed(6);
  $("#accuracy_m").value = accuracy ? String(Math.round(accuracy)) : "";
  $("#coordinates").textContent = `${latitude.toFixed(5)}, ${longitude.toFixed(5)}`;
  const lowAccuracy = Number.isFinite(accuracy) && accuracy > 100;
  $("#accuracy").textContent = accuracy ? `±${Math.round(accuracy)} m ${lowAccuracy ? "· approximate" : ""}` : "";
  $("#accuracy").style.color = lowAccuracy ? "#b36b11" : "#16845b";
  $("#location-title").textContent = address || "Location pin set";
  $("#location-help").textContent = lowAccuracy ? "GPS accuracy is low. Check the pin and add a landmark." : "Check the pin and enter an address responders can find.";
  if (!$("#address").value.trim() && address) $("#address").value = address;
  if (state.reportMap) {
    if (!state.pin) {
      state.pin = L.marker([latitude, longitude], { draggable: true }).addTo(state.reportMap);
      state.pin.on("dragend", () => {
        const point = state.pin.getLatLng();
        setLocation(point.lat, point.lng);
        reverseGeocode(point.lat, point.lng).then((updatedAddress) => {
          if (updatedAddress) {
            $("#location-title").textContent = updatedAddress;
            if (!$("#address").value.trim()) $("#address").value = updatedAddress;
          }
        });
      });
    } else {
      state.pin.setLatLng([latitude, longitude]);
    }
    state.reportMap.setView([latitude, longitude], 16);
  }
}

async function reverseGeocode(latitude, longitude) {
  try {
    const response = await fetch(`https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(latitude)}&lon=${encodeURIComponent(longitude)}`, { headers: { Accept: "application/json" } });
    if (!response.ok) return "";
    const data = await response.json();
    return data.display_name || "";
  } catch {
    return "";
  }
}

function askForLocation() {
  if (!navigator.geolocation) {
    showToast("Location is not supported by this browser. Enter the address manually.", "warning");
    return;
  }
  $("#location-title").textContent = "Getting your location…";
  navigator.geolocation.getCurrentPosition(async (position) => {
    const { latitude, longitude, accuracy } = position.coords;
    setLocation(latitude, longitude, accuracy);
    const address = await reverseGeocode(latitude, longitude);
    if (address) {
      $("#location-title").textContent = address;
      if (!$("#address").value.trim()) $("#address").value = address;
    }
    if (accuracy > 100) showToast("GPS accuracy is approximate. Please check the pin or adjust it on the map.", "warning");
  }, (error) => {
    const messages = {
      1: "Location permission was denied. You can enter the address manually.",
      2: "Your location could not be determined. Try again or enter the address manually.",
      3: "Getting your location timed out. Try again or enter the address manually."
    };
    $("#location-title").textContent = "Location not set";
    showToast(messages[error.code] || "Could not get your location. Enter the address manually.", "warning");
  }, { enableHighAccuracy: true, timeout: 12000, maximumAge: 0 });
}

function initializeReportMap() {
  if (!window.L) {
    $("#report-map").innerHTML = `<div class="empty-state">The map could not load. You can still enter the location manually.</div>`;
    return;
  }
  state.reportMap = L.map("report-map", { scrollWheelZoom: false }).setView([0, 0], 2);
  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
  }).addTo(state.reportMap);
  state.reportMap.on("click", (event) => {
    setLocation(event.latlng.lat, event.latlng.lng);
    reverseGeocode(event.latlng.lat, event.latlng.lng).then((address) => {
      if (address) {
        $("#location-title").textContent = address;
        if (!$("#address").value.trim()) $("#address").value = address;
      }
    });
  });
}

function initializeIncidentMap() {
  if (!window.L) {
    $("#incident-map").innerHTML = `<div class="empty-state">The incident map is unavailable. Check your connection and try again.</div>`;
    return;
  }
  state.map = L.map("incident-map").setView([0, 0], 2);
  state.mapMarkers = L.layerGroup().addTo(state.map);
  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    maxZoom: 19, attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
  }).addTo(state.map);
  refreshMap();
}

function markerColor(status) {
  return ({ Submitted: "#d27916", "Under Verification": "#6978cb", Verified: "#16845b", Responding: "#d27916", Resolved: "#5b7f95", Rejected: "#a83b40" })[status] || "#8993a2";
}

async function refreshMap() {
  if (!state.map || !state.mapMarkers) return;
  state.mapMarkers.clearLayers();
  $("#map-access-note").classList.toggle("hidden", Boolean(state.user));
  if (!state.user) {
    $("#map-access-note").classList.remove("hidden");
    return;
  }
  try {
    const filter = $("#map-status-filter").value;
    const result = await api(`/map${filter ? `?status=${encodeURIComponent(filter)}` : ""}`);
    for (const report of result.reports) {
      if (report.latitude == null || report.longitude == null) continue;
      const marker = L.circleMarker([report.latitude, report.longitude], { radius: 8, color: "#fff", weight: 2, fillColor: markerColor(report.status), fillOpacity: 1 });
      marker.bindPopup(`<div class="incident-popup"><h4>${safeText(report.title)}</h4><p>${safeText(report.status)} · ${safeText(formatTime(report.submitted_at))}</p><p>${safeText(report.address)}</p><p>Reference: ${safeText(report.reference)}</p></div>`);
      marker.addTo(state.mapMarkers);
    }
    const markers = state.mapMarkers.getLayers();
    if (markers.length) state.map.fitBounds(L.featureGroup(markers).getBounds().pad(0.15), { maxZoom: 14 });
  } catch (error) {
    console.warn("Incident map could not be refreshed.", error);
    if (error.message.includes("Sign in")) $("#map-access-note").classList.remove("hidden");
    else showToast("Incident map could not be refreshed. The reporting service may be unavailable.", "warning");
  }
}

function statusPill(status) {
  return `<span class="status-pill ${STATUS_CLASS[status] || ""}">${safeText(status)}</span>`;
}

function renderDashboard() {
  const total = state.reports.length;
  const count = (status) => state.reports.filter((report) => report.status === status).length;
  const chartStatuses = ["Submitted", "Under Verification", "Verified", "Responding", "Resolved", "Rejected"];
  const chartMax = Math.max(1, ...chartStatuses.map(count));
  const chartDescription = chartStatuses.map((status) => `${status}: ${count(status)}`).join(", ");
  const chart = `<div class="status-chart card" role="img" aria-label="Incident count by status. ${chartDescription}">${chartStatuses.map((status) => {
    const value = count(status);
    return `<div class="chart-row"><span>${safeText(status)}</span><div class="chart-track"><i class="${STATUS_CLASS[status] || ""}" style="width:${Math.round(value / chartMax * 100)}%"></i></div><strong>${value}</strong></div>`;
  }).join("")}</div>`;
  const rows = state.reports.map((report) => `<tr>
    <td><strong>${safeText(report.reference)}</strong><br>${safeText(formatTime(report.submitted_at))}</td>
    <td>${safeText(report.title)}<br><span>${safeText(report.fire_type)}</span></td>
    <td>${safeText(report.contact || "Not provided")}</td>
    <td>${safeText(report.address || "Location not provided")}${report.duplicate_count ? `<br><span class="duplicate-indicator">${report.duplicate_count} possible nearby report(s)</span>` : ""}</td>
    <td>${(report.evidence || []).length ? `${report.evidence.length} file(s)` : "None"}</td>
    <td>${statusPill(report.status)}</td>
    <td><div class="admin-actions"><button type="button" data-view-report="${safeText(report.reference)}">View</button>${report.status !== "Rejected" && report.status !== "Resolved" ? `<button type="button" data-update-report="${safeText(report.reference)}">Update status</button>` : ""}</div></td>
  </tr>`).join("");
  $("#dashboard-content").innerHTML = `
    <div class="stat-grid"><div class="stat-card"><span>Total reports</span><strong>${total}</strong></div><div class="stat-card"><span>Pending review</span><strong>${count("Submitted") + count("Under Verification")}</strong></div><div class="stat-card"><span>Verified</span><strong>${count("Verified")}</strong></div><div class="stat-card"><span>Active fires</span><strong>${count("Responding")}</strong></div><div class="stat-card"><span>Resolved</span><strong>${count("Resolved")}</strong></div></div>
    ${chart}
    <div class="admin-toolbar"><input id="admin-search" type="search" placeholder="Search reports by ID, title or location"><select id="admin-status"><option value="">All statuses</option>${["Submitted", "Under Verification", "Verified", "Responding", "Resolved", "Rejected"].map((item) => `<option>${item}</option>`).join("")}</select><button class="button button-outline button-small" id="admin-refresh" type="button">Refresh</button><button class="button button-outline button-small" id="admin-logout" type="button">Sign out</button></div>
    <div class="admin-table-wrap"><table class="admin-table"><thead><tr><th>Reference / time</th><th>Incident</th><th>Reporter / contact</th><th>Location</th><th>Evidence</th><th>Status</th><th>Actions</th></tr></thead><tbody>${rows || `<tr><td colspan="7"><div class="empty-state">No incident reports have been received.</div></td></tr>`}</tbody></table></div>`;
  $("#dashboard-content").classList.remove("hidden");
  $("#dashboard-auth").classList.add("hidden");
  $("#admin-search").addEventListener("input", filterAdminRows);
  $("#admin-status").addEventListener("change", filterAdminRows);
  $("#admin-refresh").addEventListener("click", loadDashboard);
  $("#admin-logout").addEventListener("click", logout);
  $$("[data-view-report]").forEach((button) => button.addEventListener("click", () => viewAdminReport(button.dataset.viewReport)));
  $$("[data-update-report]").forEach((button) => button.addEventListener("click", () => updateReportStatus(button.dataset.updateReport)));
}

function filterAdminRows() {
  const query = $("#admin-search").value.toLowerCase();
  const status = $("#admin-status").value;
  $$(".admin-table tbody tr").forEach((row) => {
    const matchesText = row.textContent.toLowerCase().includes(query);
    const matchesStatus = !status || row.textContent.includes(status);
    row.classList.toggle("hidden", !(matchesText && matchesStatus));
  });
}

async function viewAdminReport(reference) {
  try {
    const result = await api(`/reports/${encodeURIComponent(reference)}`);
    const report = result.report;
    const info = $("#info-content");
    info.innerHTML = `<div class="eyebrow">INCIDENT DETAILS</div><h2>${safeText(report.reference)}</h2><p><strong>${safeText(report.title)}</strong></p><p>${safeText(report.fire_type)} · ${safeText(report.status)}</p><p>${safeText(report.description)}</p><p>Location: ${safeText(report.address)}${report.landmark ? ` · ${safeText(report.landmark)}` : ""}</p><p>Coordinates: ${report.latitude ?? "—"}, ${report.longitude ?? "—"}${report.accuracy_m ? ` (±${Math.round(report.accuracy_m)} m)` : ""}</p><p>Reported: ${safeText(formatTime(report.captured_at))} · Received: ${safeText(formatTime(report.submitted_at))}</p><p>Contact: ${safeText(report.contact || "Not provided")}</p>${report.reject_reason ? `<p>Rejection reason: ${safeText(report.reject_reason)}</p>` : ""}<h3>Supporting evidence</h3><div class="admin-evidence">${(report.evidence || []).map((item) => `<a class="button button-outline button-small" href="${API}/evidence/${encodeURIComponent(report.reference)}/${encodeURIComponent(item.id)}" target="_blank" rel="noopener">Open ${safeText(item.name)} (${Math.ceil(item.size / 1024)} KB)</a>`).join("") || "<p>No evidence attached.</p>"}</div><p class="tracking-notice">Supporting media does not independently verify that an incident is genuine. Verify information through authorized procedures.</p>`;
    openDialog($("#info-dialog"));
  } catch (error) {
    showToast(error.message, "error");
  }
}

async function updateReportStatus(reference) {
  const report = state.reports.find((item) => item.reference === reference);
  if (!report) return;
  const next = prompt(`Current status: ${report.status}\nEnter a new status:\n${["Under Verification", "Verified", "Responding", "Resolved", "Rejected"].join(", ")}`);
  if (!next) return;
  const allowed = ["Under Verification", "Verified", "Responding", "Resolved", "Rejected"];
  if (!allowed.includes(next)) {
    showToast("Choose one of the listed statuses.", "warning");
    return;
  }
  let reason = "";
  if (next === "Rejected") {
    reason = prompt("Enter the reason for rejecting this report:");
    if (!reason?.trim()) {
      showToast("A reason is required to reject a report.", "warning");
      return;
    }
  }
  try {
    await api(`/reports/${encodeURIComponent(reference)}/status`, { method: "PATCH", body: JSON.stringify({ status: next, reason }) });
    showToast(`Report status updated to ${next}.`);
    await loadDashboard();
  } catch (error) {
    showToast(error.message, "error");
  }
}

async function loadDashboard() {
  try {
    const result = await api("/admin/reports");
    state.reports = result.reports;
    renderDashboard();
    await refreshMap();
  } catch (error) {
    if (state.user) showToast(error.message, "error");
    else showToast("Please sign in with an authorized account.", "warning");
  }
}

async function loadSession() {
  try {
    const result = await api("/session");
    state.csrf = result.csrf;
    state.user = result.user;
    if (state.user) {
      $("#admin-login-open").textContent = "Personnel account";
      await loadDashboard();
    }
  } catch (error) {
    if (!DEMO_MODE) console.warn("Could not check the personnel session.", error.message);
  }
}

async function handleLogin(event) {
  event.preventDefault();
  const form = event.currentTarget;
  $("#login-error").textContent = "";
  const button = $("button[type=submit]", form);
  button.disabled = true;
  try {
    const fields = Object.fromEntries(new FormData(form).entries());
    const result = await api("/login", { method: "POST", body: JSON.stringify(fields) });
    state.csrf = result.csrf;
    state.user = result.user;
    form.reset();
    closeDialog($("#login-dialog"));
    $("#admin-login-open").textContent = "Personnel account";
    await loadDashboard();
    document.location.hash = "dashboard";
    showToast("Signed in. Report details are available to authorized personnel.");
  } catch (error) {
    $("#login-error").textContent = DEMO_MODE
      ? "Admin sign-in is unavailable in this frontend-only demo. No backend is connected."
      : error.message;
  } finally {
    button.disabled = false;
  }
}

async function handleReportConfirm(event) {
  event.preventDefault();
  if (!$("#confirm-report").checked) return;
  const button = $("#submit-report");
  const progress = $("#submit-progress");
  const progressBar = $("span", progress);
  const status = $("#submit-status");
  clearTimeout(state.progressTimer);
  button.disabled = true;
  progress.classList.remove("hidden");
  progressBar.style.width = "0";
  status.textContent = navigator.onLine ? "Sending your report. Do not close this window…" : "No connection. Saving a draft on this device…";
  let payload;
  try {
    payload = currentFormPayload();
    state.activeSubmissionKey = payload.idempotency_key;
    const result = await uploadReport(payload, (percent) => {
      progressBar.style.width = `${percent}%`;
      status.textContent = `Sending report… ${percent}%`;
    });
    status.textContent = `The service accepted your report. Reference: ${result.report.reference}`;
    progressBar.style.width = "100%";
    showToast(`Report accepted by the service: ${result.report.reference}. This does not confirm dispatch.`);
    $("#tracking-reference").value = result.report.reference;
    $("#tracking-result").innerHTML = trackingCard({ ...payload, ...result.report, title: payload.title });
    await renderLocalDrafts();
    state.activeSubmissionKey = null;
    closeDialog($("#review-dialog"));
    resetReportForm();
    state.progressTimer = setTimeout(() => { progress.classList.add("hidden"); progressBar.style.width = "0"; status.textContent = ""; }, 3000);
  } catch (error) {
    if (error.status >= 400 && error.status < 500) {
      state.activeSubmissionKey = null;
      status.textContent = `The service did not accept this report: ${error.message}`;
      showToast(`Report not accepted: ${error.message}`, "error");
      return;
    }
    try {
      if (!payload) payload = currentFormPayload();
      const existing = await getDraft(payload.idempotency_key);
      await saveDraft({ ...existing, ...payload, synced: false, lastError: error.message, created_at: payload.captured_at });
    } catch (storageError) {
      console.error("Could not save an unsent report draft.", storageError);
      status.textContent = "The service did not confirm receipt, and this browser could not save a local draft. Copy your details before closing.";
      showToast("Report not sent and draft could not be stored. Keep this page open and copy your details.", "error");
      return;
    }
    status.textContent = "Not delivered. Draft saved on this device; the response team has not received it.";
    showToast("Not delivered. Your draft is saved on this device and has not reached responders.", "warning");
    $("#tracking-result").innerHTML = trackingCard(payload, true);
    await renderLocalDrafts();
    state.progressTimer = setTimeout(() => { progress.classList.add("hidden"); progressBar.style.width = "0"; }, 4500);
  } finally {
    button.disabled = false;
  }
}

function showInfo(kind) {
  const content = $("#info-content");
  if (kind === "privacy") {
    content.innerHTML = `<div class="eyebrow">FIRETRACK / PRIVACY</div><h2>Your information.</h2><p>Reports are stored by the server configured for this installation. Reporter contact information and uploaded evidence are restricted to signed-in personnel. Public reference tracking omits contact, evidence, address, and coordinates; incident locations are available only to authorized personnel.</p><p>When you request an address lookup, your coordinates are sent to OpenStreetMap’s Nominatim service. Map tiles and page fonts are loaded from third-party services.</p><p>Unsent drafts and their evidence are stored in this browser’s IndexedDB so they can be retried on this device. Browser-local drafts are not encrypted by this demo. Avoid using this development service for real personal or sensitive evidence.</p><p>Use the service only with the consent and authority required by your local policies.</p>`;
  } else {
    content.innerHTML = `<div class="eyebrow">FIRETRACK / TERMS</div><h2>Use responsibly.</h2><p>FIRETRACK is a reporting and monitoring application, not an emergency dispatch service. It does not automatically contact emergency services. Call your verified local emergency number directly when there is immediate danger.</p><p>Reports may be delayed, inaccurate, duplicated, or unverified. A report status is not a guarantee of response. Do not put yourself or others at risk to collect details or evidence.</p><p>This starter project requires a security review and a production deployment configuration before use with real incidents.</p>`;
  }
  openDialog($("#info-dialog"));
}

function initialize() {
  $("#year").textContent = String(new Date().getFullYear());
  const preparedAt = new Date();
  $("#captured-at").value = formatTime(preparedAt);
  $("#captured-at-iso").value = preparedAt.toISOString();
  updateNetwork();
  if (DEMO_MODE) {
    $("#demo-notice").classList.remove("hidden");
    $("#map-access-note").textContent = "The frontend demo has no reporting API or shared incident database.";
    $("#map-access-note").classList.remove("hidden");
  }
  window.addEventListener("online", () => { updateNetwork(); attemptSync(); });
  window.addEventListener("offline", updateNetwork);
  window.addEventListener("hashchange", () => {
    if (location.hash === "#track") attemptSync();
  });
  $("#menu-toggle").addEventListener("click", () => {
    const open = $("#primary-nav").classList.toggle("open");
    $("#menu-toggle").setAttribute("aria-expanded", String(open));
  });
  $$("#primary-nav a").forEach((link) => link.addEventListener("click", () => {
    $("#primary-nav").classList.remove("open");
    $("#menu-toggle").setAttribute("aria-expanded", "false");
  }));
  $$('a[href="#report"]').forEach((link) => link.addEventListener("click", askForLocation));
  $("#locate-button").addEventListener("click", askForLocation);
  $("#report-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!event.currentTarget.reportValidity()) return;
    clearTimeout(state.progressTimer);
    $("#submit-status").textContent = "";
    $("#submit-progress").classList.add("hidden");
    $("#submit-progress span").style.width = "0";
    const capturedAt = new Date();
    $("#captured-at").value = formatTime(capturedAt);
    $("#captured-at-iso").value = capturedAt.toISOString();
    $("#review-summary").innerHTML = `<strong>${safeText($('[name="title"]').value)}</strong><p>${safeText($('[name="fire_type"]').value)} · ${safeText($("#address").value)}</p><p>${safeText($('[name="description"]').value)}</p><p>Prepared ${safeText($("#captured-at").value)}. ${state.selectedFiles.length} evidence file(s) attached.</p>`;
    $("#confirm-report").checked = false;
    openDialog($("#review-dialog"));
  });
  $("#review-form").addEventListener("submit", handleReportConfirm);
  $("#evidence").addEventListener("change", async (event) => {
    const files = [...event.target.files];
    if (files.length > 4) {
      showToast("Choose no more than 4 evidence files.", "error");
      event.target.value = "";
      return;
    }
    const size = files.reduce((total, file) => total + file.size, 0);
    if (files.some((file) => !ALLOWED_EVIDENCE.has(file.type))) {
      showToast("Unsupported file. Choose JPEG, PNG, WEBP, MP4 or WEBM.", "error");
      event.target.value = "";
      return;
    }
    if (size > MAX_EVIDENCE_BYTES) {
      showToast("Evidence files must total no more than 8 MB.", "error");
      event.target.value = "";
      return;
    }
    try {
      state.selectedFiles = await Promise.all(files.map(readFile));
      renderEvidencePreview();
    } catch (error) { showToast(error.message, "error"); }
  });
  $("#tracking-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const reference = $("#tracking-reference").value.trim();
    if (reference) trackReport(reference);
  });
  $("#map-status-filter").addEventListener("change", refreshMap);
  $("#refresh-map").addEventListener("click", refreshMap);
  $("#resident-tab").addEventListener("click", () => {
    $("#resident-tab").classList.add("active"); $("#personnel-tab").classList.remove("active");
    $("#resident-tab").setAttribute("aria-selected", "true"); $("#personnel-tab").setAttribute("aria-selected", "false");
    $("#resident-steps").classList.remove("hidden"); $("#personnel-steps").classList.add("hidden");
  });
  $("#personnel-tab").addEventListener("click", () => {
    $("#personnel-tab").classList.add("active"); $("#resident-tab").classList.remove("active");
    $("#personnel-tab").setAttribute("aria-selected", "true"); $("#resident-tab").setAttribute("aria-selected", "false");
    $("#personnel-steps").classList.remove("hidden"); $("#resident-steps").classList.add("hidden");
  });
  $("#admin-login-open").addEventListener("click", () => {
    if (state.user) document.location.hash = "dashboard";
    else openDialog($("#login-dialog"));
  });
  $("#dashboard-signin").addEventListener("click", () => {
    if (state.user) document.location.hash = "dashboard";
    else openDialog($("#login-dialog"));
  });
  $("#dashboard-login-open").addEventListener("click", () => openDialog($("#login-dialog")));
  $("#login-form").addEventListener("submit", handleLogin);
  $$("[data-close-dialog]").forEach((button) => button.addEventListener("click", () => closeDialog(button.closest("dialog"))));
  $$("[data-info]").forEach((button) => button.addEventListener("click", () => showInfo(button.dataset.info)));
  $$(".dialog").forEach((dialog) => dialog.addEventListener("click", (event) => {
    if (event.target === dialog) closeDialog(dialog);
  }));
  initializeReportMap();
  initializeIncidentMap();
  loadSession();
  attemptSync();
  renderLocalDrafts();
  window.setInterval(() => {
    if (document.visibilityState !== "visible") return;
    if (state.user) loadDashboard();
  }, 30000);
  if ("serviceWorker" in navigator && location.protocol !== "file:") {
    navigator.serviceWorker.register("/service-worker.js").catch((error) => console.warn("PWA offline caching is unavailable.", error));
  }
}

document.addEventListener("DOMContentLoaded", initialize);
