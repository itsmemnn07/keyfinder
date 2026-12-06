if (typeof KeyFinderUtils === "undefined" && typeof importScripts === "function") {
  importScripts("/js/utils.js");
}
if (typeof KeyFinderMLFeatures === "undefined" && typeof importScripts === "function") {
  importScripts("/js/ml-features.js");
}
if (typeof KeyFinderMLInference === "undefined" && typeof importScripts === "function") {
  importScripts("/js/ml-inference.js");
}

const KEYWORDS_KEY = "kf_keywords";
const FINDINGS_KEY = "kf_findings";
const SETTINGS_KEY = "kf_settings";
const RECON_KEY = "kf_recon";
const MAX_FINDINGS = 5000;
const MAX_RECON_DOMAINS = 200;
const MAX_KEYWORDS = 50;
const MAX_KEYWORD_LENGTH = 50;
const VALID_STATUSES = new Set(["open", "acknowledged", "false_positive", "resolved"]);
const VALID_ML_MODES = new Set(["disabled", "shadow", "ml_primary"]);
const DEFAULT_SETTINGS = {
  paused: false,
  excludedDomains: [],
  mlMode: "shadow",
  mlEndpointUrl: "",
  mlAuthToken: "",
  mlTimeoutMs: 2500,
};

const DEFAULT_KEYWORDS = [
  "key", "api_key", "apikey", "api-key", "secret", "token",
  "access_token", "auth", "credential", "password",
  "client_id", "client_secret"
];

// Serialize all storage writes to prevent race conditions
let storageQueue = Promise.resolve();
function enqueue(fn) {
  storageQueue = storageQueue.then(fn, fn);
  return storageQueue;
}

// --- Per-tab alert icon ---
const alertTabs = new Set();
let alertIconCache = null;

async function buildAlertIcons() {
  if (alertIconCache) return alertIconCache;
  const sizes = [16, 48];
  const imageData = {};
  for (const size of sizes) {
    const resp = await fetch(chrome.runtime.getURL(`icons/icon${size}.png`));
    const blob = await resp.blob();
    const bitmap = await createImageBitmap(blob);
    const canvas = new OffscreenCanvas(size, size);
    const ctx = canvas.getContext("2d");
    ctx.drawImage(bitmap, 0, 0, size, size);
    // Red alert dot in top-right
    const r = Math.max(3, Math.round(size * 0.22));
    const cx = size - r - 1;
    const cy = r + 1;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.fillStyle = "#ff4444";
    ctx.fill();
    ctx.lineWidth = size >= 48 ? 2 : 1;
    ctx.strokeStyle = "#0f0f0f";
    ctx.stroke();
    imageData[size] = ctx.getImageData(0, 0, size, size);
  }
  alertIconCache = imageData;
  return imageData;
}

async function setAlertIcon(tabId) {
  if (alertTabs.has(tabId)) return;
  alertTabs.add(tabId);
  try {
    const imageData = await buildAlertIcons();
    await chrome.action.setIcon({ tabId, imageData });
  } catch {}
}

function resetTabIcon(tabId) {
  if (!alertTabs.delete(tabId)) return;
  try {
    chrome.action.setIcon({
      tabId,
      path: { "16": "icons/icon16.png", "48": "icons/icon48.png", "128": "icons/icon128.png" }
    });
  } catch {}
}

if (typeof chrome !== "undefined" && chrome.tabs) {
  // Reset icon when a tab navigates to a new page
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (changeInfo.status === "loading") {
      resetTabIcon(tabId);
    }
  });

  // Clean up when a tab is closed
  chrome.tabs.onRemoved.addListener((tabId) => {
    alertTabs.delete(tabId);
  });
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  chrome.runtime.onInstalled.addListener(async (details) => {
    if (details.reason === "install") {
      await chrome.storage.local.set({
        [KEYWORDS_KEY]: DEFAULT_KEYWORDS,
        [FINDINGS_KEY]: [],
        [SETTINGS_KEY]: DEFAULT_SETTINGS,
      });
    }
  });

  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.type === "finding") {
      if (sender.tab?.id) setAlertIcon(sender.tab.id);
      enqueue(() => saveFinding(request.data))
        .then((saved) => {
          if (saved && saved.inserted && saved.id && saved.mlFeatures) {
            scheduleInference(saved.id);
          }
          sendResponse({ ok: true });
        });
      return true;
    }
    if (request.type === "getKeywords") {
      getKeywords().then((keywords) => sendResponse({ keywords }));
      return true;
    }
    if (request.type === "getFindings") {
      getFindings().then((findings) => sendResponse({ findings }));
      return true;
    }
    if (request.type === "addKeyword") {
      enqueue(() => addKeyword(request.keyword)).then((result) => sendResponse(result));
      return true;
    }
    if (request.type === "removeKeyword") {
      enqueue(() => removeKeyword(request.keyword)).then(() => sendResponse({ ok: true }));
      return true;
    }
    if (request.type === "removeFinding") {
      enqueue(() => removeFinding(request.findingId)).then(() => sendResponse({ ok: true }));
      return true;
    }
    if (request.type === "clearFindings") {
      enqueue(() => clearFindings()).then(() => sendResponse({ ok: true }));
      return true;
    }
    if (request.type === "exportFindings") {
      getFindings().then((findings) => sendResponse({ findings }));
      return true;
    }
    if (request.type === "getSettings") {
      getSettings().then((settings) => sendResponse({ settings }));
      return true;
    }
    if (request.type === "updateSettings") {
      enqueue(() => updateSettings(request.patch || {})).then((settings) => sendResponse({ ok: true, settings }));
      return true;
    }
    if (request.type === "updateFindingStatus") {
      enqueue(() => updateFindingStatus(request.findingId, request.status)).then((result) => sendResponse(result));
      return true;
    }
    if (request.type === "setReviewedLabel") {
      enqueue(() => updateFindingReviewedLabel(request.findingId, request.reviewedRiskLabel)).then((result) => sendResponse(result));
      return true;
    }
    if (request.type === "rerunMlInference") {
      rerunAllMlInference().then((summary) => sendResponse({ ok: true, ...summary }));
      return true;
    }
    if (request.type === "recon") {
      enqueue(() => saveRecon(request.data)).then(() => sendResponse({ ok: true }));
      return true;
    }
    if (request.type === "getRecon") {
      getRecon().then((recon) => sendResponse({ recon }));
      return true;
    }
    if (request.type === "clearRecon") {
      enqueue(() => clearRecon()).then(() => sendResponse({ ok: true }));
      return true;
    }
  });
}

async function getKeywords() {
  const result = await chrome.storage.local.get(KEYWORDS_KEY);
  return result[KEYWORDS_KEY] || DEFAULT_KEYWORDS;
}

async function addKeyword(keyword) {
  const keywords = await getKeywords();
  const normalized = keyword.trim().toLowerCase();
  if (!normalized) return { ok: false, error: "Keyword cannot be empty." };
  if (normalized.length > MAX_KEYWORD_LENGTH) return { ok: false, error: `Keyword must be ${MAX_KEYWORD_LENGTH} characters or fewer.` };
  if (keywords.length >= MAX_KEYWORDS) return { ok: false, error: `Maximum of ${MAX_KEYWORDS} keywords allowed.` };
  if (keywords.includes(normalized)) return { ok: false, error: "Keyword already exists." };
  keywords.push(normalized);
  await chrome.storage.local.set({ [KEYWORDS_KEY]: keywords });
  return { ok: true };
}

async function removeKeyword(keyword) {
  const keywords = await getKeywords();
  await chrome.storage.local.set({ [KEYWORDS_KEY]: keywords.filter((k) => k !== keyword) });
}

async function getFindings() {
  const result = await chrome.storage.local.get(FINDINGS_KEY);
  return result[FINDINGS_KEY] || [];
}

function updateActionBadge(count) {
  if (typeof chrome === "undefined" || !chrome.action || !chrome.action.setBadgeText) return;
  try {
    chrome.action.setBadgeText({ text: count > 0 ? String(count) : "" });
    if (count > 0 && chrome.action.setBadgeBackgroundColor) {
      chrome.action.setBadgeBackgroundColor({ color: "#e74c3c" });
    }
  } catch {}
}

function validateFindingFeatures(normalized, rawFinding) {
  const hasMlInput =
    (rawFinding && rawFinding.mlFeatures != null) ||
    (rawFinding && rawFinding.featureSchemaVersion != null);
  if (!hasMlInput || typeof KeyFinderMLFeatures === "undefined") {
    return normalized;
  }

  const check = KeyFinderMLFeatures.validateFeaturesEnvelope({
    featureSchemaVersion: rawFinding.featureSchemaVersion,
    features: rawFinding.mlFeatures,
  });

  if (!check.valid) {
    const next = { ...normalized };
    delete next.mlFeatures;
    next.featureSchemaVersion = rawFinding.featureSchemaVersion ?? null;
    next.featureValidationError = check.errors.join("; ");
    try {
      console.warn("[KeyFinder] ML feature validation error:", next.featureValidationError);
    } catch {}
    return next;
  }

  return {
    ...normalized,
    featureSchemaVersion: KeyFinderMLFeatures.FEATURE_SCHEMA_VERSION,
    mlFeatures: {
      ...check.normalized,
      occurrence_count: normalized.occurrenceCount || 1,
    },
  };
}

async function saveFinding(finding) {
  const findings = await getFindings();
  let normalized = KeyFinderUtils.normalizeFinding(finding);
  normalized.heuristicRiskLevel = normalized.heuristicRiskLevel || normalized.riskLevel || normalized.severity;
  normalized.heuristicRiskScore = typeof normalized.heuristicRiskScore === "number"
    ? normalized.heuristicRiskScore
    : normalized.riskScore;
  normalized = validateFindingFeatures(normalized, finding);

  const dedupeKey = KeyFinderUtils.getFindingDedupeKey(normalized);
  const existingIdx = findings.findIndex(
    (f) => KeyFinderUtils.getFindingDedupeKey(KeyFinderUtils.normalizeFinding(f)) === dedupeKey
  );
  if (existingIdx !== -1) {
    const existing = KeyFinderUtils.normalizeFinding(findings[existingIdx]);
    existing.occurrenceCount = (existing.occurrenceCount || 1) + 1;
    existing.lastSeen = normalized.timestamp;
    if (existing.mlFeatures && typeof existing.mlFeatures === "object") {
      existing.mlFeatures = {
        ...existing.mlFeatures,
        occurrence_count: existing.occurrenceCount,
      };
    }
    findings[existingIdx] = existing;
    await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
    return { inserted: false, id: existing.id, mlFeatures: existing.mlFeatures || null };
  }

  normalized.id = (typeof crypto !== "undefined" && crypto.randomUUID)
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  findings.push(normalized);

  // Evict oldest findings when cap is exceeded
  if (findings.length > MAX_FINDINGS) {
    findings.splice(0, findings.length - MAX_FINDINGS);
  }

  await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
  updateActionBadge(findings.length);
  return { inserted: true, id: normalized.id, mlFeatures: normalized.mlFeatures || null };
}

async function applyInferenceToFinding(findingId, prediction, mode) {
  if (typeof KeyFinderMLInference === "undefined") return false;
  const findings = await getFindings();
  const idx = findings.findIndex((f) => f.id === findingId);
  if (idx === -1) return false;
  findings[idx] = KeyFinderMLInference.applyPrediction(findings[idx], prediction, mode);
  await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
  return true;
}

async function scheduleInference(findingId, optionsOverride = null) {
  if (typeof KeyFinderMLInference === "undefined") return null;
  const settings = await getSettings();
  if (settings.mlMode === "disabled" && !optionsOverride) return null;

  const findings = await getFindings();
  const target = findings.find((f) => f.id === findingId);
  if (!target || !target.mlFeatures) return null;

  const opts = optionsOverride || {
    mode: settings.mlMode,
    endpointUrl: settings.mlEndpointUrl,
    authToken: settings.mlAuthToken,
    timeoutMs: settings.mlTimeoutMs,
    expectedSchemaVersion: target.featureSchemaVersion || 1,
  };

  const prediction = await KeyFinderMLInference.predict(target.mlFeatures, opts);
  await enqueue(() => applyInferenceToFinding(findingId, prediction, opts.mode));
  return prediction;
}

async function rerunAllMlInference(optionsOverride = null) {
  if (typeof KeyFinderMLInference === "undefined") return { processed: 0, succeeded: 0 };
  const settings = await getSettings();
  const findings = await getFindings();
  let processed = 0;
  let succeeded = 0;
  for (const f of findings) {
    if (!f.id || !f.mlFeatures) continue;
    processed++;
    const pred = await scheduleInference(f.id, optionsOverride || {
      mode: settings.mlMode,
      endpointUrl: settings.mlEndpointUrl,
      authToken: settings.mlAuthToken,
      timeoutMs: settings.mlTimeoutMs,
      expectedSchemaVersion: f.featureSchemaVersion || 1,
    });
    if (pred && pred.status === "success") succeeded++;
  }
  return { processed, succeeded };
}

async function removeFinding(findingId) {
  const findings = await getFindings();
  const updated = findings.filter((f) => f.id !== findingId);
  await chrome.storage.local.set({ [FINDINGS_KEY]: updated });
  updateActionBadge(updated.length);
}

async function clearFindings() {
  await chrome.storage.local.set({ [FINDINGS_KEY]: [] });
  updateActionBadge(0);
  for (const tabId of [...alertTabs]) {
    resetTabIcon(tabId);
  }
}

async function getSettings() {
  const result = await chrome.storage.local.get(SETTINGS_KEY);
  const raw = result[SETTINGS_KEY] || {};
  const mlEndpointUrl = typeof raw.mlEndpointUrl === "string" ? raw.mlEndpointUrl.trim() : "";
  let mlMode = VALID_ML_MODES.has(raw.mlMode) ? raw.mlMode : DEFAULT_SETTINGS.mlMode;
  if (mlMode === "ml_primary" && !mlEndpointUrl) {
    mlMode = "shadow";
  }
  return {
    paused: Boolean(raw.paused),
    excludedDomains: Array.isArray(raw.excludedDomains) ? raw.excludedDomains : [],
    mlMode,
    mlEndpointUrl,
    mlAuthToken: typeof raw.mlAuthToken === "string" ? raw.mlAuthToken : "",
    mlTimeoutMs: typeof raw.mlTimeoutMs === "number" && raw.mlTimeoutMs >= 200 ? raw.mlTimeoutMs : DEFAULT_SETTINGS.mlTimeoutMs,
  };
}

async function updateSettings(patch) {
  const current = await getSettings();
  const nextEndpoint = typeof patch.mlEndpointUrl === "string"
    ? patch.mlEndpointUrl.trim()
    : current.mlEndpointUrl;
  let nextMode = VALID_ML_MODES.has(patch.mlMode) ? patch.mlMode : current.mlMode;
  // Never allow ml_primary without an explicitly configured inference endpoint
  if (nextMode === "ml_primary" && !nextEndpoint) {
    nextMode = "shadow";
  }
  const next = {
    paused: typeof patch.paused === "boolean" ? patch.paused : current.paused,
    excludedDomains: Array.isArray(patch.excludedDomains)
      ? [...new Set(patch.excludedDomains.map((d) => String(d).trim().toLowerCase()).filter(Boolean))]
      : current.excludedDomains,
    mlMode: nextMode,
    mlEndpointUrl: nextEndpoint,
    mlAuthToken: typeof patch.mlAuthToken === "string" ? patch.mlAuthToken.trim() : current.mlAuthToken,
    mlTimeoutMs: typeof patch.mlTimeoutMs === "number" && patch.mlTimeoutMs >= 200 ? Math.min(30000, Math.round(patch.mlTimeoutMs)) : current.mlTimeoutMs,
  };
  await chrome.storage.local.set({ [SETTINGS_KEY]: next });
  return next;
}

async function updateFindingStatus(findingId, status) {
  if (!VALID_STATUSES.has(status)) {
    return { ok: false, error: "Invalid status." };
  }
  const findings = await getFindings();
  const idx = findings.findIndex((f) => f.id === findingId);
  if (idx === -1) return { ok: false, error: "Finding not found." };
  findings[idx] = { ...findings[idx], status };
  await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
  return { ok: true };
}

async function updateFindingReviewedLabel(findingId, reviewedRiskLabel) {
  const validLabels = new Set(["Critical", "High", "Medium", "Low", "Info"]);
  if (reviewedRiskLabel !== null && !validLabels.has(reviewedRiskLabel)) {
    return { ok: false, error: "Invalid reviewed risk label." };
  }
  const findings = await getFindings();
  const idx = findings.findIndex((f) => f.id === findingId);
  if (idx === -1) return { ok: false, error: "Finding not found." };
  findings[idx] = { ...findings[idx], reviewedRiskLabel };
  await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
  return { ok: true };
}

async function getRecon() {
  const result = await chrome.storage.local.get(RECON_KEY);
  return result[RECON_KEY] || {};
}

async function saveRecon(payload) {
  if (!payload || !payload.domain) return;
  const recon = await getRecon();
  const domain = String(payload.domain).toLowerCase();
  const existing = recon[domain] || {
    domain,
    thirdPartyScripts: [],
    sourceMaps: [],
    endpoints: [],
    lastSeen: 0,
  };

  const mergeBy = (arr, items, keyFn, cap) => {
    const map = new Map(arr.map((x) => [keyFn(x), x]));
    for (const item of items || []) {
      map.set(keyFn(item), item);
      if (map.size >= cap) break;
    }
    return [...map.values()].slice(0, cap);
  };

  existing.thirdPartyScripts = mergeBy(existing.thirdPartyScripts, payload.thirdPartyScripts, (x) => x.origin, 50);
  existing.sourceMaps = mergeBy(existing.sourceMaps, payload.sourceMaps, (x) => x.mapUrl, 30);
  existing.endpoints = mergeBy(existing.endpoints, payload.endpoints, (x) => x, 80);
  existing.lastSeen = payload.timestamp || Date.now();
  recon[domain] = existing;

  const domains = Object.keys(recon);
  if (domains.length > MAX_RECON_DOMAINS) {
    domains.sort((a, b) => (recon[a].lastSeen || 0) - (recon[b].lastSeen || 0));
    for (const old of domains.slice(0, domains.length - MAX_RECON_DOMAINS)) {
      delete recon[old];
    }
  }

  await chrome.storage.local.set({ [RECON_KEY]: recon });
}

async function clearRecon() {
  await chrome.storage.local.set({ [RECON_KEY]: {} });
}

const bgApi = {
  MAX_FINDINGS,
  DEFAULT_SETTINGS,
  getFindings,
  saveFinding,
  removeFinding,
  clearFindings,
  getSettings,
  updateSettings,
  updateFindingStatus,
  updateFindingReviewedLabel,
  scheduleInference,
  rerunAllMlInference,
};

if (typeof globalThis !== "undefined") {
  globalThis.KeyFinderBackground = bgApi;
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = bgApi;
}
