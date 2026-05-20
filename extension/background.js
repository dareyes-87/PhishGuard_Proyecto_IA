/**
 * background.js — Service Worker PhishGuard v2.0 (Fase 3)
 *
 * Nuevas funcionalidades:
 *  - Análisis de cadena de redirecciones (el backend lo resuelve)
 *  - Persistencia de estadísticas históricas en chrome.storage.local
 *  - Soporte para mensaje GET_STATS desde el popup/stats.html
 */

const API_BASE = "http://localhost:8000";
const CACHE_TTL = 5 * 60 * 1000; // 5 minutos

const SKIP_PREFIXES = [
  "chrome://", "chrome-extension://", "about:", "data:",
  "file://", "devtools://", "edge://"
];
const SKIP_DOMAINS = ["localhost", "127.0.0.1", "0.0.0.0", "::1"];

const cache = new Map();
const userBypassed = new Set();

// ── Helpers básicos ────────────────────────────────────────────────────────────
function shouldSkip(url) {
  if (!url) return true;
  if (SKIP_PREFIXES.some(p => url.startsWith(p))) return true;
  try {
    const host = new URL(url).hostname;
    if (SKIP_DOMAINS.some(d => host === d || host.endsWith(`.${d}`))) return true;
  } catch { return true; }
  return false;
}

function getCached(url) {
  const entry = cache.get(url);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL) { cache.delete(url); return null; }
  return entry.result;
}

function setCache(url, result) {
  cache.set(url, { result, timestamp: Date.now() });
  if (cache.size > 100) {
    const oldest = [...cache.entries()].sort((a, b) => a[1].timestamp - b[1].timestamp)[0];
    if (oldest) cache.delete(oldest[0]);
  }
}

/** Actualiza ícono, badge y tooltip del tab */
async function setIcon(tabId, state, score) {
  const cfg = {
    SAFE:      { color: "#28A745", text: "✓",   title: `Seguro (${score}/100)` },
    SUSPICIOUS:{ color: "#FFC107", text: "!",   title: `Sospechoso (${score}/100)` },
    DANGEROUS: { color: "#DC3545", text: "✗",   title: `PELIGROSO (${score}/100) — bloqueado` },
    ANALYZING: { color: "#6C757D", text: "···", title: "Analizando..." },
    ERROR:     { color: "#ADB5BD", text: "?",   title: "Sin conexión con API" },
  }[state] || { color: "#ADB5BD", text: "?", title: "?" };

  try {
    await chrome.action.setBadgeText({ tabId, text: cfg.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
    await chrome.action.setTitle({ tabId, title: `PhishGuard: ${cfg.title}` });
  } catch (_) {}
}

/** Llama al backend (que resuelve la cadena de redirecciones internamente) */
async function callAPI(url, isPopup = false) {
  const cached = getCached(url);
  if (cached) return cached;

  try {
    const resp = await fetch(`${API_BASE}/predict`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, is_popup: isPopup }),
      signal: AbortSignal.timeout(15000) // 15s para dar tiempo a resolver redirecciones
    });
    if (!resp.ok) return null;
    const result = await resp.json();
    setCache(url, result);
    return result;
  } catch {
    return null;
  }
}

/** Redirige el tab a la página de bloqueo */
async function blockTab(tabId, originalUrl, result) {
  const factors = encodeURIComponent(JSON.stringify(result.risk_factors || []));
  const chain   = encodeURIComponent(JSON.stringify(result.redirect_chain || []));
  const warningUrl = chrome.runtime.getURL(
    `warning.html?url=${encodeURIComponent(originalUrl)}&score=${result.score}&factors=${factors}&chain=${chain}&finalUrl=${encodeURIComponent(result.final_url || originalUrl)}`
  );
  try { await chrome.tabs.update(tabId, { url: warningUrl }); } catch (_) {}
}

function notify(domain, score) {
  chrome.notifications.create(`phish_${Date.now()}`, {
    type: "basic",
    iconUrl: "icons/icon-red-128.png",
    title: "⚠️ PhishGuard: Phishing Detectado",
    message: `"${domain}" fue bloqueado.\nPuntuación de riesgo: ${score}/100`,
    priority: 2
  });
}

// ── Estadísticas históricas ────────────────────────────────────────────────────
/**
 * Estructura guardada en chrome.storage.local bajo la clave "phishguard_stats":
 * {
 *   total: number,
 *   safe: number,
 *   suspicious: number,
 *   dangerous: number,
 *   history: [{ url, domain, label, score, timestamp, redirectCount }]  ← últimas 200
 * }
 */
const STATS_KEY = "phishguard_stats";
const MAX_HISTORY = 200;

async function loadStats() {
  return new Promise(resolve => {
    chrome.storage.local.get(STATS_KEY, data => {
      resolve(data[STATS_KEY] || {
        total: 0, safe: 0, suspicious: 0, dangerous: 0, history: []
      });
    });
  });
}

async function saveStats(stats) {
  return new Promise(resolve => {
    chrome.storage.local.set({ [STATS_KEY]: stats }, resolve);
  });
}

async function recordAnalysis(result) {
  try {
    const stats = await loadStats();
    stats.total++;

    const label = result.label || "ERROR";
    if (label === "SAFE")       stats.safe++;
    else if (label === "SUSPICIOUS") stats.suspicious++;
    else if (label === "DANGEROUS")  stats.dangerous++;

    let domain = "—";
    try { domain = new URL(result.final_url || result.url || "").hostname; } catch {}

    // Agregar al historial (al frente, limitar a MAX_HISTORY)
    stats.history.unshift({
      url:           result.url || "",
      finalUrl:      result.final_url || result.url || "",
      domain,
      label,
      score:         result.score || 0,
      redirectCount: result.redirect_count || 0,
      timestamp:     Date.now()
    });

    if (stats.history.length > MAX_HISTORY) {
      stats.history = stats.history.slice(0, MAX_HISTORY);
    }

    await saveStats(stats);
  } catch (e) {
    console.error("[PhishGuard] Error guardando estadísticas:", e);
  }
}

// ── Listener principal (CON DETECCIÓN DE CONTEXTO POP-UP) ──────────────────
chrome.webNavigation.onBeforeNavigate.addListener(async ({ tabId, url, frameId }) => {
  if (frameId !== 0) return; 
  if (shouldSkip(url)) return;
  if (userBypassed.has(url)) {
    userBypassed.delete(url);
    return;
  }

  // 1. DETERMINAR SI ES UN POP-UP ANTES DE LLAMAR A LA API
  let isPopup = false;
  try {
    const tab = await chrome.tabs.get(tabId);
    // Si tiene openerTabId, fue abierta por otra pestaña (Pop-up/Pop-under)
    if (tab && tab.openerTabId) {
      isPopup = true;
    }
  } catch (e) {
    // Si la pestaña se cierra muy rápido, fallará aquí, lo cual es normal
  }

  await setIcon(tabId, "ANALYZING", 0);

  // 2. LLAMADA A LA API PASANDO EL FLAG 'isPopup'
  // Aquí es donde va la línea que preguntabas:
  const result = await callAPI(url, isPopup); 

  if (!result) {
    await setIcon(tabId, "ERROR", 0);
    await chrome.storage.session.set({ [`tab_${tabId}`]: { label: "ERROR", score: 0, url } });
    return;
  }

  // 3. REGISTRAR Y PROCESAR RESULTADO
  await recordAnalysis(result);
  await setIcon(tabId, result.label, result.score);
  await chrome.storage.session.set({ [`tab_${tabId}`]: result });

  if (result.label === "DANGEROUS") {
    let domain = url;
    try { domain = new URL(url).hostname; } catch {}

    if (isPopup) {
      // 💥 Si el backend dice que es peligroso Y es un pop-up: Cerramos de inmediato
      try {
        await chrome.tabs.remove(tabId);
        console.log(`[PhishGuard] Pop-up bloqueado y cerrado: ${domain}`);
      } catch (e) {
        // Si no se puede cerrar, mostramos el warning.html
        notify(domain, result.score);
        await blockTab(tabId, url, result);
      }
    } else {
      // 🛑 Si es navegación manual: Pantalla roja de advertencia
      notify(domain, result.score);
      await blockTab(tabId, url, result);
    }
  }
});

// ── Limpieza y sincronización de íconos ───────────────────────────────────────
chrome.tabs.onRemoved.addListener(tabId => {
  chrome.storage.session.remove(`tab_${tabId}`);
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const data = await chrome.storage.session.get(`tab_${tabId}`);
  const result = data[`tab_${tabId}`];
  if (result) {
    await setIcon(tabId, result.label, result.score);
  } else {
    try {
      await chrome.action.setBadgeText({ tabId, text: "" });
      await chrome.action.setTitle({ tabId, title: "PhishGuard" });
    } catch (_) {}
  }
});

// ── Mensajes desde popup, stats.html y warning.html ───────────────────────────
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {

  if (msg.type === "GET_RESULT") {
    chrome.storage.session.get(`tab_${msg.tabId}`, data => {
      sendResponse({ result: data[`tab_${msg.tabId}`] || null });
    });
    return true;
  }

  if (msg.type === "ANALYZE_URL") {
    callAPI(msg.url).then(async result => {
      if (result) await recordAnalysis(result);
      sendResponse({ success: !!result, result });
    });
    return true;
  }

  if (msg.type === "USER_BYPASS") {
    if (msg.url) userBypassed.add(msg.url);
    sendResponse({ ok: true });
    return true;
  }

  // Dashboard de estadísticas
  if (msg.type === "GET_STATS") {
    loadStats().then(stats => sendResponse({ stats }));
    return true;
  }

  // Limpiar estadísticas (desde el dashboard)
  if (msg.type === "CLEAR_STATS") {
    const empty = { total: 0, safe: 0, suspicious: 0, dangerous: 0, history: [] };
    saveStats(empty).then(() => sendResponse({ ok: true }));
    return true;
  }
});

console.log("[PhishGuard] Agente v2.0 iniciado — con cadena de redirecciones y estadísticas.");
