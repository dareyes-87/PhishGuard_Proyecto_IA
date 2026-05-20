/**
 * popup.js — PhishGuard v2.0 (Fase 3)
 * - Visualiza la cadena de redirecciones
 * - Botón "Exportar PDF" → abre report.html con datos del análisis
 * - Botón "Ver estadísticas" → abre stats.html
 */

const STATES = {
  SAFE:       { icon: "✅", title: "Sitio Seguro",           cls: "safe",       color: "#28A745" },
  SUSPICIOUS: { icon: "⚠️", title: "Procede con Precaución", cls: "suspicious", color: "#FFC107" },
  DANGEROUS:  { icon: "🚫", title: "SITIO PELIGROSO",        cls: "dangerous",  color: "#DC3545" },
  ANALYZING:  { icon: "🔍", title: "Analizando...",           cls: "analyzing",  color: "#6C757D" },
  ERROR:      { icon: "❓", title: "API no disponible",       cls: "error",      color: "#ADB5BD" },
};

function domain(url) {
  try { return new URL(url).hostname; } catch { return url || "—"; }
}

function esc(str) {
  const d = document.createElement("div");
  d.appendChild(document.createTextNode(str || ""));
  return d.innerHTML;
}

function truncate(str, n = 55) {
  if (!str) return "—";
  return str.length > n ? str.slice(0, n) + "…" : str;
}

function render(result, currentUrl) {
  const state = STATES[result?.label] || STATES.ERROR;
  const url   = result?.url || currentUrl || "";
  const score = result?.score ?? 0;

  document.getElementById("loading").style.display = "none";
  document.getElementById("content").style.display = "block";

  // Header
  const header = document.getElementById("header");
  header.className = `header ${state.cls}`;
  document.getElementById("h-icon").textContent   = state.icon;
  document.getElementById("h-title").textContent  = state.title;
  document.getElementById("h-domain").textContent = domain(result?.final_url || url);

  // Mostrar URL final si difiere de la original
  const finalUrlBadge = document.getElementById("final-url-badge");
  if (result?.final_url && result.final_url !== url) {
    finalUrlBadge.style.display = "block";
    document.getElementById("final-url-text").textContent = truncate(result.final_url, 50);
  }

  // Score bar
  document.getElementById("score-num").textContent = `${score} / 100`;
  const fill = document.getElementById("bar-fill");
  fill.style.width      = `${score}%`;
  fill.style.background = state.color;

  // ── Cadena de redirecciones ──────────────────────────────────────────────
  const chain = result?.redirect_chain || [];
  const chainSection = document.getElementById("redirect-section");

  if (chain.length > 1) {
    chainSection.style.display = "block";
    const chainList = document.getElementById("chain-list");
    chainList.innerHTML = "";

    chain.forEach((hop, i) => {
      const isLast = i === chain.length - 1;
      const el = document.createElement("div");
      el.className = `hop ${isLast ? "hop-final" : ""}`;
      el.innerHTML = `
        <div class="hop-step">${hop.step + 1}</div>
        <div class="hop-info">
          <div class="hop-domain">${esc(hop.domain)}</div>
          <div class="hop-url">${esc(truncate(hop.url, 48))}</div>
        </div>
        <div class="hop-status ${hop.status_code >= 300 && hop.status_code < 400 ? "redirect" : "final"}">
          ${hop.status_code || "SSL"}
        </div>`;
      chainList.appendChild(el);

      // Flecha entre saltos
      if (!isLast) {
        const arrow = document.createElement("div");
        arrow.className = "hop-arrow";
        arrow.textContent = "↓";
        chainList.appendChild(arrow);
      }
    });
  }

  // ── Factores de riesgo ───────────────────────────────────────────────────
  const list = document.getElementById("factors-list");
  list.innerHTML = "";
  const factors = result?.risk_factors || [];
  if (factors.length) {
    factors.forEach(f => {
      const el = document.createElement("div");
      el.className = "factor";
      el.innerHTML = `
        <div class="factor-icon">⚠</div>
        <div>
          <div class="factor-name">${esc(f.name)}</div>
          <div class="factor-desc">${esc(f.description)}</div>
        </div>`;
      list.appendChild(el);
    });
  } else {
    list.innerHTML = `<div class="empty-msg">${
      result?.label === "SAFE"
        ? "✓ No se detectaron factores de riesgo."
        : "Sin detalles adicionales."
    }</div>`;
  }

  // ── Botones de acción (DANGEROUS) ────────────────────────────────────────
  const actions = document.getElementById("actions");
  if (result?.label === "DANGEROUS") {
    actions.style.display = "flex";
    document.getElementById("btn-leave").onclick = () => {
      chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
        if (tabs[0]) chrome.tabs.update(tabs[0].id, { url: "https://www.google.com" });
        window.close();
      });
    };
    document.getElementById("btn-allow").onclick = () => {
      chrome.runtime.sendMessage({ type: "USER_BYPASS", url }, () => {
        chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
          if (tabs[0]) chrome.tabs.update(tabs[0].id, { url });
          window.close();
        });
      });
    };
  }

  if (result?.analysis_time_ms != null) {
    document.getElementById("time-ms").textContent = `${result.analysis_time_ms} ms`;
  }

  // Habilitar botón de PDF con los datos del análisis
  const btnPdf = document.getElementById("btn-pdf");
  if (btnPdf && result) {
    btnPdf.style.display = "inline-flex";
    btnPdf.onclick = () => {
      const encoded = encodeURIComponent(JSON.stringify(result));
      const reportUrl = chrome.runtime.getURL(`report.html?data=${encoded}`);
      chrome.tabs.create({ url: reportUrl });
    };
  }
}

function showError(msg) {
  document.getElementById("loading").style.display = "none";
  document.getElementById("content").style.display = "block";
  const header = document.getElementById("header");
  header.className = "header error";
  document.getElementById("h-icon").textContent   = "❓";
  document.getElementById("h-title").textContent  = "API no disponible";
  document.getElementById("h-domain").textContent = "";
  document.getElementById("factors-list").innerHTML =
    `<div class="empty-msg">${esc(msg)}<br><small>Asegúrate de que uvicorn esté corriendo.</small></div>`;
}

// ── Inicialización ─────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {

  // Botón de estadísticas
  document.getElementById("btn-stats").onclick = () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("stats.html") });
  };

  chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
    if (!tabs?.length) { showError("No se encontró pestaña activa."); return; }

    const { id: tabId, url: currentUrl } = tabs[0];
    document.getElementById("h-domain").textContent = domain(currentUrl);

    chrome.runtime.sendMessage({ type: "GET_RESULT", tabId }, resp => {
      if (chrome.runtime.lastError) { showError("Error al comunicarse con el agente."); return; }

      if (resp?.result) {
        render(resp.result, currentUrl);
      } else {
        chrome.runtime.sendMessage({ type: "ANALYZE_URL", url: currentUrl }, resp2 => {
          if (chrome.runtime.lastError || !resp2?.success) {
            showError("No se pudo conectar al servidor. ¿Está corriendo uvicorn?");
            return;
          }
          render(resp2.result, currentUrl);
        });
      }
    });
  });

  // ── Análisis manual ────────────────────────────────────────────────────────
  const input = document.getElementById("manual-input");
  const btn   = document.getElementById("manual-btn");

  btn.addEventListener("click", () => {
    const url = input.value.trim();
    if (!url) return;
    btn.disabled = true;
    btn.textContent = "...";
    document.getElementById("loading").style.display = "flex";
    document.getElementById("content").style.display = "none";
    document.getElementById("redirect-section").style.display = "none";

    chrome.runtime.sendMessage({ type: "ANALYZE_URL", url }, resp => {
      btn.disabled   = false;
      btn.textContent = "Analizar";
      if (chrome.runtime.lastError || !resp?.success) {
        showError("No se pudo analizar. Verifica que el servidor esté activo.");
        return;
      }
      render(resp.result, url);
      input.value = "";
    });
  });

  input.addEventListener("keydown", e => { if (e.key === "Enter") btn.click(); });
});
