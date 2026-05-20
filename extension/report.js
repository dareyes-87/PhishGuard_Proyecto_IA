// ── Parsear datos del análisis desde la URL ───────────────────────────────
    const params = new URLSearchParams(window.location.search);
    let data;
    try {
      data = JSON.parse(decodeURIComponent(params.get("data") || "{}"));
    } catch {
      data = {};
    }

    const label  = data.label  || "ERROR";
    const score  = data.score  ?? 0;
    const url    = data.url    || "—";
    const finalUrl = data.final_url || url;
    const chain  = data.redirect_chain || [];
    const factors = data.risk_factors || [];
    const timeMs  = data.analysis_time_ms ?? "—";
    const redirectCount = data.redirect_count ?? 0;

    function domainOf(u) {
      try { return new URL(u).hostname; } catch { return u || "—"; }
    }

    // ── Portada ───────────────────────────────────────────────────────────────
    const iconMap   = { SAFE: "✅", SUSPICIOUS: "⚠️", DANGEROUS: "🚫", ERROR: "❓" };
    const titleMap  = { SAFE: "Sitio Seguro", SUSPICIOUS: "Sospechoso — Precaución", DANGEROUS: "Sitio Peligroso — Phishing Detectado", ERROR: "Error de análisis" };
    const colorMap  = { SAFE: "#22c55e", SUSPICIOUS: "#f59e0b", DANGEROUS: "#ef4444", ERROR: "#94a3b8" };

    document.getElementById("v-icon").textContent  = iconMap[label]  || "❓";
    document.getElementById("v-title").textContent = titleMap[label] || label;
    document.getElementById("v-domain").textContent = domainOf(finalUrl);
    document.getElementById("ring-score").textContent = score;
    document.getElementById("report-date").textContent = new Date().toLocaleString("es-GT");

    // Arco del score
    const circ = 2 * Math.PI * 38;
    const arc  = document.getElementById("ring-arc");
    arc.setAttribute("stroke-dasharray", `${score / 100 * circ} ${circ}`);
    arc.setAttribute("stroke", colorMap[label] || "white");

    // ── Metadatos ─────────────────────────────────────────────────────────────
    const mBody = document.querySelector("#meta-table tbody");
    const metaRows = [
      ["URL analizada",        url],
      ["URL destino final",    finalUrl !== url ? finalUrl : "(sin redirección)"],
      ["Veredicto",            label],
      ["Puntuación de riesgo", `${score} / 100`],
      ["Confianza del modelo", data.confidence != null ? `${(data.confidence * 100).toFixed(0)}%` : "—"],
      ["Redirecciones",        redirectCount > 1 ? `${redirectCount} saltos` : "Sin redirecciones"],
      ["Tiempo de análisis",   `${timeMs} ms`],
      ["Versión del agente",   data.model_version || "2.0.0"],
      ["Fecha del reporte",    new Date().toLocaleString("es-GT")],
    ];
    mBody.innerHTML = metaRows.map(([k, v]) =>
      `<tr><td>${k}</td><td>${v}</td></tr>`
    ).join("");

    document.getElementById("footer-url").textContent = domainOf(finalUrl);

    // ── Cadena de redirecciones ────────────────────────────────────────────────
    const chainSection = document.getElementById("chain-section");
    const chainContent = document.getElementById("chain-content");

    if (chain.length <= 1) {
      chainContent.innerHTML = `<p style="color:var(--muted);font-size:12px">No se detectaron redirecciones. La URL apuntó directamente al destino final.</p>`;
    } else {
      const rows = chain.map(hop => {
        const sc = hop.status_code;
        const badgeClass = sc >= 300 && sc < 400 ? "status-3xx" : sc >= 200 && sc < 300 ? "status-2xx" : "status-err";
        const statusTxt  = sc ? sc : "SSL";
        return `<tr>
          <td>${hop.step + 1}</td>
          <td><strong>${hop.domain}</strong></td>
          <td>${hop.url}</td>
          <td><span class="status-badge ${badgeClass}">${statusTxt}</span></td>
        </tr>`;
      }).join("");

      chainContent.innerHTML = `
        <table class="chain-table">
          <thead>
            <tr><th>#</th><th>Dominio</th><th>URL</th><th>Estado</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>`;
    }

    // ── Factores de riesgo ────────────────────────────────────────────────────
    const factorsList = document.getElementById("factors-list");
    if (!factors.length) {
      factorsList.innerHTML = `<p class="no-factors">✓ No se detectaron factores de riesgo en esta URL.</p>`;
    } else {
      factorsList.innerHTML = factors.map(f => `
        <div class="factor-item">
          <div class="factor-icon-wrap">⚠</div>
          <div>
            <div class="factor-title">${f.name}</div>
            <div class="factor-desc">${f.description}</div>
          </div>
        </div>`).join("");
    }

    // ── Conclusión ────────────────────────────────────────────────────────────
    const conc = document.getElementById("conclusion");
    const conclusions = {
      SAFE: {
        cls: "safe",
        text: `<strong>✅ El sitio es seguro.</strong>
          No se detectaron indicadores de phishing. El análisis del agente evaluó ${factors.length === 0 ? "todas las características sin encontrar" : "las"} señales de alerta y el sitio superó la verificación. Aun así, mantén precaución ante solicitudes inesperadas de datos personales.`
      },
      SUSPICIOUS: {
        cls: "susp",
        text: `<strong>⚠️ El sitio presenta indicadores sospechosos.</strong>
          Se detectaron ${factors.length} factor(es) de riesgo. El agente no bloquea la navegación, pero recomienda precaución. Verifica la autenticidad del sitio antes de ingresar credenciales o datos personales. Puntuación: ${score}/100.`
      },
      DANGEROUS: {
        cls: "dangerous",
        text: `<strong>🚫 Sitio peligroso — posible phishing.</strong>
          El agente detectó ${factors.length} indicador(es) críticos de phishing (puntuación: ${score}/100). La navegación fue bloqueada automáticamente. Se recomienda NO ingresar a este sitio, reportarlo a las autoridades competentes y, si ya se ingresaron datos, cambiar las contraseñas afectadas de inmediato.`
      },
      ERROR: {
        cls: "susp",
        text: `<strong>❓ No se pudo completar el análisis.</strong>
          El agente no recibió respuesta del servidor. Verifica que el backend esté activo.`
      }
    };

    const c = conclusions[label] || conclusions.ERROR;
    conc.className = `conclusion ${c.cls}`;
    conc.innerHTML = c.text;

    document.getElementById("btn-print-pdf").addEventListener("click", () => {
  window.print();
});