// ── Helpers ──────────────────────────────────────────────────────────────
    function fmt(ts) {
      if (!ts) return "—";
      const d = new Date(ts);
      return d.toLocaleDateString("es-GT", { day:"2-digit", month:"short" })
           + " " + d.toLocaleTimeString("es-GT", { hour:"2-digit", minute:"2-digit" });
    }

    function domainOf(url) {
      try { return new URL(url).hostname || url; } catch { return url || "—"; }
    }

    // ── Donut SVG ────────────────────────────────────────────────────────────
    function buildDonut(safe, susp, danger, total) {
      const svg = document.getElementById("donut-svg");
      svg.innerHTML = "";

      const cx = 75, cy = 75, r = 55, stroke = 22;
      const circ = 2 * Math.PI * r;

      if (total === 0) {
        // Círculo vacío
        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        Object.assign(circle, {});
        circle.setAttribute("cx", cx); circle.setAttribute("cy", cy);
        circle.setAttribute("r", r);
        circle.setAttribute("fill", "none");
        circle.setAttribute("stroke", "#263044");
        circle.setAttribute("stroke-width", stroke);
        svg.appendChild(circle);
        const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
        txt.setAttribute("x", cx); txt.setAttribute("y", cy + 5);
        txt.setAttribute("text-anchor", "middle");
        txt.setAttribute("fill", "#64748b");
        txt.setAttribute("font-size", "11");
        txt.textContent = "Sin datos";
        svg.appendChild(txt);
        return;
      }

      const segments = [
        { value: safe,   color: "#22c55e", label: "SAFE" },
        { value: susp,   color: "#f59e0b", label: "SUSP" },
        { value: danger, color: "#ef4444", label: "DANGER" },
      ].filter(s => s.value > 0);

      let offset = 0;
      segments.forEach(seg => {
        const pct = seg.value / total;
        const dash = pct * circ;
        const gap  = circ - dash;

        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        circle.setAttribute("cx", cx); circle.setAttribute("cy", cy);
        circle.setAttribute("r", r);
        circle.setAttribute("fill", "none");
        circle.setAttribute("stroke", seg.color);
        circle.setAttribute("stroke-width", stroke);
        circle.setAttribute("stroke-dasharray", `${dash} ${gap}`);
        circle.setAttribute("stroke-dashoffset", -offset);
        circle.setAttribute("transform", `rotate(-90 ${cx} ${cy})`);
        circle.style.transition = "stroke-dasharray .6s ease";
        svg.appendChild(circle);
        offset += dash;
      });

      // Texto central
      const txt = document.createElementNS("http://www.w3.org/2000/svg", "text");
      txt.setAttribute("x", cx); txt.setAttribute("y", cy - 5);
      txt.setAttribute("text-anchor", "middle");
      txt.setAttribute("fill", "#e2e8f0");
      txt.setAttribute("font-size", "26"); txt.setAttribute("font-weight", "800");
      txt.textContent = total;
      svg.appendChild(txt);

      const sub = document.createElementNS("http://www.w3.org/2000/svg", "text");
      sub.setAttribute("x", cx); sub.setAttribute("y", cy + 14);
      sub.setAttribute("text-anchor", "middle");
      sub.setAttribute("fill", "#64748b");
      sub.setAttribute("font-size", "10");
      sub.textContent = "URLs";
      svg.appendChild(sub);
    }

    function buildLegend(safe, susp, danger, total) {
      const legend = document.getElementById("donut-legend");
      legend.innerHTML = "";
      const items = [
        { label: "Seguras",       value: safe,   color: "#22c55e" },
        { label: "Sospechosas",   value: susp,   color: "#f59e0b" },
        { label: "Peligrosas",    value: danger, color: "#ef4444" },
      ];
      items.forEach(({ label, value, color }) => {
        const pct = total > 0 ? Math.round(value / total * 100) : 0;
        legend.innerHTML += `
          <div class="legend-item">
            <div class="legend-dot" style="background:${color}"></div>
            <span>${label}</span>
            <span class="legend-pct">${pct}%</span>
          </div>`;
      });
    }

    // ── Top dominios sospechosos ─────────────────────────────────────────────
    function buildDomainBars(history) {
      const wrap = document.getElementById("domain-bars");
      // Contar dominios con label SUSPICIOUS o DANGEROUS
      const counts = {};
      history.forEach(h => {
        if (h.label === "SAFE") return;
        const d = h.domain || domainOf(h.url);
        if (!d || d === "—") return;
        counts[d] = (counts[d] || 0) + 1;
      });

      const sorted = Object.entries(counts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8);

      if (!sorted.length) {
        wrap.innerHTML = `<div class="empty" style="padding:20px 0"><p>Sin dominios sospechosos registrados</p></div>`;
        return;
      }

      const max = sorted[0][1];
      wrap.innerHTML = sorted.map(([domain, count]) => {
        const pct = Math.round(count / max * 100);
        const color = counts[domain] >= 3 ? "#ef4444" : "#f59e0b";
        return `
          <div class="domain-row">
            <div class="domain-meta">
              <span class="domain-name">${domain}</span>
              <span class="domain-count">${count} vez${count > 1 ? "es" : ""}</span>
            </div>
            <div class="bar-track">
              <div class="bar-fill" style="width:${pct}%;background:${color}"></div>
            </div>
          </div>`;
      }).join("");
    }

    // ── Tabla de historial ───────────────────────────────────────────────────
    function buildHistory(history) {
      const wrap = document.getElementById("history-wrap");
      document.getElementById("history-count").textContent =
        `Mostrando ${Math.min(history.length, 100)} de ${history.length} registros`;

      if (!history.length) {
        wrap.innerHTML = `
          <div class="empty">
            <span>🔍</span>
            <p>Aún no hay URLs analizadas. Navega un poco y vuelve aquí.</p>
          </div>`;
        return;
      }

      const rows = history.slice(0, 100).map(h => {
        const d = h.domain || domainOf(h.finalUrl || h.url);
        const score = h.score ?? 0;
        const scoreColor = h.label === "DANGEROUS" ? "#ef4444" : h.label === "SUSPICIOUS" ? "#f59e0b" : "#22c55e";
        const redirectTxt = h.redirectCount > 1
          ? `<span style="color:#a78bfa">🔀 ${h.redirectCount} saltos</span>`
          : "—";
        return `
          <tr>
            <td><span class="badge ${h.label}">${h.label}</span></td>
            <td class="domain-cell" title="${h.finalUrl || h.url}">${d}</td>
            <td class="score-cell" style="color:${scoreColor}">${score}</td>
            <td class="redirect-cell">${redirectTxt}</td>
            <td class="time-cell">${fmt(h.timestamp)}</td>
          </tr>`;
      }).join("");

      wrap.innerHTML = `
        <table>
          <thead>
            <tr>
              <th>Estado</th>
              <th>Dominio</th>
              <th>Score</th>
              <th>Redireccs.</th>
              <th>Fecha</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>`;
    }

    // ── Render principal ─────────────────────────────────────────────────────
    function renderStats(stats) {
      document.getElementById("loading-state").style.display = "none";
      document.getElementById("app").style.display = "block";

      const { total, safe, suspicious, dangerous, history } = stats;

      document.getElementById("c-total").textContent  = total;
      document.getElementById("c-safe").textContent   = safe;
      document.getElementById("c-susp").textContent   = suspicious;
      document.getElementById("c-danger").textContent = dangerous;

      const since = history.length
        ? `Desde ${fmt(history[history.length - 1]?.timestamp)} · ${history.length} registros`
        : "Sin datos registrados aún";
      document.getElementById("subtitle").textContent = since;

      buildDonut(safe, suspicious, dangerous, total);
      buildLegend(safe, suspicious, dangerous, total);
      buildDomainBars(history);
      buildHistory(history);
    }

    // ── Cargar datos desde background.js ────────────────────────────────────
    chrome.runtime.sendMessage({ type: "GET_STATS" }, resp => {
      if (chrome.runtime.lastError || !resp?.stats) {
        document.getElementById("loading-state").innerHTML =
          "<p style='color:#ef4444'>Error al cargar estadísticas. ¿Está activo PhishGuard?</p>";
        return;
      }
      renderStats(resp.stats);
    });

    // ── Botón limpiar ────────────────────────────────────────────────────────
    document.getElementById("btn-clear").onclick = () => {
      if (!confirm("¿Limpiar todo el historial de PhishGuard?")) return;
      chrome.runtime.sendMessage({ type: "CLEAR_STATS" }, () => {
        renderStats({ total: 0, safe: 0, suspicious: 0, dangerous: 0, history: [] });
      });
    };