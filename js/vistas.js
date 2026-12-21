/* SAURON — vistas SVG: anillo de puntaje, mapa de agentes (Sankey) y grafo de ataque reproducible. */
(function (g) {
  "use strict";
  const V = g.SAURON;
  const NS = "http://www.w3.org/2000/svg";
  const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  const SEVCOL = () => ({ 1: css("--s1"), 2: css("--s2"), 3: css("--s3"), 4: css("--s4") });
  const el = (tag, attrs, padre) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
    if (padre) padre.appendChild(e);
    return e;
  };
  const corta = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

  // ------------------------------------------------------------------ anillo
  function anillo(score, sev, tam = 48) {
    const r = tam / 2 - 4, c = 2 * Math.PI * r;
    const col = `var(--s${sev})`;
    return `<svg class="anillo" width="${tam}" height="${tam}" viewBox="0 0 ${tam} ${tam}">
      <circle cx="${tam / 2}" cy="${tam / 2}" r="${r}" fill="none" stroke="#1d2846" stroke-width="5"/>
      <circle cx="${tam / 2}" cy="${tam / 2}" r="${r}" fill="none" stroke="${col}" stroke-width="5" stroke-linecap="round"
        stroke-dasharray="${(c * score) / 100} ${c}" transform="rotate(-90 ${tam / 2} ${tam / 2})"/>
      <text x="50%" y="52%" text-anchor="middle" dominant-baseline="middle" font-size="${tam * 0.32}">${score}</text></svg>`;
  }

  // ------------------------------------------------------------------ color de entidad
  function colorEntidad(e, cfg) {
    if (e.t === "ip") return cfg && cfg.interno(e.v) ? css("--int") : css("--ext");
    return { usuario: css("--usr"), host: css("--host"), dominio: css("--dom"), hash: css("--hash") }[e.t] || css("--muted");
  }
  // Íconos de trazo (24×24), dibujados con currentColor: se ven igual en cualquier equipo.
  const ICONOS = {
    usuario: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M5 20a7 7 0 0 1 14 0",
    host: "M3 5h18v11H3z M8 20h8 M12 16v4",
    externa: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M3 12h18 M12 3c3.5 3.5 3.5 14.5 0 18 M12 3c-3.5 3.5-3.5 14.5 0 18",
    interna: "M12 21s-6-6-6-11a6 6 0 0 1 12 0c0 5-6 11-6 11z M12 8a2 2 0 1 0 0 4 2 2 0 0 0 0-4z",
    dominio: "M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1 M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1",
    hash: "M5 9h14 M5 15h14 M10 3 8 21 M16 3l-2 18",
    llave: "M16 3a5 5 0 1 1 0 10 5 5 0 0 1 0-10z M12.5 11.5 3 21 M6 18l2.5 2.5 M8.5 15.5 11 18",
    radar: "M12 3a9 9 0 1 0 9 9 M12 7a5 5 0 1 0 5 5 M12 12l7-7",
    corona: "M3 19h18 M4 16 3 7l5 4 4-6 4 6 5-4-1 9z",
    lateral: "M4 8h15l-4-4 M20 16H5l4 4",
    salida: "M12 15V4 M7 9l5-5 5 5 M4 15v5h16v-5",
    diana: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z M12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2z",
    escudo: "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z M9 12l2 2 4-4",
    lapiz: "M4 20h4L19 9l-4-4L4 16z M14 6l4 4",
    lupa: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M20 20l-4-4 M8 11h6",
    nube: "M7 18a4 4 0 0 1-.6-7.96A6 6 0 0 1 18 9.5a4.25 4.25 0 0 1-.5 8.5z",
  };
  function claveIcono(e, cfg) {
    if (e.t === "ip") return cfg && cfg.interno(e.v) ? "interna" : "externa";
    return ICONOS[e.t] ? e.t : "hash";
  }
  /** Ícono como texto SVG para incrustar en HTML. */
  function iconoSVG(nombre, tam = 14, color = "currentColor") {
    return `<svg class="ico-svg" width="${tam}" height="${tam}" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONOS[nombre] || ICONOS.hash}"/></svg>`;
  }
  const iconoEntidad = (e, cfg) => iconoSVG(claveIcono(e, cfg), 13, colorEntidad(e, cfg));

  // ------------------------------------------------------------------ Sankey
  function sankey(svg, est, alClic) {
    svg.innerHTML = "";
    const W = svg.clientWidth || 1200;
    const fuentes = {};
    est.eventos.forEach((e) => (fuentes[e.fuente] = (fuentes[e.fuente] || 0) + 1));
    const dets = est.detecciones;
    const detUsados = V.DETECTORES.filter((d) => dets.some((x) => x.detector === d.id));
    const incs = est.incidentes.slice(0, 12);
    const otros = est.incidentes.slice(12);
    const col0 = Object.keys(fuentes).map((f) => ({ id: "f:" + f, n: f, sub: `${fuentes[f].toLocaleString("es-CL")} eventos` }));
    const col1 = detUsados.map((d) => ({ id: "d:" + d.id, n: d.nombre, sub: `${dets.filter((x) => x.detector === d.id).length} detecciones`, det: d.id }));
    const largo = W < 760 ? 20 : W < 1100 ? 32 : 46;
    const col2 = incs.map((i) => ({ id: "i:" + i.id, n: `${i.score} · ${corta(i.titulo, largo)}`, sub: `${i.banda.nombre} · ${i.detecciones.length} det.`, inc: i, sev: i.banda.sev }));
    if (otros.length) col2.push({ id: "i:otros", n: `${otros.length} incidentes menores`, sub: "puntaje bajo", sev: 1 });
    const enlaces = [];
    const acum = {};
    for (const d of dets) {
      const fs = [...new Set(d.eventos.map((e) => e.fuente))];
      fs.forEach((f) => { const k = "f:" + f + ">d:" + d.detector; acum[k] = (acum[k] || 0) + 1; });
      const inc = est.incidentes.find((i) => i.detecciones.includes(d));
      const destino = inc && incs.includes(inc) ? "i:" + inc.id : "i:otros";
      const k2 = "d:" + d.detector + ">" + destino;
      acum[k2] = (acum[k2] || 0) + 1;
    }
    for (const [k, v] of Object.entries(acum)) { const [a, b] = k.split(">"); enlaces.push({ a, b, v }); }
    const cols = [col0, col1, col2];
    const valor = {};
    for (const l of enlaces) { valor[l.a] = valor[l.a] || { in: 0, out: 0 }; valor[l.b] = valor[l.b] || { in: 0, out: 0 }; valor[l.a].out += l.v; valor[l.b].in += l.v; }
    cols.flat().forEach((n) => (n.v = Math.max(valor[n.id] ? Math.max(valor[n.id].in, valor[n.id].out) : 0, 1)));
    const PAD = 10, TOP = 34, SLOT = 34; // SLOT: alto mínimo reservado para las dos líneas de texto
    const H0 = Math.max(380, TOP + 20 + Math.max(...cols.map((c) => c.length)) * 46);
    const escala = Math.min(...cols.map((c) => (H0 - TOP - 20 - PAD * (c.length - 1)) / c.reduce((a, n) => a + n.v, 0)));
    cols.flat().forEach((n) => { n.h = Math.max(n.v * escala, 5); n.slot = Math.max(n.h, SLOT); });
    const altoCol = (c) => c.reduce((a, n) => a + n.slot, 0) + PAD * (c.length - 1);
    const H = Math.max(H0, TOP + 20 + Math.max(...cols.map(altoCol)));
    const X = [24, Math.round(W * 0.36), Math.round(W * 0.66)];
    const nodos = {};
    cols.forEach((c, ci) => {
      let y = TOP + (H - TOP - 20 - altoCol(c)) / 2;
      c.forEach((n) => { n.x = X[ci]; n.y = y + (n.slot - n.h) / 2; n.oOut = 0; n.oIn = 0; nodos[n.id] = n; y += n.slot + PAD; });
    });
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("height", H);
    ["Fuentes de evidencia", "Agentes de detección", "Incidentes correlacionados"].forEach((t, i) => el("text", { x: X[i], y: 16, class: "col-t" }, svg).textContent = t);
    const sc = SEVCOL();
    const gl = el("g", {}, svg);
    const lineas = [];
    enlaces.sort((p, q) => (nodos[p.a].y - nodos[q.a].y) || (nodos[p.b].y - nodos[q.b].y));
    for (const l of enlaces) {
      const a = nodos[l.a], b = nodos[l.b];
      if (!a || !b) continue;
      const w = Math.max(l.v * escala, 1.5);
      const y0 = a.y + a.oOut + w / 2, y1 = b.y + b.oIn + w / 2;
      a.oOut += w; b.oIn += w;
      const x0 = a.x + 14, x1 = b.x, xm = (x0 + x1) / 2;
      const color = b.sev ? sc[b.sev] : css("--accent2");
      const p = el("path", { d: `M${x0},${y0} C${xm},${y0} ${xm},${y1} ${x1},${y1}`, class: "enlace", stroke: color, "stroke-width": w }, gl);
      el("title", {}, p).textContent = `${a.n} → ${b.n}: ${l.v}`;
      lineas.push({ p, a: l.a, b: l.b });
    }
    for (const n of Object.values(nodos)) {
      const gn = el("g", { class: "nodo" }, svg);
      el("rect", { x: n.x, y: n.y, width: 14, height: n.h, fill: n.sev ? sc[n.sev] : n.id.startsWith("f:") ? css("--accent") : css("--accent2") }, gn);
      const ty = n.y + n.h / 2;
      el("text", { x: n.x + 22, y: ty - 3 }, gn).textContent = n.n;
      el("text", { x: n.x + 22, y: ty + 12, class: "sub" }, gn).textContent = n.sub;
      const on = (v) => lineas.forEach((l) => l.p.classList.toggle("on", v && (l.a === n.id || l.b === n.id)));
      gn.addEventListener("mouseenter", () => on(true));
      gn.addEventListener("mouseleave", () => on(false));
      gn.addEventListener("click", () => alClic && alClic(n));
    }
  }

  // ------------------------------------------------------------------ grafo de ataque
  /** Grafo del incidente. `al` = { nodo(n), arista(e), fondo() }: clic en un nodo, en una flecha o en el fondo (una función = solo nodo). */
  function grafo(svg, inc, cfg, al) {
    if (typeof al === "function") al = { nodo: al };
    al = al || {};
    svg.innerHTML = "";
    const W = svg.clientWidth || 900, H = svg.clientHeight || 470;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const sc = SEVCOL();
    const defs = el("defs", {}, svg);
    [1, 2, 3, 4].forEach((s) => {
      const m = el("marker", { id: "fl" + s, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
      el("path", { d: "M0,0 L10,5 L0,10 z", fill: sc[s] }, m);
    });
    // nodos
    const detIdx = {};
    inc.detecciones.forEach((d, i) => (detIdx[d.id] = i));
    let ents = inc.entidades.slice();
    if (ents.length > 60) {
      const imp = new Set([inc.p0 && inc.p0.k, inc.origen && inc.origen.k]);
      ents = ents.sort((a, b) => (imp.has(b.k) - imp.has(a.k)) || b.n - a.n).slice(0, 60);
    }
    const N = {};
    ents.forEach((e) => (N[e.k] = { ...e, paso: Infinity }));
    inc.detecciones.forEach((d, i) => d._claves.forEach(({ k }) => { if (N[k] && N[k].paso === Infinity) N[k].paso = i; }));
    const nodos = Object.values(N).sort((a, b) => a.paso - b.paso || a.primera - b.primera);
    // aristas únicas
    const A = {};
    for (const a of inc.aristas) {
      if (!N[a.a] || !N[a.b]) continue;
      const k = a.a + "|" + a.b;
      const paso = detIdx[a.det];
      if (!A[k]) A[k] = { a: a.a, b: a.b, paso, sev: a.sev, pasos: new Set() };
      A[k].pasos.add(paso); A[k].sev = Math.max(A[k].sev, a.sev); A[k].paso = Math.min(A[k].paso, paso);
    }
    const aristas = Object.values(A);
    // layout: fuerzas con el eje X guiado por el orden de aparición
    const M = 70;
    const pasosMax = Math.max(1, inc.detecciones.length - 1);
    nodos.forEach((n, i) => {
      n.xt = M + (W - 2 * M) * (nodos.length === 1 ? 0.5 : Math.min(1, (isFinite(n.paso) ? n.paso : pasosMax) / pasosMax) * 0.85 + (i / nodos.length) * 0.15);
      n.x = n.xt; n.y = H / 2 + Math.sin(i * 2.4) * (H / 3.2); n.vx = 0; n.vy = 0;
    });
    const L = Math.max(90, Math.min(150, (W * H) / (nodos.length * 2600)));
    for (let it = 0; it < 420; it++) {
      const alfa = 1 - it / 420;
      for (let i = 0; i < nodos.length; i++) for (let j = i + 1; j < nodos.length; j++) {
        const a = nodos[i], b = nodos[j];
        let dx = b.x - a.x, dy = b.y - a.y, d2 = dx * dx + dy * dy || 1;
        const d = Math.sqrt(d2), f = Math.min(15000 / d2, 45);
        dx /= d; dy /= d;
        a.vx -= dx * f; a.vy -= dy * f; b.vx += dx * f; b.vy += dy * f;
      }
      for (const e of aristas) {
        const a = N[e.a], b = N[e.b];
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (d - L) * 0.035;
        a.vx += (dx / d) * f; a.vy += (dy / d) * f; b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
      }
      for (const n of nodos) {
        n.vx += (n.xt - n.x) * 0.06; n.vy += (H / 2 - n.y) * 0.012;
        n.x += n.vx * alfa * 0.5; n.y += n.vy * alfa * 0.5; n.vx *= 0.6; n.vy *= 0.6;
        n.x = Math.max(M - 30, Math.min(W - M + 30, n.x)); n.y = Math.max(46, Math.min(H - 52, n.y));
      }
    }
    const R = 17;
    const ga = el("g", {}, svg), gn = el("g", {}, svg);
    function camino(e) {
      const a = N[e.a], b = N[e.b];
      let dx = b.x - a.x, dy = b.y - a.y; const d = Math.sqrt(dx * dx + dy * dy) || 1; dx /= d; dy /= d;
      const x0 = a.x + dx * R, y0 = a.y + dy * R, x1 = b.x - dx * (R + 5), y1 = b.y - dy * (R + 5);
      const cx = (x0 + x1) / 2 - dy * 22, cy = (y0 + y1) / 2 + dx * 22;
      return `M${x0},${y0} Q${cx},${cy} ${x1},${y1}`;
    }
    for (const e of aristas) {
      e.k = e.a + "|" + e.b;
      // franja invisible más ancha (antes de la línea, para el :hover) para que la flecha se pueda clicar
      e.hit = el("path", { class: "arista-hit", d: camino(e) }, ga);
      e.el = el("path", { class: "arista", d: camino(e), stroke: sc[e.sev], "marker-end": `url(#fl${e.sev})` }, ga);
      el("title", {}, e.hit).textContent = [...e.pasos].sort((x, y) => x - y).map((p) => `${p + 1}. ${inc.detecciones[p].titulo}`).join("\n") + "\n(clic para ver el detalle)";
      e.hit.addEventListener("click", (ev) => { ev.stopPropagation(); if (al.arista) al.arista(e); });
    }
    for (const n of nodos) {
      const col = colorEntidad(n, cfg);
      const g0 = el("g", { class: "nodo", transform: `translate(${n.x},${n.y})`, style: `color:${col}` }, gn);
      if (inc.p0 && n.k === inc.p0.k) el("circle", { r: R + 3, class: "halo" }, g0);
      el("circle", { r: R, class: "base", fill: "#140b0d", stroke: col }, g0);
      el("path", { d: ICONOS[claveIcono(n, cfg)], transform: "translate(-8.5,-8.5) scale(0.71)", fill: "none", stroke: col, "stroke-width": 2.1, "stroke-linecap": "round", "stroke-linejoin": "round" }, g0);
      // Privacidad (◐) y nombre del equipo que tiene la IP (DHCP, DNS del AD…), si se conoce
      const mk = (x) => (V.enmascarar ? V.enmascarar(x) : x);
      const nom = V.etiquetaNodo ? V.etiquetaNodo(n) : null;
      const sub = [...(nom && n.t === "ip" ? [n.v] : []), ...(n.alias || [])];
      el("text", { class: "lb", y: R + 14 }, g0).textContent = n.t === "hash" ? n.v.slice(0, 10) + "…" : corta(mk(nom || n.v), 24);
      const rp = n.t === "ip" && V.ipInfo ? V.ipInfo[n.v] : null;
      if (rp && rp.sev >= 2) el("text", { class: "al " + (rp.sev >= 3 ? "malo" : "dudoso"), y: R + (sub.length ? 40 : 27) }, g0).textContent = `⚠ ${rp.veredicto}`;
      if (sub.length) el("text", { class: "al", y: R + 27 }, g0).textContent = corta(mk(sub.join(", ")), 30);
      const badge = inc.p0 && n.k === inc.p0.k ? ["P0", css("--s4")] : inc.origen && n.k === inc.origen.k ? ["ORIGEN", "#9d1d2b"] : null;
      if (badge) {
        const b = el("g", { class: "badge", transform: `translate(0,${-R - 12})` }, g0);
        const w = badge[0].length * 7 + 12;
        el("rect", { x: -w / 2, y: -8, width: w, height: 16, fill: badge[1] }, b);
        el("text", {}, b).textContent = badge[0];
      }
      el("title", {}, g0).textContent = `${V.ETQ_TIPO[n.t]}: ${mk(nom && n.t === "host" ? nom : n.v)}${nom && n.t === "ip" ? (n.interno ? " · equipo " : " · ") + mk(nom) : ""}${n.alias && n.alias.length ? " (" + mk(n.alias.join(", ")) + ")" : ""}\nPrimera aparición: ${V.fmtHora(n.primera)}\nRoles: ${n.roles.join(", ")}\n(clic para ver toda su información · arrastra para moverlo)`;
      g0.setAttribute("tabindex", "0");
      g0.setAttribute("role", "button");
      g0.setAttribute("aria-label", `${V.ETQ_TIPO[n.t]} ${mk(nom || n.v)}: ver ficha`);
      n.el = g0;
      // arrastrar; si casi no se movió, es un clic y abre la ficha
      g0.addEventListener("pointerdown", (ev) => {
        if (ev.button !== 0) return;
        ev.preventDefault();
        ev.stopPropagation();
        g0.setPointerCapture(ev.pointerId);
        const inv = svg.getScreenCTM().inverse();
        const x0 = ev.clientX, y0 = ev.clientY;
        let movio = false;
        const mover = (m) => {
          if (!movio && Math.hypot(m.clientX - x0, m.clientY - y0) < 4) return;
          movio = true;
          const p = new DOMPoint(m.clientX, m.clientY).matrixTransform(inv);
          n.x = p.x; n.y = p.y;
          g0.setAttribute("transform", `translate(${n.x},${n.y})`);
          aristas.forEach((e) => { if (e.a === n.k || e.b === n.k) { const d = camino(e); e.el.setAttribute("d", d); e.hit.setAttribute("d", d); } });
        };
        const fin = () => {
          g0.removeEventListener("pointermove", mover); g0.removeEventListener("pointerup", fin); g0.removeEventListener("pointercancel", fin);
          if (!movio && al.nodo) al.nodo(n);
        };
        g0.addEventListener("pointermove", mover);
        g0.addEventListener("pointerup", fin);
        g0.addEventListener("pointercancel", fin);
      });
      g0.addEventListener("keydown", (ev) => { if ((ev.key === "Enter" || ev.key === " ") && al.nodo) { ev.preventDefault(); al.nodo(n); } });
    }
    // clic en el fondo: volver a la vista completa
    svg.addEventListener("click", (ev) => { if (ev.target === svg && al.fondo) al.fondo(); });
    /** Muestra el estado del ataque hasta el paso i (inclusive). i = null: todo, sin destacar. */
    function hasta(i) {
      const actual = i == null ? null : new Set(inc.detecciones[i]._claves.map((x) => x.k));
      for (const n of nodos) {
        n.el.classList.toggle("escondido", i != null && n.paso > i);
        n.el.classList.toggle("actual", !!actual && actual.has(n.k));
      }
      for (const e of aristas) {
        e.el.classList.toggle("escondido", i != null && e.paso > i);
        e.hit.classList.toggle("escondido", i != null && e.paso > i);
        e.el.classList.toggle("actual", i != null && e.pasos.has(i));
      }
    }
    /** Destaca un nodo (y sus vecinos) o una flecha; el resto queda atenuado. sel = {nodo: clave} | {arista: "a|b"} | null. */
    function seleccionar(sel) {
      const kN = sel && sel.nodo, kA = sel && sel.arista;
      const vecinos = new Set();
      if (kN) { vecinos.add(kN); aristas.forEach((e) => { if (e.a === kN || e.b === kN) { vecinos.add(e.a); vecinos.add(e.b); } }); }
      if (kA) { const [a, b] = kA.split("|"); vecinos.add(a); vecinos.add(b); }
      for (const n of nodos) {
        n.el.classList.toggle("sel", n.k === kN);
        n.el.classList.toggle("apagado", !!(kN || kA) && !vecinos.has(n.k));
      }
      for (const e of aristas) {
        const toca = kN ? e.a === kN || e.b === kN : kA ? e.k === kA : true;
        e.el.classList.toggle("sel", !!(kN || kA) && toca);
        e.el.classList.toggle("apagado", !toca);
      }
    }
    hasta(null);
    return { hasta, seleccionar, nodos, aristas, nodo: (k) => N[k] };
  }

  Object.assign(V, { anillo, sankey, grafo, colorEntidad, iconoEntidad, iconoSVG, ICONOS });
})(typeof window !== "undefined" ? window : globalThis);
