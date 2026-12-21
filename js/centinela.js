/* SAURON — el Centinela: mascota de estado, original, dibujada pixel a pixel (24 x 24).
 *
 * Su cara cambia con la postura de la empresa y con lo que está pasando:
 *   sereno (postura 90+), alerta (70-89), golpeado (50-69), muy_golpeado (<50),
 *   reojo (una fuente caída), furioso (incidente crítico activo).
 * El Centinela de la defensa sonríe («feliz») cuando la defensa actuó hace poco.
 * Lo usan la consola (barra inferior) y la app móvil; la regla que elige la cara vive aquí para que ambas digan lo mismo.
 */
(function (g) {
  "use strict";
  const V = (g.SAURON = g.SAURON || {});

  const BASE = [
    "........KKKKKKKK........",
    "......KKHHHrrHHHKK......",
    ".....KHHhhhrrhhhHHK.....",
    "....KHhhLLLrrhhhhhHK....",
    "....KHhLLhhrrhhhhhHK....",
    "...KHhLLhhhrrhhhhhhHK...",
    "...KHhhhhhhrrhhhhhhHK...",
    "...KHHHHHHHHHHHHHHHHK...",
    "...KVVVVVVVVVVVVVVVVK...",
    "...KVrRRRrVVVVrRRRrVK...",
    "...KVVVVVVVVVVVVVVVVK...",
    "...KHHsSSSSSSSSSSsHHK...",
    "...KHHSSSSSSsSSSSSHHK...",
    "...KHHSSSSSssSSSSSHHK...",
    "...KHHsSSSSSSSSSSsHHK...",
    "...KHHsSSMMMMMMSSsHHK...",
    "...KHHsSSSSSSSSSSsHHK...",
    "...KHsSSSSSSSSSSSSsHK...",
    "....KsSSSSSSSSSSSSsK....",
    ".....KssSSSSSSSSssK.....",
    "......KKssssssssKK......",
    "........KKKKKKKK........",
    "......KHHhhhhhhHHK......",
    ".....KHHHHrrrrHHHHK.....",
  ];
  const COL = { K: "#140a0b", H: "#3b2e31", h: "#56464a", L: "#85727a", W: "#c9b6bc", V: "#1c0507", r: "#7d1420", R: "#e0323f", Y: "#ffd2c8",
    S: "#c48a66", s: "#9a6549", D: "#6a3f2c", M: "#2e130d", T: "#eee3ca", X: "#0c0505", B: "#7a3a4c", C: "#a9c6dc", G: "#ff5a66" };
  // visor (filas 8 a 10) y boca (filas 14 a 16): los 16 pixeles entre los bordes
  const CARAS = {
    sereno: [["VVVVVVVVVVVVVVVV", "VrRRRrVVVVrRRRrV", "VVVVVVVVVVVVVVVV"], ["HHsSSSSSSSSSSsHH", "HHsSSMMMMMMSSsHH", "HHsSSSSSSSSSSsHH"]],
    alerta: [["VVVVVRrVVrRVVVVV", "VVrRRRRVVRRRRrVV", "VVVVVVVVVVVVVVVV"], ["HHsSSSSSSSSSSsHH", "HHsSSSMMMMSSSsHH", "HHsSSSSSSSSSSsHH"]],
    golpeado: [["VVVVVVVVVVVVVVVV", "VrRRRrVVVVVrrrVV", "VVVVVVVVVVVVVVVV"], ["HHsSSSSSSSSSSsHH", "HHsSSSMMMMSSSsHH", "HHsSSMSSSSMSSsHH"]],
    muy_golpeado: [["VVVVVVVKVVVVVVVV", "VrRRRrVKVVVVrVVV", "VVVVVVKVVVVVVVVV"], ["HHsSSSSSSSSSSsHH", "HHsSSMMMMMMSSsHH", "HHsSMSSSSSSMSsHH"]],
    furioso: [["VVVVVRRVVRRVVVVV", "VRYYYRVVVVRYYYRV", "VVrRVVVVVVVVRrVV"], ["HHsSSMMMMMMSSsHH", "HHsSMMMMMMMMSsHH", "HHsSSMTTTTMSSsHH"]],
    feliz: [["VVrRRrVVVVrRRrVV", "VrVVVVrVVrVVVVrV", "VVVVVVVVVVVVVVVV"], ["HHsSMSSSSSSMSsHH", "HHsSSMTTTTMSSsHH", "HHsSSSMMMMSSSsHH"]],
    reojo: [["VVVVVVVVVVVVVVVV", "VVVrRRYVVVVrRRYV", "VVVVVVVVVVVVVVVV"], ["HHsSSSSSSSSSSsHH", "HHsSSSSMMMMSSsHH", "HHsSSSSSSSSMSsHH"]],
  };
  const NOMBRES = { sereno: "en calma", alerta: "en alerta", golpeado: "golpeado", muy_golpeado: "muy golpeado", furioso: "ataque en curso",
    feliz: "resguardando", reojo: "una fuente caída" };
  const cache = new Map();

  function pixeles(estado) {
    const gr = BASE.map((f) => f.padEnd(24, ".").slice(0, 24).split(""));
    const set = (y, x, ch) => { if (gr[y] && gr[y][x] !== undefined) gr[y][x] = ch; };
    const fila = (y, s) => s.split("").forEach((ch, i) => set(y, 4 + i, ch));
    const c = CARAS[estado] || CARAS.sereno;
    c[0].forEach((s, i) => fila(8 + i, s));
    c[1].forEach((s, i) => fila(14 + i, s));
    const der = [[3, 15], [4, 16], [5, 16], [6, 17]], izq = [[2, 9], [3, 8], [4, 8], [5, 7], [6, 7]];
    const cresta = (fn) => { for (let y = 1; y <= 6; y++) for (let x = 11; x <= 12; x++) if (gr[y][x] === "r") fn(y, x); };
    if (estado === "golpeado") { der.forEach(([y, x]) => set(y, x, "X")); set(12, 6, "B"); set(13, 6, "B"); }
    if (estado === "muy_golpeado") {
      der.concat(izq).forEach(([y, x]) => set(y, x, "X"));
      [[12, 6], [13, 6], [13, 7], [12, 17], [13, 17]].forEach(([y, x]) => set(y, x, "B"));
      set(18, 10, "D"); set(18, 11, "D");
      cresta((y, x) => { if ((y + x) % 2) set(y, x, "h"); });
    }
    if (estado === "furioso") cresta((y, x) => set(y, x, "G"));
    if (estado === "feliz") { gr.forEach((f, y) => f.forEach((ch, x) => { if (ch === "L") set(y, x, "W"); })); cresta((y, x) => set(y, x, "R")); }
    if (estado === "reojo") { set(11, 17, "C"); set(12, 17, "C"); }
    return gr;
  }

  /** SVG del Centinela (cadena), escalable: tam en px. */
  function svg(estado, tam = 96, etiqueta) {
    const k = estado + "|" + tam;
    if (!cache.has(k)) {
      const gr = pixeles(estado);
      let r = "";
      gr.forEach((f, y) => f.forEach((ch, x) => { if (COL[ch]) r += `<rect x="${x}" y="${y}" width="1.02" height="1.02" fill="${COL[ch]}"/>`; }));
      cache.set(k, r);
    }
    const nombre = etiqueta || `Centinela de SAURON: ${NOMBRES[estado] || estado}`;
    return `<svg class="centinela" viewBox="0 0 24 24" width="${tam}" height="${tam}" shape-rendering="crispEdges" role="img" aria-label="${nombre}"><title>${nombre}</title>${cache.get(k)}</svg>`;
  }

  /** La cara según los datos. postura: 0-100 o null; critico: hay un incidente crítico activo; caidas: fuentes con error. */
  function estadoDe({ postura, critico, caidas, altos }) {
    if (critico) return "furioso";
    if (caidas) return "reojo";
    if (postura == null) return altos ? "alerta" : "sereno";
    return postura >= 90 ? "sereno" : postura >= 70 ? "alerta" : postura >= 50 ? "golpeado" : "muy_golpeado";
  }

  /** La cara de la defensa: sonríe si actuó en las últimas horas. ultimaMs: fecha de la última acción ejecutada (ms). */
  function defensaDe(ultimaMs, horas = 6) {
    return ultimaMs && Date.now() - ultimaMs < horas * 3600e3 ? "feliz" : "sereno";
  }

  /** Nivel de amenaza 1-5 según los incidentes activos. */
  function amenazaDe({ critico, altos, medios, otros }) {
    const n = critico ? 5 : altos ? 4 : medios ? 3 : otros ? 2 : 1;
    return { n, nombre: ["", "Bajo", "Guardado", "Elevado", "Alto", "Crítico"][n] };
  }

  V.centinela = { svg, estadoDe, defensaDe, amenazaDe, NOMBRES };
})(typeof window !== "undefined" ? window : globalThis);
