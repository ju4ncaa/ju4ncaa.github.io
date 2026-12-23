/* Herramientas de /herramientas/. Todo se ejecuta en el navegador. */
(function () {
  'use strict';

  /* --- CVSS 3.1 (fórmulas de la especificación de FIRST) --- */
  const METRICAS = {
    AV: ['Vector de ataque', { N: ['Red', 0.85], A: ['Red adyacente', 0.62], L: ['Local', 0.55], P: ['Físico', 0.2] }],
    AC: ['Complejidad', { L: ['Baja', 0.77], H: ['Alta', 0.44] }],
    PR: ['Privilegios necesarios', { N: ['Ninguno', 0.85], L: ['Bajos', 0.62], H: ['Altos', 0.27] }],
    UI: ['Interacción del usuario', { N: ['Ninguna', 0.85], R: ['Necesaria', 0.62] }],
    S: ['Alcance', { U: ['Sin cambio'], C: ['Con cambio'] }],
    C: ['Confidencialidad', { N: ['Ninguna', 0], L: ['Baja', 0.22], H: ['Alta', 0.56] }],
    I: ['Integridad', { N: ['Ninguna', 0], L: ['Baja', 0.22], H: ['Alta', 0.56] }],
    A: ['Disponibilidad', { N: ['Ninguna', 0], L: ['Baja', 0.22], H: ['Alta', 0.56] }]
  };

  function redondear(x) {
    const e = Math.round(x * 100000);
    return e % 10000 === 0 ? e / 100000 : (Math.floor(e / 10000) + 1) / 10;
  }

  function cvss(m) {
    const v = (k) => METRICAS[k][1][m[k]][1];
    const cambia = m.S === 'C';
    const pr = cambia ? { N: 0.85, L: 0.68, H: 0.5 }[m.PR] : v('PR');
    const iss = 1 - (1 - v('C')) * (1 - v('I')) * (1 - v('A'));
    const impacto = cambia ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
    if (impacto <= 0) return 0;
    const explot = 8.22 * v('AV') * v('AC') * pr * v('UI');
    return redondear(Math.min((cambia ? 1.08 : 1) * (impacto + explot), 10));
  }

  const nivel = (n) => (n === 0 ? 'Ninguna' : n < 4 ? 'Baja' : n < 7 ? 'Media' : n < 9 ? 'Alta' : 'Crítica');
  const vector = (m) => 'CVSS:3.1/' + Object.keys(METRICAS).map((k) => k + ':' + m[k]).join('/');

  /* --- Codificación, siempre en UTF-8 --- */
  const bytes = (t) => new TextEncoder().encode(t);
  const texto = (b) => new TextDecoder('utf-8', { fatal: true }).decode(b);
  const aBase64 = (t) => btoa(Array.from(bytes(t), (b) => String.fromCharCode(b)).join(''));
  const deBase64 = (t) => {
    const s = t.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
    return texto(Uint8Array.from(atob(s), (c) => c.charCodeAt(0)));
  };
  const ENT = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  const COD = {
    url: [encodeURIComponent, (t) => decodeURIComponent(t.replace(/\+/g, ' '))],
    base64: [aBase64, deBase64],
    base64url: [(t) => aBase64(t).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), deBase64],
    html: [
      (t) => t.replace(/[&<>"']/g, (c) => ENT[c]),
      (t) =>
        t.replace(/&(?:#(\d+)|#x([0-9a-f]+)|(amp|lt|gt|quot|apos|nbsp));/gi, (_, d, h, n) =>
          n ? { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0' }[n.toLowerCase()] : String.fromCodePoint(d ? +d : parseInt(h, 16))
        )
    ],
    hex: [
      (t) => Array.from(bytes(t), (b) => b.toString(16).padStart(2, '0')).join(' '),
      (t) => {
        const s = t.replace(/0x|\\x|[\s:,]/gi, '');
        if (s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error('hex');
        return texto(Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16)));
      }
    ]
  };

  /* --- JWT --- */
  function leerJwt(token) {
    const p = token.trim().replace(/^Bearer\s+/i, '').split('.');
    if (p.length !== 3) throw new Error('Un JWT firmado tiene tres partes separadas por puntos. Este tiene ' + p.length + '.');
    let cab, dat;
    try {
      cab = JSON.parse(deBase64(p[0]));
      dat = JSON.parse(deBase64(p[1]));
    } catch (e) {
      throw new Error('La cabecera o los datos no son JSON en Base64. Revisa que hayas copiado el token entero.');
    }
    const ahora = Date.now() / 1000;
    const f = (s) => new Date(s * 1000).toLocaleString('es-ES', { dateStyle: 'long', timeStyle: 'short' });
    const avisos = [];
    if (String(cab.alg).toLowerCase() === 'none') avisos.push('El algoritmo es «none»: el token no lleva firma. El servidor debería rechazarlo.');
    else if (!p[2]) avisos.push('Falta la firma.');
    if (typeof dat.exp !== 'number') avisos.push('No tiene fecha de caducidad (exp).');
    else avisos.push(dat.exp < ahora ? 'Caducó el ' + f(dat.exp) + '.' : 'Caduca el ' + f(dat.exp) + '.');
    if (typeof dat.nbf === 'number' && dat.nbf > ahora) avisos.push('Todavía no es válido: empieza el ' + f(dat.nbf) + '.');
    if (typeof dat.iat === 'number') avisos.push('Se emitió el ' + f(dat.iat) + '.');
    if (!dat.aud) avisos.push('No indica para quién es (aud).');
    return { cab, dat, avisos };
  }

  /* --- Informe --- */
  function informe(d, m) {
    const s = (x, vacio) => (x || '').trim() || vacio;
    const pasos = (d.pasos || '').split('\n').map((x) => x.trim().replace(/^\d+[.)]\s*/, '')).filter(Boolean);
    const n = cvss(m);
    return [
      '# ' + s(d.titulo, 'Título del informe'), '',
      '**Activo:** ' + s(d.activo, 'por completar'),
      '**Gravedad:** ' + nivel(n) + ' (' + n.toFixed(1) + ')',
      '**Vector:** ' + vector(m), '',
      '## Resumen', '', s(d.resumen, '_Qué falla y qué permite hacer._'), '',
      '## Pasos para reproducirlo', '', (pasos.length ? pasos.map((x, i) => i + 1 + '. ' + x).join('\n') : '1. _Primer paso_'), '',
      '## Impacto', '', s(d.impacto, '_Qué consigue un atacante y a quién afecta._'), '',
      '## Solución propuesta', '', s(d.solucion, '_Qué comprobación falta y dónde._'), ''
    ].join('\n');
  }

  globalThis.BlogHerramientas = { cvss, vector, nivel, COD, leerJwt, informe };
  if (typeof document === 'undefined') return;

  const $ = (s) => document.querySelector(s);
  const m = { AV: 'N', AC: 'L', PR: 'L', UI: 'N', S: 'U', C: 'L', I: 'N', A: 'N' };

  /* Calculadora */
  const form = $('[data-cvss]');
  form.innerHTML = Object.entries(METRICAS).map(([k, [nombre, ops]]) =>
    '<fieldset><legend>' + nombre + '</legend><div class="opciones">' +
    Object.entries(ops).map(([o, [et]]) =>
      '<label><input type="radio" name="' + k + '" value="' + o + '"' + (m[k] === o ? ' checked' : '') + '><span>' + et + '</span></label>').join('') +
    '</div></fieldset>').join('');

  /* Informe */
  const inf = $('[data-informe]');
  const CLAVE = 'informe-borrador';
  const datos = () => Object.fromEntries(new FormData(inf));
  try {
    const g = JSON.parse(localStorage.getItem(CLAVE) || '{}');
    for (const k in g) if (inf.elements[k]) inf.elements[k].value = g[k];
  } catch (e) { /* sin almacenamiento */ }
  function pintarInforme() {
    $('[data-informe-salida]').textContent = informe(datos(), m);
    try { localStorage.setItem(CLAVE, JSON.stringify(datos())); } catch (e) { /* sin almacenamiento */ }
  }
  const sinMovimiento = () => matchMedia('(prefers-reduced-motion: reduce)').matches || 'quieto' in document.documentElement.dataset;
  let mostrada = 0, giro = 0;
  function rodar(fin) {
    cancelAnimationFrame(giro);
    const el = $('[data-cvss-nota]'), ini = mostrada, t0 = performance.now();
    if (sinMovimiento()) { mostrada = fin; el.textContent = fin.toFixed(1); return; }
    (function paso(t) {
      const k = Math.min(1, Math.max(0, (t - t0) / 450));
      mostrada = k === 1 ? fin : ini + (fin - ini) * (1 - Math.pow(1 - k, 3));
      el.textContent = mostrada.toFixed(1);
      if (k < 1) giro = requestAnimationFrame(paso);
    })(t0);
  }
  function pintarCvss() {
    const n = cvss(m);
    rodar(n);
    $('[data-cvss-nivel]').textContent = nivel(n);
    $('.nota-cvss').dataset.nivel = nivel(n);
    $('[data-cvss-vector]').textContent = vector(m);
    pintarInforme();
  }
  form.addEventListener('change', (e) => { m[e.target.name] = e.target.value; pintarCvss(); });
  inf.addEventListener('input', pintarInforme);
  inf.addEventListener('submit', (e) => e.preventDefault());
  $('[data-informe-borrar]').addEventListener('click', () => { inf.reset(); pintarInforme(); inf.elements.titulo.focus(); });
  $('[data-informe-descargar]').addEventListener('click', () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([$('[data-informe-salida]').textContent], { type: 'text/markdown' }));
    a.download = 'informe.md';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  pintarCvss();

  /* JWT */
  const jwt = $('[data-jwt]');
  function pintarJwt() {
    const sal = $('[data-jwt-salida]'), av = $('[data-jwt-avisos]');
    av.replaceChildren();
    if (!jwt.value.trim()) { sal.textContent = 'El contenido aparecerá aquí.'; return; }
    try {
      const r = leerJwt(jwt.value);
      sal.textContent = 'Cabecera\n' + JSON.stringify(r.cab, null, 2) + '\n\nDatos\n' + JSON.stringify(r.dat, null, 2);
      r.avisos.forEach((t) => av.append(Object.assign(document.createElement('li'), { textContent: t })));
    } catch (e) { sal.textContent = e.message; }
  }
  jwt.addEventListener('input', pintarJwt);
  $('[data-jwt-ejemplo]').addEventListener('click', () => {
    const c = (o) => COD.base64url[0](JSON.stringify(o)), t = Math.floor(Date.now() / 1000);
    jwt.value = [c({ alg: 'HS256', typ: 'JWT' }), c({ sub: '1042', nombre: 'Ana', rol: 'cliente', iat: t, exp: t + 3600 }), COD.base64url[0]('firma-de-ejemplo')].join('.');
    pintarJwt();
  });

  /* Codificador */
  const te = $('[data-cod-texto]'), co = $('[data-cod-codificado]'), fo = $('[data-cod-formato]'), er = $('[data-cod-error]');
  const codificar = () => { er.textContent = ''; try { co.value = COD[fo.value][0](te.value); } catch (e) { er.textContent = 'Ese texto no se puede codificar en este formato.'; } };
  te.addEventListener('input', codificar);
  fo.addEventListener('change', codificar);
  co.addEventListener('input', () => {
    er.textContent = '';
    try { te.value = COD[fo.value][1](co.value); } catch (e) { er.textContent = 'El texto codificado no es válido en el formato elegido.'; }
  });
})();
