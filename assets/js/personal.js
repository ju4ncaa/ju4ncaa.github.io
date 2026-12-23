/* Portada, listado de hallazgos y buscador rápido. */
(function () {
  'use strict';
  const RUTA = document.currentScript.dataset.paleta;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const plano = (t) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();

  /* --- Movimiento --- */
  const raiz = document.documentElement;
  const reducido = matchMedia('(prefers-reduced-motion: reduce)');
  try { if (localStorage.getItem('quieto')) raiz.dataset.quieto = ''; } catch (e) { /* sin almacenamiento */ }
  const quieto = () => reducido.matches || 'quieto' in raiz.dataset;
  const alCambiar = [];
  function alternarMovimiento() {
    if ('quieto' in raiz.dataset) delete raiz.dataset.quieto; else raiz.dataset.quieto = '';
    try { if ('quieto' in raiz.dataset) localStorage.setItem('quieto', '1'); else localStorage.removeItem('quieto'); } catch (e) { /* sin almacenamiento */ }
    alCambiar.forEach((f) => f());
  }
  $$('[data-movimiento]').forEach((b) => {
    const pintar = () => { b.textContent = 'quieto' in raiz.dataset ? 'Reanudar animaciones' : 'Pausar animaciones'; };
    b.removeAttribute('aria-pressed');
    b.addEventListener('click', alternarMovimiento);
    alCambiar.push(pintar);
    pintar();
  });
  reducido.addEventListener('change', () => alCambiar.forEach((f) => f()));

  /* Fondo: líneas de tráfico. Una, la ámbar, no se comporta como las demás. */
  const lienzo = $('.trafico');
  if (lienzo) {
    const cx = lienzo.getContext('2d'), LINEAS = 30, ROTA = 19;
    let an = 0, al = 0, t = 6, ultimo = 0, visible = true, id = 0;
    const raton = { x: -999, y: -999, f: 0, q: 0 };
    const medir = () => {
      const d = Math.min(devicePixelRatio || 1, 1.5);
      an = lienzo.clientWidth; al = lienzo.clientHeight;
      lienzo.width = an * d; lienzo.height = al * d;
      cx.setTransform(d, 0, 0, d, 0, 0);
      dibujar();
    };
    function dibujar() {
      cx.clearRect(0, 0, an, al);
      const paso = Math.max(10, an / 130), pico = ((t * 0.09) % 1.3 - 0.15) * an;
      for (let i = 0; i < LINEAS; i++) {
        const u = i / (LINEAS - 1), rota = i === ROTA;
        cx.beginPath();
        for (let x = -paso; x <= an + paso; x += paso) {
          const v = x / an;
          const abre = 0.16 + 0.84 * Math.pow(Math.abs(Math.sin(v * 2.4 + t * 0.07 + 0.5)), 1.4);
          let y = al * (0.55 + 0.13 * Math.sin(v * 3.1 + t * 0.16)) + (u - 0.5) * al * 0.95 * abre + 9 * Math.sin(v * 9 + t * 0.6 + u * 5);
          if (rota) { const k = (x - pico) / 70; y -= 95 * Math.exp(-k * k) * Math.cos(k * 2.4); }
          if (raton.f > 0.01) {
            const dx = x - raton.x, dy = y - raton.y, g = Math.exp(-(dx * dx + dy * dy) / 16000);
            y += (dy >= 0 ? 1 : -1) * g * 46 * raton.f;
          }
          if (x < 0) cx.moveTo(x, y); else cx.lineTo(x, y);
        }
        cx.strokeStyle = rota ? 'rgba(255,193,99,0.9)' : 'rgba(134,207,226,' + (0.1 + 0.12 * Math.sin(u * Math.PI)).toFixed(3) + ')';
        cx.lineWidth = rota ? 2 : 1;
        cx.stroke();
      }
    }
    function cuadro(ahora) {
      const dt = Math.min(0.05, (ahora - ultimo) / 1000 || 0);
      ultimo = ahora; t += dt;
      raton.f += (raton.q - raton.f) * Math.min(1, dt * 6);
      dibujar();
      id = requestAnimationFrame(cuadro);
    }
    const decidir = () => {
      cancelAnimationFrame(id); id = 0;
      if (visible && !document.hidden && !quieto()) { ultimo = performance.now(); id = requestAnimationFrame(cuadro); } else dibujar();
    };
    new ResizeObserver(medir).observe(lienzo);
    new IntersectionObserver((e) => { visible = e[0].isIntersecting; decidir(); }).observe(lienzo);
    document.addEventListener('visibilitychange', decidir);
    alCambiar.push(decidir);
    const zona = lienzo.parentElement;
    zona.addEventListener('pointermove', (e) => {
      if (e.pointerType !== 'mouse') return;
      const c = lienzo.getBoundingClientRect();
      raton.x = e.clientX - c.left; raton.y = e.clientY - c.top; raton.q = 1;
    });
    zona.addEventListener('pointerleave', () => { raton.q = 0; });
  }

  /* Iconos con volumen y tarjetas apiladas */
  const fichas = $$('.ficha');
  if (fichas.length) {
    fichas.forEach((f) => {
      const ic = $('.icono3d', f), base = $('svg', ic);
      base.style.setProperty('--z', -4);
      for (let z = 7; z > 0; z--) { const c = base.cloneNode(true); c.style.setProperty('--z', z - 4); ic.append(c); }
    });
    const ojo = new IntersectionObserver((es) => es.forEach((e) => e.target.classList.toggle('a-la-vista', e.isIntersecting)));
    fichas.forEach((f) => ojo.observe(f));
    let pedido = false;
    const apilar = () => {
      pedido = false;
      const cajas = fichas.map((f) => f.getBoundingClientRect());
      fichas.forEach((f, i) => {
        const sig = cajas[i + 1];
        const k = sig && !quieto() ? Math.min(1, Math.max(0, (cajas[i].top + f.offsetHeight - sig.top) / f.offsetHeight)) : 0;
        f.style.setProperty('--tapado', k.toFixed(3));
      });
    };
    addEventListener('scroll', () => { if (!pedido) { pedido = true; requestAnimationFrame(apilar); } }, { passive: true });
    alCambiar.push(apilar);
    apilar();
  }

  /* Inclinación de los hallazgos */
  if (matchMedia('(hover: hover) and (pointer: fine)').matches) {
    $$('.finding-link').forEach((a) => {
      a.addEventListener('pointermove', (e) => {
        if (quieto()) return;
        const c = a.getBoundingClientRect();
        a.style.setProperty('--ry', (((e.clientX - c.left) / c.width - 0.5) * 7).toFixed(2) + 'deg');
        a.style.setProperty('--rx', ((0.5 - (e.clientY - c.top) / c.height) * 7).toFixed(2) + 'deg');
      });
      a.addEventListener('pointerleave', () => { a.style.removeProperty('--rx'); a.style.removeProperty('--ry'); });
    });
  }

  /* Demostración de IDOR */
  const demo = $('[data-demo]');
  if (demo) {
    const PEDIDOS = {
      1039: ['Elena', 'Calle del Pozo 3, Soria', '112,00 €'],
      1040: ['Diego', 'Avenida del Puerto 18, Gijón', '23,50 €'],
      1041: ['Bruno', 'Plaza Mayor 7, Cáceres', '64,20 €'],
      1042: ['Ana', 'Calle Olmo 12, Madrid', '48,90 €'],
      1043: ['Carla', 'Ronda Norte 41, Murcia', '209,00 €'],
      1044: ['Hugo', 'Calle Real 5, Segovia', '15,75 €'],
      1045: ['Marta', 'Paseo de la Playa 9, Cádiz', '87,30 €']
    };
    const num = $('.demo-peticion input', demo), seguro = $('.interruptor input', demo);
    const pintar = () => {
      const id = num.value.trim(), p = PEDIDOS[id];
      let estado = 'mal', codigo, cuerpo, frase;
      if (!p) { estado = 'neutro'; codigo = '404 Not Found'; cuerpo = { error: 'No existe ese pedido' }; frase = 'Prueba con un número entre 1039 y 1045.'; }
      else if (p[0] === 'Ana') { estado = 'bien'; codigo = '200 OK'; frase = 'Correcto: el pedido es tuyo.'; }
      else if (seguro.checked) { estado = 'bien'; codigo = '403 Forbidden'; cuerpo = { error: 'Este pedido no es tuyo' }; frase = 'Arreglado: el servidor comprueba el dueño antes de responder.'; }
      else { codigo = '200 OK'; frase = 'Estás viendo la dirección de ' + p[0] + '. Eso es un IDOR.'; }
      if (!cuerpo) cuerpo = { pedido: +id, cliente: p[0], direccion: p[1], total: p[2] };
      $('.demo-respuesta', demo).textContent = codigo + '\n\n' + JSON.stringify(cuerpo, null, 2);
      const v = $('.demo-veredicto', demo);
      v.textContent = frase;
      demo.dataset.estado = estado;
    };
    num.addEventListener('input', pintar);
    seguro.addEventListener('change', pintar);
    $$('[data-paso]', demo).forEach((b) => b.addEventListener('click', () => {
      num.value = Math.min(1045, Math.max(1039, (parseInt(num.value, 10) || 1042) + +b.dataset.paso));
      pintar();
    }));
    pintar();

    /* La demo se enseña sola una vez, salvo que el visitante la toque antes. */
    let tocada = false;
    ['pointerdown', 'focusin'].forEach((ev) => demo.addEventListener(ev, () => { tocada = true; }, { once: true }));
    if (!quieto()) {
      const pasos = [[1800, () => { num.value = '104'; }], [350, () => { num.value = '1043'; pintar(); }], [3200, () => { seguro.checked = true; pintar(); }], [3000, () => { seguro.checked = false; num.value = '1042'; pintar(); }]];
      const seguir = (i) => { if (pasos[i]) setTimeout(() => { if (!tocada) { pasos[i][1](); seguir(i + 1); } else if (num.value === '104') { num.value = '1042'; pintar(); } }, pasos[i][0]); };
      const ver = new IntersectionObserver((e) => { if (e[0].isIntersecting) { ver.disconnect(); seguir(0); } }, { threshold: 0.6 });
      ver.observe(demo);
    }
  }

  /* Filtros de hallazgos. El estado se guarda en la URL para poder compartirlo. */
  const reg = $('[data-hallazgos]');
  if (reg) {
    const lista = $('.registro', reg), filas = $$('li', lista), chips = $$('.filtros-tipo button', reg);
    const tx = $('[data-texto]', reg), ord = $('[data-orden]', reg);
    const q = new URLSearchParams(location.search);
    let area = chips.some((c) => c.dataset.area === q.get('tipo')) ? q.get('tipo') : '';
    tx.value = q.get('q') || '';
    if (q.get('orden') && $('option[value="' + CSS.escape(q.get('orden')) + '"]', ord)) ord.value = q.get('orden');
    const aplicar = () => {
      const pal = plano(tx.value).split(/\s+/).filter(Boolean);
      const cmp = {
        fecha: (a, b) => b.dataset.fecha - a.dataset.fecha,
        recompensa: (a, b) => b.dataset.recompensa - a.dataset.recompensa || b.dataset.fecha - a.dataset.fecha,
        nombre: (a, b) => a.dataset.nombre.localeCompare(b.dataset.nombre, 'es')
      }[ord.value];
      let n = 0, usd = 0;
      filas.sort(cmp).forEach((f) => {
        const ok = (!area || f.dataset.area === area) && pal.every((p) => plano(f.dataset.busca).includes(p));
        f.hidden = !ok;
        if (ok) { n++; usd += +f.dataset.recompensa; }
        lista.append(f);
      });
      chips.forEach((c) => c.setAttribute('aria-pressed', c.dataset.area === area));
      $('[data-recuento]', reg).textContent = n + (n === 1 ? ' hallazgo' : ' hallazgos') + (usd ? ', ' + usd + ' USD en recompensas' : '');
      $('[data-vacio]', reg).hidden = n > 0;
      const p = new URLSearchParams();
      if (area) p.set('tipo', area);
      if (tx.value) p.set('q', tx.value);
      if (ord.value !== 'fecha') p.set('orden', ord.value);
      history.replaceState(null, '', location.pathname + (p.size ? '?' + p : ''));
    };
    chips.forEach((c) => c.addEventListener('click', () => { area = c.dataset.area; aplicar(); }));
    tx.addEventListener('input', aplicar);
    ord.addEventListener('change', aplicar);
    $('[data-limpiar]', reg).addEventListener('click', () => { area = ''; tx.value = ''; aplicar(); tx.focus(); });
    aplicar();
  }

  /* Botones de copiar */
  document.addEventListener('click', async (e) => {
    const b = e.target.closest('[data-copiar], [data-copiar-de]');
    if (!b) return;
    const antes = b.dataset.antes || (b.dataset.antes = b.textContent);
    try {
      await navigator.clipboard.writeText(b.dataset.copiar || $(b.dataset.copiarDe).textContent);
      b.textContent = 'Copiado';
    } catch (err) { b.textContent = 'No se pudo copiar'; }
    setTimeout(() => { b.textContent = antes; }, 1600);
  });

  /* Buscador rápido (Ctrl K, ⌘ K o /) */
  let indice, dlg, act = 0, vistos = [];
  const cambiarTema = (modo) => () => { const b = $('#sidebar .dropdown-item[data-theme-mode="' + modo + '"]'); if (b) b.click(); };
  const ACCIONES = [
    { t: 'Cambiar a modo claro', k: 'Acción', f: cambiarTema('light') },
    { t: 'Cambiar a modo oscuro', k: 'Acción', f: cambiarTema('dark') },
    { t: 'Pausar o reanudar las animaciones', k: 'Acción', f: alternarMovimiento },
    { t: 'Usar el tema del sistema', k: 'Acción', f: cambiarTema('system') }
  ];
  function crear() {
    dlg = document.createElement('dialog');
    dlg.className = 'paleta';
    dlg.setAttribute('aria-label', 'Buscar en el blog');
    dlg.innerHTML = '<input type="text" role="combobox" aria-expanded="true" aria-controls="paleta-lista" aria-label="Buscar" placeholder="Busca un artículo, una herramienta o una acción" autocomplete="off" spellcheck="false"><ul id="paleta-lista" role="listbox" aria-label="Resultados"></ul><p class="paleta-vacia" role="status"></p>';
    document.body.append(dlg);
    const inp = $('input', dlg);
    inp.addEventListener('input', buscar);
    inp.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        if (vistos.length) marcar((act + (e.key === 'ArrowDown' ? 1 : -1) + vistos.length) % vistos.length);
      } else if (e.key === 'Enter' && vistos[act]) { e.preventDefault(); ir(vistos[act]); }
    });
    dlg.addEventListener('click', (e) => {
      if (e.target === dlg) return dlg.close();
      const li = e.target.closest('li');
      if (li) ir(vistos[+li.dataset.i]);
    });
  }
  function marcar(i) {
    act = i;
    $$('li', dlg).forEach((l, j) => { l.setAttribute('aria-selected', j === i); if (j === i) l.scrollIntoView({ block: 'nearest' }); });
    $('input', dlg).setAttribute('aria-activedescendant', vistos.length ? 'paleta-' + i : '');
  }
  function ir(x) { dlg.close(); if (x.f) x.f(); else location.href = x.u; }
  function buscar() {
    const pal = plano($('input', dlg).value).split(/\s+/).filter(Boolean);
    const todo = (indice || []).concat(ACCIONES);
    vistos = todo.map((x) => {
      const t = plano(x.t), c = t + ' ' + plano(x.k) + ' ' + plano(x.x || '');
      if (!pal.every((p) => c.includes(p))) return null;
      return [x, pal.reduce((s, p) => s + (t.startsWith(p) ? 4 : t.includes(p) ? 3 : 1), 0)];
    }).filter(Boolean).sort((a, b) => b[1] - a[1]).map((r) => r[0]).slice(0, 9);
    const ul = $('ul', dlg);
    ul.replaceChildren(...vistos.map((x, i) => {
      const li = document.createElement('li');
      li.id = 'paleta-' + i; li.dataset.i = i; li.setAttribute('role', 'option');
      const a = document.createElement('span'), b = document.createElement('span');
      a.textContent = x.t; b.textContent = x.k; li.append(a, b);
      return li;
    }));
    $('.paleta-vacia', dlg).textContent = vistos.length ? '' : 'Sin resultados. Prueba con otra palabra.';
    marcar(0);
  }
  function abrir(inicial) {
    if (!dlg) crear();
    if (dlg.open) return;
    $('input', dlg).value = inicial || '';
    dlg.showModal();
    buscar();
    if (!indice) fetch(RUTA).then((r) => r.json()).then((d) => { indice = d; buscar(); }).catch(() => { $('.paleta-vacia', dlg).textContent = 'No se pudo cargar el índice. Recarga la página.'; });
  }
  const caja = $('#search-input');
  if (caja && window.HTMLDialogElement) {
    caja.readOnly = true;
    caja.placeholder = /Mac|iPhone|iPad/.test(navigator.platform) ? 'Buscar  ⌘ K' : 'Buscar  Ctrl K';
    const parar = (e) => { e.preventDefault(); e.stopImmediatePropagation(); abrir(); };
    document.addEventListener('click', (e) => { if (e.target.closest('#search, #search-trigger')) parar(e); }, true);
    caja.addEventListener('keydown', (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === 'Enter') { e.preventDefault(); abrir(); } else if (e.key.length === 1) { e.preventDefault(); abrir(e.key.trim()); }
    });
    document.addEventListener('keydown', (e) => {
      const escribe = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
      if ((e.key.toLowerCase() === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !escribe)) { e.preventDefault(); abrir(); }
    });
  }
})();
