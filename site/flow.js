(() => {
  const canvases = [...document.querySelectorAll('.flow-canvas')];
  if (!canvases.length) return;
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

  const themes = {
    dark: {
      ribbons: [
        { color: [244, 153, 94], alpha: 0.11, edge: 0.26, center: 0.56, amp: 0.17, freq: 0.86, speed: 0.19, phase: 0.4, lines: 7 },
        { color: [92, 153, 242], alpha: 0.1, edge: 0.22, center: 0.63, amp: 0.15, freq: 1.05, speed: -0.16, phase: 2.1, lines: 6 },
        { color: [255, 191, 137], alpha: 0.075, edge: 0.18, center: 0.5, amp: 0.11, freq: 0.68, speed: 0.12, phase: 4.2, lines: 4 },
        { color: [88, 205, 255], alpha: 0.06, edge: 0.14, center: 0.7, amp: 0.1, freq: 1.28, speed: 0.21, phase: 1.2, lines: 3 }
      ],
      mote: [210, 232, 255],
      blend: 'lighter',
      moteAlpha: 0.3
    },
    light: {
      ribbons: [
        { color: [8, 102, 198], alpha: 0.07, edge: 0.16, center: 0.56, amp: 0.17, freq: 0.86, speed: 0.17, phase: 0.4, lines: 6 },
        { color: [31, 125, 224], alpha: 0.06, edge: 0.13, center: 0.64, amp: 0.14, freq: 1.05, speed: -0.14, phase: 2.1, lines: 5 },
        { color: [190, 108, 57], alpha: 0.07, edge: 0.16, center: 0.5, amp: 0.12, freq: 0.7, speed: 0.12, phase: 4.2, lines: 4 },
        { color: [105, 172, 238], alpha: 0.05, edge: 0.12, center: 0.7, amp: 0.1, freq: 1.24, speed: 0.18, phase: 1.2, lines: 3 }
      ],
      mote: [8, 104, 201],
      blend: 'source-over',
      moteAlpha: 0.20
    }
  };

  const items = canvases.map(canvas => {
    const ctx = canvas.getContext('2d');
    const frame = canvas.parentElement;
    return { canvas, ctx, frame, width: 0, height: 0, dpr: 1, motes: [], active: false, itemFrame: 0, visible: true };
  });

  let palette = themes.dark;
  let pointerX = 0;
  let pointerY = 0;
  let tiltX = 0;
  let tiltY = 0;
  let running = false;
  let globalFrame = 0;
  let last = 0;
  let start = 0;

  function pickTheme() {
    return document.documentElement.dataset.theme === 'light' ? themes.light : themes.dark;
  }

  function buildMotes(item, count) {
    item.motes = [];
    for (let i = 0; i < count; i++) {
      item.motes.push({
        x: Math.random(),
        y: Math.random(),
        radius: 0.5 + Math.random() * 1.5,
        depth: 0.25 + Math.random() * 0.75,
        phase: Math.random() * Math.PI * 2,
        speed: 0.3 + Math.random() * 0.9,
        alpha: 0.2 + Math.random() * 0.5
      });
    }
  }

  function resize(item) {
    const rect = item.frame.getBoundingClientRect();
    item.dpr = Math.min(window.devicePixelRatio || 1, 2);
    item.width = Math.max(1, rect.width);
    item.height = Math.max(1, rect.height);
    item.canvas.width = Math.round(item.width * item.dpr);
    item.canvas.height = Math.round(item.height * item.dpr);
    item.ctx.setTransform(item.dpr, 0, 0, item.dpr, 0, 0);
    const density = Math.min(1, (item.width * item.height) / (1440 * 820));
    buildMotes(item, Math.round(54 * Math.max(0.35, density)));
    if (still) drawItem(item, 0);
  }

  function ribbonPath(ctx, item, ribbon, offset, time, lines) {
    const { width, height } = item;
    const t = still ? 0 : time;
    const k1 = (Math.PI * 2) / (width * ribbon.freq);
    const k2 = (Math.PI * 2) / (width * (0.42 + ribbon.freq * 0.12));
    const base = ribbon.center * height + offset * height;
    const amp = ribbon.amp * height * (1 + tiltY * 0.08);
    const phase = ribbon.phase + tiltX * 0.25;
    const step = Math.max(8, width / 130);
    ctx.beginPath();
    for (let x = -step; x <= width + step; x += step) {
      const swell = 0.68 + 0.32 * Math.sin(t * 0.28 + x / Math.max(1, width) * 3.4 + phase);
      const y = base
        + Math.sin(x * k1 + t * ribbon.speed + phase) * amp * swell
        + Math.sin(x * k2 - t * ribbon.speed * 0.7 + offset * 8) * amp * 0.24;
      if (x === -step) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    return { step };
  }

  function drawRibbon(ctx, item, ribbon, time) {
    const { width, height } = item;
    const [r, g, b] = ribbon.color;
    const t = still ? 0 : time;
    const spread = Math.max(20, height * ribbon.amp * 0.32);

    for (let i = 0; i < ribbon.lines; i++) {
      const u = ribbon.lines === 1 ? 0 : i / (ribbon.lines - 1);
      const offset = (u - 0.5) * (spread / height) * 1.7;
      const lineAlpha = ribbon.alpha * (0.35 + 0.65 * Math.sin(u * Math.PI));
      const { step } = ribbonPath(ctx, item, ribbon, offset, t, ribbon.lines);
      const grad = ctx.createLinearGradient(0, 0, width, 0);
      grad.addColorStop(0, `rgba(${r},${g},${b},0)`);
      grad.addColorStop(0.16, `rgba(${r},${g},${b},${lineAlpha})`);
      grad.addColorStop(0.52, `rgba(${r},${g},${b},${lineAlpha * (1.2 + 0.7 * Math.sin(t * 0.24 + i))})`);
      grad.addColorStop(0.84, `rgba(${r},${g},${b},${lineAlpha})`);
      grad.addColorStop(1, `rgba(${r},${g},${b},0)`);
      ctx.strokeStyle = grad;
      ctx.lineWidth = u === 0.5 ? 1.4 : 0.9;
      ctx.stroke();
      if (i === Math.floor(ribbon.lines / 2)) {
        ctx.globalAlpha = 0.42;
        ctx.strokeStyle = grad;
        ctx.lineWidth = Math.max(18, height * 0.045);
        ctx.stroke();
        ctx.globalAlpha = 1;
        ctx.strokeStyle = `rgba(${r},${g},${b},${ribbon.edge})`;
        ctx.lineWidth = 1.8;
        ctx.stroke();
      }
      void step;
    }
  }

  function drawItem(item, time) {
    const { ctx, width, height } = item;
    ctx.clearRect(0, 0, width, height);
    for (const ribbon of palette.ribbons) drawRibbon(ctx, item, ribbon, time);

    const [mr, mg, mb] = palette.mote;
    const drift = still ? 0 : (window.scrollY || 0) * 0.02;
    ctx.globalCompositeOperation = palette.blend;
    for (const mote of item.motes) {
      const x = ((mote.x * width + (still ? 0 : time * 4.5 * mote.depth) + tiltX * 10 * mote.depth) % width + width) % width;
      const rawY = mote.y * height - drift * mote.depth + Math.sin((still ? 0 : time) * mote.speed + mote.phase) * 8;
      const y = ((rawY % height) + height) % height + tiltY * 6 * mote.depth;
      const pulse = still ? 1 : 0.55 + 0.45 * Math.sin((still ? 0 : time) * mote.speed + mote.phase);
      ctx.globalAlpha = palette.moteAlpha * mote.alpha * pulse;
      ctx.fillStyle = `rgb(${mr},${mg},${mb})`;
      ctx.beginPath();
      ctx.arc(x, y, mote.radius * mote.depth, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = 'source-over';
  }

  function drawFrame(now) {
    if (!start) start = now;
    const time = still ? 0 : (now - start) / 1000;
    const dt = Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    tiltX += (pointerX - tiltX) * Math.min(1, dt * 2.2);
    tiltY += (pointerY - tiltY) * Math.min(1, dt * 2.2);
    for (const item of items) {
      if (item.visible) drawItem(item, time);
    }
    if (running && !still) globalFrame = requestAnimationFrame(drawFrame);
  }

  function play() {
    if (running || still || document.hidden) return;
    running = true;
    last = 0;
    globalFrame = requestAnimationFrame(drawFrame);
  }

  function pause() {
    running = false;
    cancelAnimationFrame(globalFrame);
  }

  function redraw() {
    cancelAnimationFrame(globalFrame);
    globalFrame = requestAnimationFrame(drawFrame);
  }

  palette = pickTheme();
  for (const item of items) {
    resize(item);
    if (!still) {
      new IntersectionObserver(entries => {
        item.visible = entries[0].isIntersecting;
        if (item.visible) play();
      }, { rootMargin: '100px' }).observe(item.frame);
    }
  }

  if (still) {
    window.addEventListener('resize', () => {
      for (const item of items) resize(item);
    }, { passive: true });
  } else {
    window.addEventListener('pointermove', event => {
      pointerX = (event.clientX / Math.max(1, window.innerWidth) - 0.5) * 2;
      pointerY = (event.clientY / Math.max(1, window.innerHeight) - 0.5) * 2;
    }, { passive: true });
    document.addEventListener('mouseleave', () => { pointerX = 0; pointerY = 0; });
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) pause();
      else play();
    });
    play();
  }

  const ro = new ResizeObserver(() => {
    for (const item of items) {
      cancelAnimationFrame(item.itemFrame);
      item.itemFrame = requestAnimationFrame(() => resize(item));
    }
  });
  for (const item of items) ro.observe(item.frame);

  new MutationObserver(() => {
    palette = pickTheme();
    if (still) redraw();
  }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
})();
