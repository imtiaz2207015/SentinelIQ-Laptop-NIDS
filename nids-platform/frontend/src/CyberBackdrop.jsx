import { useEffect, useRef } from 'react';

function getThemeMode() {
  if (typeof document === 'undefined') return 'dark';
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}

const PALETTES = {
  dark: {
    bgTop: '#0b1015',
    bgMid: '#0d1a1f',
    bgBot: '#090d11',
    grid: 'rgba(45, 212, 191, 0.055)',
    gridAccent: 'rgba(45, 212, 191, 0.14)',
    edge: 'rgba(45, 212, 191, ',
    node: '#2dd4bf',
    nodeBright: '#99f6e4',
    pulse: '#5eead4',
    ringOuter: 'rgba(45, 212, 191, 0.22)',
    ringMid: 'rgba(45, 212, 191, 0.42)',
    ringInner: 'rgba(94, 234, 212, 0.65)',
    coreFill: 'rgba(13, 148, 136, 0.18)',
    sweepStart: 'rgba(45, 212, 191, 0.24)',
    sweepEnd: 'rgba(45, 212, 191, 0)',
    lockStroke: '#ccfbf1',
    lockFill: 'rgba(13, 148, 136, 0.34)',
    glowOrb: 'rgba(45, 212, 191, 0.16)',
    glowOrb2: 'rgba(13, 148, 136, 0.13)',
  },
  light: {
    bgTop: '#f8fafc',
    bgMid: '#eef6f5',
    bgBot: '#e8f3f1',
    grid: 'rgba(15, 118, 110, 0.065)',
    gridAccent: 'rgba(15, 118, 110, 0.15)',
    edge: 'rgba(15, 118, 110, ',
    node: '#0f766e',
    nodeBright: '#0d9488',
    pulse: '#0f766e',
    ringOuter: 'rgba(15, 118, 110, 0.20)',
    ringMid: 'rgba(15, 118, 110, 0.36)',
    ringInner: 'rgba(13, 148, 136, 0.56)',
    coreFill: 'rgba(204, 251, 241, 0.72)',
    sweepStart: 'rgba(15, 118, 110, 0.18)',
    sweepEnd: 'rgba(15, 118, 110, 0)',
    lockStroke: '#0f766e',
    lockFill: 'rgba(255, 255, 255, 0.85)',
    glowOrb: 'rgba(20, 184, 166, 0.15)',
    glowOrb2: 'rgba(15, 118, 110, 0.10)',
  },
};

function drawOctagon(ctx, cx, cy, r, rotation = 0) {
  ctx.beginPath();
  for (let i = 0; i < 8; i++) {
    const a = rotation + (i * Math.PI) / 4 + Math.PI / 8;
    const x = cx + Math.cos(a) * r;
    const y = cy + Math.sin(a) * r;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.closePath();
}

export default function CyberBackdrop() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let width = 0;
    let height = 0;
    let dpr = 1;
    let mode = getThemeMode();
    let scrollY = window.scrollY || 0;
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let nodes = [];
    let pulses = [];
    let traces = [];

    function buildScene() {
      const isMobile = width < 640;
      const isTablet = width >= 640 && width < 1024;
      const count = isMobile ? 26 : isTablet ? 44 : 68;

      nodes = Array.from({ length: count }, (_, i) => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * (isMobile ? 0.22 : 0.34),
        vy: (Math.random() - 0.5) * (isMobile ? 0.22 : 0.34),
        r: i % 5 === 0 ? 3.2 : 1.7 + Math.random() * 1.3,
        phase: Math.random() * Math.PI * 2,
      }));

      pulses = [];
      for (let i = 0; i < (isMobile ? 8 : 18); i++) {
        pulses.push({
          from: Math.floor(Math.random() * count),
          to: Math.floor(Math.random() * count),
          t: Math.random(),
          speed: 0.004 + Math.random() * 0.007,
        });
      }

      // Deterministic 45-degree PCB circuit traces radiating from the emblem
      const dirs = [
        [1, -0.35], [1, -0.15], [1, 0.05], [1, 0.28], [1, 0.52],
        [-1, -0.32], [-1, 0.0], [-1, 0.34],
        [0.25, -1], [-0.25, -1], [0.22, 1], [-0.28, 1],
      ];
      traces = dirs.map(([dx, dy], idx) => ({
        dx,
        dy,
        len1: 110 + (idx % 4) * 35,
        len2: 90 + ((idx * 3) % 5) * 45,
        turn: idx % 2 === 0 ? 1 : -1,
        pulseOffset: (idx * 0.17) % 1,
      }));
    }

    function resize() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      buildScene();
    }

    function render(ts) {
      const p = PALETTES[mode] || PALETTES.dark;
      const tSec = ts * 0.001;
      const isMobile = width < 640;
      const isTablet = width >= 640 && width < 1024;
      const maxDist = isMobile ? 125 : isTablet ? 150 : 175;

      // 1. Atmospheric gradient background
      const bg = ctx.createLinearGradient(0, 0, width, height);
      bg.addColorStop(0, p.bgTop);
      bg.addColorStop(0.55, p.bgMid);
      bg.addColorStop(1, p.bgBot);
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, width, height);

      // Subtle scroll-linked parallax offset (design stays visible across the whole scroll!)
      const parallaxY = ((scrollY * 0.12) % 48);
      const shieldParallaxY = Math.sin(scrollY * 0.0018) * (isMobile ? 22 : 36);

      // 2. Ambient radial glow orbs
      const cx = isMobile ? width * 0.5 : width * 0.72;
      const cy = (isMobile ? height * 0.32 : height * 0.48) + shieldParallaxY;
      const shieldRadius = isMobile
        ? Math.min(width, height) * 0.25
        : isTablet
          ? Math.min(width, height) * 0.24
          : Math.min(width, height) * 0.27;

      const orb1 = ctx.createRadialGradient(cx, cy, 10, cx, cy, shieldRadius * 2.2);
      orb1.addColorStop(0, p.glowOrb);
      orb1.addColorStop(1, 'transparent');
      ctx.fillStyle = orb1;
      ctx.fillRect(0, 0, width, height);

      const orb2 = ctx.createRadialGradient(width * 0.15, height * 0.2, 10, width * 0.15, height * 0.2, width * 0.42);
      orb2.addColorStop(0, p.glowOrb2);
      orb2.addColorStop(1, 'transparent');
      ctx.fillStyle = orb2;
      ctx.fillRect(0, 0, width, height);

      // 3. Architectural cyber-grid scrolling gently in parallax
      const step = isMobile ? 40 : 48;
      ctx.strokeStyle = p.grid;
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let x = 0; x < width; x += step) {
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
      }
      for (let y = -step + (step - parallaxY); y < height + step; y += step) {
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
      }
      ctx.stroke();

      // Crisp '+' crosshair accents on every 4th grid intersection
      ctx.strokeStyle = p.gridAccent;
      ctx.lineWidth = 1;
      const major = step * 4;
      ctx.beginPath();
      for (let x = major; x < width; x += major) {
        for (let y = -major + (major - ((scrollY * 0.12) % major)); y < height + major; y += major) {
          ctx.moveTo(x - 4, y);
          ctx.lineTo(x + 4, y);
          ctx.moveTo(x, y - 4);
          ctx.lineTo(x, y + 4);
        }
      }
      ctx.stroke();

      // 4. Radiating 45-degree PCB circuit traces + traveling telemetry signals
      ctx.save();
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      for (let i = 0; i < traces.length; i++) {
        const tr = traces[i];
        const sx = cx + tr.dx * shieldRadius * 0.92;
        const sy = cy + tr.dy * shieldRadius * 0.92;
        const mx = sx + tr.dx * tr.len1;
        const my = sy + tr.dy * tr.len1;
        const ex = mx + (Math.abs(tr.dx) > Math.abs(tr.dy) ? tr.dx * tr.len2 : tr.turn * tr.len2 * 0.7);
        const ey = my + (Math.abs(tr.dx) > Math.abs(tr.dy) ? tr.turn * tr.len2 * 0.45 : tr.dy * tr.len2);

        ctx.strokeStyle = p.ringOuter;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.lineTo(mx, my);
        ctx.lineTo(ex, ey);
        ctx.stroke();

        // Terminal pad
        ctx.fillStyle = p.node;
        ctx.globalAlpha = mode === 'dark' ? 0.65 : 0.5;
        ctx.beginPath();
        ctx.arc(ex, ey, 2.6, 0, Math.PI * 2);
        ctx.fill();

        // Animated signal packet along trace
        if (!reducedMotion) {
          const prog = (tSec * 0.28 + tr.pulseOffset) % 1;
          let px, py;
          if (prog < 0.5) {
            const k = prog * 2;
            px = sx + (mx - sx) * k;
            py = sy + (my - sy) * k;
          } else {
            const k = (prog - 0.5) * 2;
            px = mx + (ex - mx) * k;
            py = my + (ey - my) * k;
          }
          ctx.globalAlpha = mode === 'dark' ? 0.9 : 0.75;
          ctx.fillStyle = p.pulse;
          ctx.beginPath();
          ctx.arc(px, py, 2.8, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = 1;
      }
      ctx.restore();

      // 5. Holographic concentric octagonal security shield + rotating radar sweep + padlock
      ctx.save();
      const slowRot = reducedMotion ? 0 : tSec * 0.08;
      const revRot = reducedMotion ? 0 : -tSec * 0.055;

      // Outer dashed octagon
      ctx.strokeStyle = p.ringOuter;
      ctx.lineWidth = 1.2;
      ctx.setLineDash([18, 10, 6, 8]);
      drawOctagon(ctx, cx, cy, shieldRadius * 1.12, slowRot);
      ctx.stroke();
      ctx.setLineDash([]);

      // Solid structural octagon
      ctx.strokeStyle = p.ringMid;
      ctx.lineWidth = 1.6;
      drawOctagon(ctx, cx, cy, shieldRadius * 0.94, 0);
      ctx.stroke();

      // Counter-rotating dashed telemetry ring
      ctx.strokeStyle = p.ringMid;
      ctx.lineWidth = 1.3;
      ctx.setLineDash([28, 12]);
      drawOctagon(ctx, cx, cy, shieldRadius * 0.76, revRot);
      ctx.stroke();
      ctx.setLineDash([]);

      // Radar sweep wedge
      if (!reducedMotion) {
        const sweepAngle = tSec * 0.65;
        ctx.save();
        ctx.translate(cx, cy);
        ctx.rotate(sweepAngle);
        const sweepGrad = ctx.createRadialGradient(0, 0, 8, 0, 0, shieldRadius * 0.92);
        sweepGrad.addColorStop(0, p.sweepStart);
        sweepGrad.addColorStop(1, p.sweepEnd);
        ctx.fillStyle = sweepGrad;
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.arc(0, 0, shieldRadius * 0.92, -0.45, 0);
        ctx.closePath();
        ctx.fill();
        ctx.restore();
      }

      // Inner glowing core octagon
      ctx.fillStyle = p.coreFill;
      ctx.strokeStyle = p.ringInner;
      ctx.lineWidth = 2;
      drawOctagon(ctx, cx, cy, shieldRadius * 0.44, 0);
      ctx.fill();
      ctx.stroke();

      // Crisp security padlock in the center
      const ls = Math.max(0.65, shieldRadius / 150);
      ctx.save();
      ctx.translate(cx, cy + 2 * ls);
      ctx.scale(ls, ls);
      ctx.strokeStyle = p.lockStroke;
      ctx.lineWidth = 3;
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      // Shackle
      ctx.beginPath();
      ctx.moveTo(-16, -6);
      ctx.lineTo(-16, -18);
      ctx.arc(0, -18, 16, Math.PI, 0, false);
      ctx.lineTo(16, -6);
      ctx.stroke();
      // Body
      ctx.fillStyle = p.lockFill;
      ctx.beginPath();
      ctx.roundRect(-26, -6, 52, 40, 7);
      ctx.fill();
      ctx.stroke();
      // Keyhole
      ctx.fillStyle = p.lockStroke;
      ctx.beginPath();
      ctx.arc(0, 11, 4.2, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.moveTo(0, 15);
      ctx.lineTo(0, 23);
      ctx.stroke();
      ctx.restore();
      ctx.restore();

      // 6. Live interconnected network nodes & edges
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        if (!reducedMotion) {
          n.x += n.vx;
          n.y += n.vy;
          if (n.x < -20) n.x = width + 20;
          if (n.x > width + 20) n.x = -20;
          if (n.y < -20) n.y = height + 20;
          if (n.y > height + 20) n.y = -20;
        }
      }

      ctx.lineWidth = 1;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * (mode === 'dark' ? 0.24 : 0.18);
            ctx.strokeStyle = `${p.edge}${alpha.toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }

      // Nodes
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const blink = reducedMotion ? 1 : 0.65 + 0.35 * Math.sin(tSec * 1.8 + n.phase);
        ctx.fillStyle = i % 5 === 0 ? p.nodeBright : p.node;
        ctx.globalAlpha = blink * (mode === 'dark' ? 0.72 : 0.55);
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      // Packet pulses between close nodes
      if (!reducedMotion) {
        for (let i = 0; i < pulses.length; i++) {
          const pl = pulses[i];
          const a = nodes[pl.from];
          const b = nodes[pl.to];
          if (!a || !b) continue;
          const dist = Math.hypot(a.x - b.x, a.y - b.y);
          if (dist > maxDist * 1.25) {
            pl.from = Math.floor(Math.random() * nodes.length);
            pl.to = Math.floor(Math.random() * nodes.length);
            pl.t = 0;
            continue;
          }
          pl.t += pl.speed;
          if (pl.t >= 1) {
            pl.from = pl.to;
            pl.to = Math.floor(Math.random() * nodes.length);
            pl.t = 0;
            continue;
          }
          const px = a.x + (b.x - a.x) * pl.t;
          const py = a.y + (b.y - a.y) * pl.t;
          ctx.fillStyle = p.pulse;
          ctx.globalAlpha = mode === 'dark' ? 0.9 : 0.7;
          ctx.beginPath();
          ctx.arc(px, py, 2.5, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.globalAlpha = 1;
      }
    }

    function loop(ts) {
      if (!document.hidden) {
        render(ts);
      }
      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(loop);
      }
    }

    function onScroll() {
      scrollY = window.scrollY || 0;
      if (reducedMotion) render(0);
    }

    const themeObs = new MutationObserver(() => {
      mode = getThemeMode();
      if (reducedMotion) render(0);
    });
    themeObs.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });

    resize();
    render(0);
    if (!reducedMotion) {
      rafId = window.requestAnimationFrame(loop);
    }

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      themeObs.disconnect();
      window.removeEventListener('resize', resize);
      window.removeEventListener('scroll', onScroll);
    };
  }, []);

  return (
    <div className="lp-cyber-bg" aria-hidden="true">
      <canvas ref={canvasRef} className="lp-cyber-canvas" />
      <div className="lp-cyber-scrim" />
    </div>
  );
}
