(() => {
  const root = document.documentElement;
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);

  // theme
  $('#theme')?.addEventListener('click', () => {
    const next = root.dataset.theme === 'light' ? 'dark' : 'light';
    root.dataset.theme = next;
    localStorage.setItem('phishiq-theme', next);
  });

  // mobile menu
  const menu = $('#menu'), nav = $('#nav');
  const setMenu = (open) => {
    nav.classList.toggle('open', open);
    menu.setAttribute('aria-expanded', open);
  };
  menu?.addEventListener('click', () => setMenu(!nav.classList.contains('open')));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') setMenu(false); });

  // ask before deleting
  $$('form[data-confirm]').forEach((f) => f.addEventListener('submit', (e) => {
    if (!confirm(f.dataset.confirm)) e.preventDefault();
  }));

  // show progress while a scan runs
  $$('form[data-busy]').forEach((f) => f.addEventListener('submit', () => {
    const b = f.querySelector('[type="submit"]');
    b.disabled = true;
    b.textContent = f.dataset.busy;
  }));
  addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });

  // show / hide password
  $$('[data-show]').forEach((b) => b.addEventListener('click', () => {
    const input = document.getElementById(b.dataset.show);
    const hidden = input.type === 'password';
    input.type = hidden ? 'text' : 'password';
    b.textContent = hidden ? 'Hide' : 'Show';
  }));

  // awareness quiz
  const questions = $$('.question');
  if (questions.length) {
    let answered = 0, right = 0;
    questions.forEach((q) => q.querySelectorAll('[data-choice]').forEach((button) => button.addEventListener('click', () => {
      const correct = button.dataset.choice === q.dataset.answer;
      answered += 1;
      right += correct;
      q.querySelectorAll('[data-choice]').forEach((b) => { b.disabled = true; });
      const verdict = q.querySelector('.verdict');
      verdict.textContent = correct ? '✓ Correct' : `✗ Not quite. This one is ${q.dataset.answer}.`;
      verdict.className = `verdict ${correct ? 'low' : 'high'}`;
      verdict.hidden = q.querySelector('.why').hidden = false;
      $('#score').textContent = `Score: ${right} of ${answered} answered (${questions.length} questions)`;
    })));
    $('#restart').addEventListener('click', () => { scrollTo(0, 0); location.reload(); });
  }

  // reveal on scroll
  const seen = new IntersectionObserver((entries) => entries.forEach((e) => {
    if (e.isIntersecting) { e.target.classList.add('in'); seen.unobserve(e.target); }
  }), { threshold: 0.1 });
  $$('.reveal').forEach((el) => seen.observe(el));

  // highlight the part of the example email that each warning refers to
  const marks = $$('[data-for]');
  const point = (button) => {
    marks.forEach((b) => b.classList.toggle('on', b === button));
    $$('[data-mark]').forEach((m) => m.classList.toggle('on', m.dataset.mark === button.dataset.for));
  };
  marks.forEach((b) => ['pointerenter', 'focus', 'click'].forEach((t) => b.addEventListener(t, () => point(b))));

  if (still) return;

  // reading progress bar, on the home page only
  if ($('.jump')) {
    const bar = document.body.appendChild(Object.assign(document.createElement('div'), { id: 'progress' }));
    const update = () => {
      const room = root.scrollHeight - innerHeight;
      bar.style.transform = `scaleX(${room > 0 ? scrollY / room : 0})`;
    };
    addEventListener('scroll', update, { passive: true });
    update();
  }

  // numbers count up when they come into view
  const counter = new IntersectionObserver((entries) => entries.forEach(({ isIntersecting, target }) => {
    if (!isIntersecting) return;
    counter.unobserve(target);
    const end = Number(target.textContent), places = (target.textContent.split('.')[1] || '').length;
    const start = performance.now();
    const step = (now) => {
      const t = Math.min((now - start) / 900, 1);
      target.textContent = (end * t).toFixed(places);
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }), { threshold: 0.6 });
  $$('[data-count]').forEach((el) => counter.observe(el));

  // cursor spotlight on cards
  $$('.card').forEach((c) => c.addEventListener('pointermove', (e) => {
    const r = c.getBoundingClientRect();
    c.style.setProperty('--mx', `${e.clientX - r.left}px`);
    c.style.setProperty('--my', `${e.clientY - r.top}px`);
  }));

  // line illustration follows the cursor
  const art = $('.art');
  if (art) addEventListener('pointermove', (e) => {
    art.style.setProperty('--px', (e.clientX / innerWidth - 0.5).toFixed(3));
    art.style.setProperty('--py', (e.clientY / innerHeight - 0.5).toFixed(3));
  });

  // network animation behind the hero
  const canvas = $('#net');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let w, h, dots, mouse = { x: -999, y: -999 };
  const resize = () => {
    w = canvas.width = canvas.clientWidth;
    h = canvas.height = canvas.clientHeight;
    dots = Array.from({ length: Math.min(70, Math.floor(w / 16)) }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.3, vy: (Math.random() - 0.5) * 0.3,
    }));
  };
  resize();
  addEventListener('resize', resize);
  addEventListener('pointermove', (e) => {
    const r = canvas.getBoundingClientRect();
    mouse = { x: e.clientX - r.left, y: e.clientY - r.top };
  });
  const line = (a, b, max) => {
    const d = Math.hypot(a.x - b.x, a.y - b.y);
    if (d > max) return;
    ctx.globalAlpha = (1 - d / max) * 0.35;
    ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
  };
  const draw = () => {
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = ctx.fillStyle = getComputedStyle(root).getPropertyValue('--brand');
    dots.forEach((p, i) => {
      p.x = (p.x + p.vx + w) % w;
      p.y = (p.y + p.vy + h) % h;
      ctx.globalAlpha = 0.5;
      ctx.beginPath(); ctx.arc(p.x, p.y, 1.6, 0, Math.PI * 2); ctx.fill();
      for (let j = i + 1; j < dots.length; j++) line(p, dots[j], 110);
      line(p, mouse, 160);
    });
    requestAnimationFrame(draw);
  };
  draw();
})();
