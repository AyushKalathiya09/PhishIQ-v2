(() => {
  const root = document.documentElement;
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);

  // theme
  $('#theme')?.addEventListener('click', () => {
    const next = root.dataset.theme === 'light' ? 'dark' : 'light';
    const apply = () => { root.dataset.theme = next; };
    localStorage.setItem('phishiq-theme', next);
    apply();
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

  // "Scan" menu closes on Escape or a click elsewhere
  const group = $('.group');
  document.addEventListener('click', (e) => { if (group && !group.contains(e.target)) group.open = false; });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && group) group.open = false; });

  // what is being checked, shown while the server works (not live progress)
  $$('form[data-steps]').forEach((f) => f.addEventListener('submit', () => {
    const list = document.createElement('ol');
    list.className = 'steps';
    list.setAttribute('aria-label', 'Checking');
    f.dataset.steps.split('|').forEach((name) => list.append(Object.assign(document.createElement('li'), { textContent: name })));
    f.append(list);
    let i = 0;
    list.children[0].className = 'now';
    setInterval(() => {
      if (i >= list.children.length - 1) return;
      list.children[i].className = 'done';
      list.children[++i].className = 'now';
    }, 600);
    list.scrollIntoView({ block: 'nearest' });
  }));

  // drag a file onto the upload box
  const drops = $$('.drop');
  if (drops.length) {
    ['dragover', 'drop'].forEach((t) => addEventListener(t, (e) => e.preventDefault()));
    drops.forEach((zone) => {
      const input = zone.querySelector('input[type="file"]');
      ['dragenter', 'dragover'].forEach((t) => zone.addEventListener(t, () => zone.classList.add('over')));
      zone.addEventListener('dragleave', (e) => { if (!zone.contains(e.relatedTarget)) zone.classList.remove('over'); });
      zone.addEventListener('drop', (e) => {
        zone.classList.remove('over');
        if (e.dataTransfer.files.length) input.files = e.dataTransfer.files;
      });
    });
  }

  // say why a word in the message is marked
  $$('mark[data-why]').forEach((m) => ['click', 'focus'].forEach((t) => m.addEventListener(t, () => { $('#why').textContent = m.dataset.why; })));

  // messages can be closed; success ones leave by themselves
  $$('.flash').forEach((note) => {
    const close = Object.assign(document.createElement('button'), { type: 'button', className: 'close', textContent: '×' });
    close.setAttribute('aria-label', 'Close message');
    close.addEventListener('click', () => note.remove());
    note.append(close);
    if (note.classList.contains('success')) setTimeout(() => note.remove(), 8000);
  });

  // header shadow and back-to-top button
  const up = $('#up');
  const scrolled = () => {
    if (up) up.hidden = scrollY < 600;
  };
  addEventListener('scroll', scrolled, { passive: true });
  scrolled();
  up?.addEventListener('click', () => scrollTo({ top: 0 }));

  // checklist progress
  const ticks = $$('.check input');
  ticks.forEach((t) => t.addEventListener('change', () => {
    const done = [...ticks].filter((x) => x.checked).length;
    $('#done-count').textContent = `${done} of ${ticks.length} done`;
    $('#done-bar').style.setProperty('--v', `${(100 * done) / ticks.length}%`);
  }));

  // home page: check a link without leaving the page
  const tryForm = $('#try-form');
  if (tryForm) {
    const box = $('#try-result'), input = $('#try-url'), button = tryForm.querySelector('[type="submit"]');
    const make = (tag, className, text) => Object.assign(document.createElement(tag), { className, textContent: text ?? '' });
    const show = (data) => {
      const level = data.risk.split(' ')[0].toLowerCase();
      const dial = make('div', `dial ${level}`);
      dial.innerHTML = '<svg viewBox="0 0 120 120" aria-hidden="true"><circle class="track" cx="60" cy="60" r="52"/><circle class="value" cx="60" cy="60" r="52" pathLength="100"/></svg>';
      dial.querySelector('.value').style.strokeDasharray = `${data.score} 100`;
      dial.append(make('b', '', data.score), make('span', '', 'out of 100'));
      const words = make('div');
      const list = make('ul', 'list');
      data.reasons.forEach((r) => list.append(make('li', '', r)));
      words.append(make('p', `badge ${level}`, data.risk), list);
      const summary = make('div', 'summary');
      summary.append(dial, words);
      const parts = make('div', 'anatomy');
      data.parts.forEach(([kind, label, text]) => {
        const part = make('span', `part ${kind}`);
        part.append(make('code', '', text), make('small', '', label));
        parts.append(part);
      });
      box.replaceChildren(summary, parts);
    };
    tryForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      button.disabled = true;
      button.textContent = 'Checking…';
      box.hidden = false;
      box.replaceChildren(make('div', 'loading'));
      try {
        const response = await fetch(tryForm.action, { method: 'POST', body: new FormData(tryForm) });
        if (response.status === 429) throw new Error('Too many checks. Wait a minute and try again.');
        const data = await response.json().catch(() => ({}));
        if (!response.ok || !data.risk) throw new Error(data.error || 'That did not work. Reload the page and try again.');
        show(data);
      } catch (error) {
        box.replaceChildren(make('p', 'high', error.message));
      }
      button.disabled = false;
      button.textContent = 'Check link';
    });
    $$('[data-example]').forEach((chip) => chip.addEventListener('click', () => {
      input.value = chip.dataset.example;
      tryForm.requestSubmit();
    }));
  }

  // home page tabs
  const tabs = [...$$('[role="tab"]')];
  const choose = (tab) => tabs.forEach((t) => {
    const on = t === tab;
    t.setAttribute('aria-selected', on);
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
    if (t.id === 'tab-link') $('#try-result').hidden = !on || !$('#try-result').childElementCount;
  });
  tabs.forEach((t, i) => {
    t.tabIndex = i ? -1 : 0;
    t.addEventListener('click', () => choose(t));
    t.addEventListener('keydown', (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      const next = tabs[(i + step + tabs.length) % tabs.length];
      choose(next);
      next.focus();
    });
  });

  // sign-in pages: live checks while typing
  const tick = (name, ok, show) => {
    const line = $(`[data-check="${name}"]`);
    line?.classList.toggle('ok', ok);
    line?.classList.toggle('show', show);
  };
  const newPassword = $('.strength') && $('#password'), confirmBox = $('#confirm'), emailBox = $('[data-check="email"]') && $('#email');
  emailBox?.addEventListener('input', () => tick('email', /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailBox.value), emailBox.value !== ''));
  const matching = () => tick('match', confirmBox.value === $('#password').value, confirmBox.value !== '');
  confirmBox?.addEventListener('input', matching);
  newPassword?.addEventListener('input', () => {
    const v = newPassword.value;
    const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
    let level = 0;
    if (v.length >= 6) level = 1 + (v.length >= 10) + (v.length >= 14) + (kinds >= 3);
    if (v && (level === 0 || /^(.)\1+$|password|123456|qwerty/i.test(v))) level = Math.min(level, 1);
    level = Math.min(level, 4);
    $('.strength').dataset.level = level;
    $('#strength-text').textContent = !v ? 'At least 6 characters. Longer is stronger.'
      : v.length < 6 ? `${6 - v.length} more character${v.length === 5 ? '' : 's'} needed`
        : ['', 'Weak: make it longer', 'Fair: a few more words would help', 'Good', 'Strong'][level];
    matching();
  });
  $$('input[type="password"]').forEach((input) => input.addEventListener('keyup', (e) => {
    const warning = input.closest('.field')?.querySelector('.caps');
    if (warning && e.getModifierState) warning.hidden = !e.getModifierState('CapsLock');
  }));

  // sign-in pages: the practice game
  const rounds = [...$$('.round')];
  if (rounds.length) {
    let at = 0, right = 0, played = 0;
    rounds.forEach((round) => {
      const answer = round.querySelector('.game-answer');
      round.querySelectorAll('[data-guess]').forEach((b) => b.addEventListener('click', () => {
        const correct = b.dataset.guess === round.dataset.answer;
        right += correct;
        played += 1;
        round.querySelector('.game-choices').hidden = true;
        answer.querySelector('strong').textContent = correct ? '✓ Correct' : `✗ This one is ${round.dataset.answer}`;
        answer.hidden = false;
        $('.game-score').textContent = `${right} of ${played} right`;
      }));
      round.querySelector('.next').addEventListener('click', () => {
        round.hidden = true;
        round.querySelector('.game-choices').hidden = false;
        answer.hidden = true;
        at = (at + 1) % rounds.length;
        if (at === 0) { right = 0; played = 0; $('.game-score').textContent = ''; }
        rounds[at].hidden = false;
      });
    });
  }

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
})();
