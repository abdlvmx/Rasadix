// toast(msg, type) — всплывающее уведомление (type: 'ok' | 'err' | '' для инфо).
// Скрипт целиком в функции: объявления внутри блоков всплывают в общую
// область, а её делят layout.js, search.js и скрипт страницы. Наружу
// отдаётся только то, что явно положено в window.
(function () {
  function toast(msg, type) {
    if (!msg) return;
    var wrap = document.getElementById('toast-wrap');
    if (!wrap) return;
    var t = document.createElement('div');
    t.className = 'toast' + (type ? ' ' + type : '');
    t.textContent = (type === 'ok' ? '✓ ' : type === 'err' ? '⚠ ' : '') + msg;
    wrap.appendChild(t);
    setTimeout(function () { t.classList.add('fade'); setTimeout(function () { t.remove(); }, 380); }, 3600);
  }
  // Показ тостов из ?message= / ?error= (после redirect) + очистка URL, чтобы F5 не повторял.
  (function () {
    try {
      var p = new URLSearchParams(location.search);
      var ok = p.get('message'), err = p.get('error');
      if (ok) toast(ok, 'ok');
      if (err) toast(err, 'err');
      if (ok || err) {
        p.delete('message'); p.delete('error');
        var q = p.toString();
        history.replaceState(history.state, '', location.pathname + (q ? '?' + q : ''));
      }
    } catch (e) {}
  })();

  // Значок темы переключается сменой ссылки в <use>. Раньше здесь стоял
  // textContent с эмодзи, который затирал вставленный в кнопку <svg>.
  function applyThemeIcon() {
    var dark = document.documentElement.getAttribute('data-theme') === 'dark';
    var u = document.querySelector('#theme-toggle use');
    if (u) u.setAttribute('href', dark ? '#i-sun' : '#i-moon');
  }
  function toggleTheme() {
    window.toggleRasadixTheme();
    applyThemeIcon();
  }
  applyThemeIcon();

  const menu = document.querySelector('.menu-toggle');
  if (menu) {
    menu.setAttribute('aria-expanded', 'false');
    menu.addEventListener('click', () => {
      menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'));
    });
    const health = document.querySelector('.server-health');
    async function checkHealth() {
      if (document.hidden) return;
      let online = false;
      try {
        const response = await fetch('/healthz', {cache:'no-store', signal:AbortSignal.timeout(6000)});
        online = response.ok && (await response.text()).trim() === 'ok';
      } catch {}
      const state = online ? 'ok' : 'error';
      if (health.dataset.state !== state) {
        health.dataset.state = state;
        health.querySelector('small').textContent = online ? 'На связи' : 'Нет связи';
      }
    }
    checkHealth();
    setInterval(checkHealth, 60000);
    const totals = document.querySelectorAll('.nav-total');
    async function updateTotals(){
      if (document.hidden) return;
      try {
        const response = await fetch('/api/navigation/counts',{cache:'no-store',signal:AbortSignal.timeout(6000)});
        if (!response.ok) throw Error();
        const data = await response.json();
        totals.forEach(el=>{
          const count = data[el.dataset.count];
          el.hidden = !(count > 0);
          el.textContent = count > 99 ? '99+' : String(count);
          el.setAttribute('aria-label',el.title+' · '+count);
        });
      } catch {
        totals.forEach(el=>el.hidden=true);
      }
    }
    if (totals.length) {
      updateTotals();
      setInterval(updateTotals,60000);
    }
    const current = document.querySelector('.nav a.active');
    if (current) current.setAttribute('aria-current', 'page');
    document.querySelectorAll('.nav a[title]').forEach(a=>a.setAttribute('aria-label',a.title));
    const hint = document.createElement('div');
    hint.className='nav-hint';
    hint.hidden=true;
    hint.setAttribute('aria-hidden','true');
    document.body.append(hint);
    const nav = document.getElementById('navigation');
    function showHint(e){
      const link=e.target.closest('a[title],summary[title]');
      if (!link || !document.body.classList.contains('compact')) return;
      const rect=link.getBoundingClientRect();
      hint.textContent=link.title;
      hint.hidden=false;
      hint.style.left=(rect.right+16)+'px';
      hint.style.top=(rect.top+(rect.height-hint.offsetHeight)/2)+'px';
    }
    for (const event of ['mouseover','focusin']) nav.addEventListener(event,showHint);
    for (const event of ['mouseout','focusout','scroll','click']) nav.addEventListener(event,()=>hint.hidden=true);
    document.addEventListener('keydown',e=>{ if(e.key==='Escape') hint.hidden=true; });
    const category = current?.closest('details[data-section]');
    if (category) category.open = true;
  }

  // CSRF double-submit.
  window.csrfToken = (function () {
    const m = document.cookie.match('(^|;)\\s*csrf\\s*=\\s*([^;]+)');
    return m ? m.pop() : '';
  })();
  document.addEventListener('submit', function (e) {
    const f = e.target;
    if (f.method && f.method.toLowerCase() === 'post' && !f.querySelector('input[name=csrf_token]')) {
      const i = document.createElement('input');
      i.type = 'hidden'; i.name = 'csrf_token'; i.value = window.csrfToken;
      f.appendChild(i);
    }
  }, true);

  // Универсальные фильтры и сортировка таблиц.
  (function () {
    const groups = {};
    document.querySelectorAll('[data-filter-target]').forEach(function (ctrl) {
      const key = ctrl.getAttribute('data-filter-target');
      (groups[key] = groups[key] || []).push(ctrl);
      const ev = ctrl.tagName === 'SELECT' ? 'change' : 'input';
      ctrl.addEventListener(ev, function () { applyGroup(key, groups[key]); });
    });
    function applyGroup(sel, ctrls) {
      const tbody = document.querySelector(sel);
      if (!tbody) return;
      let total = 0, shown = 0;
      tbody.querySelectorAll('tr').forEach(function (tr) {
        if (!tr.querySelector('td')) return;
        if (tr.hasAttribute('data-filter-empty')) return;
        total++;
        let show = true;
        for (const c of ctrls) {
          const v = (c.value || '').trim().toLowerCase();
          if (!v || v === 'all') continue;
          if (c.tagName === 'SELECT' && c.dataset.col) {
            const attr = (tr.dataset[c.dataset.col] || '').toLowerCase();
            if (attr !== v) show = false;
          } else if (!tr.textContent.toLowerCase().includes(v)) show = false;
        }
        tr.style.display = show ? '' : 'none';
        if (show) shown++;
      });
      tbody.dispatchEvent(new CustomEvent('table:filtered', { bubbles: true, detail: { shown: shown, total: total } }));
    }
    // ipToInt — IPv4 «a.b.c.d» → 32-битное число для корректной сортировки (или null).
    function ipToInt(s) {
      const m = /^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\s*$/.exec(s || '');
      if (!m) return null;
      const p = [+m[1], +m[2], +m[3], +m[4]];
      if (p.some(function (n) { return n > 255; })) return null;
      return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3];
    }
    function sortTable(th, asc) {
        const table = th.closest('table');
        const tbody = table.querySelector('tbody');
        const idx = Array.prototype.indexOf.call(th.parentNode.children, th);
        th.parentNode.querySelectorAll('th[data-sort]').forEach(function (o) { if (o !== th) { o.removeAttribute('data-asc'); o.removeAttribute('aria-sort'); } });
        th.dataset.asc = asc;
        th.setAttribute('aria-sort', asc ? 'ascending' : 'descending');
        const rows = Array.prototype.slice.call(tbody.querySelectorAll('tr')).filter(function (r) { return r.querySelector('td') && !r.hasAttribute('data-filter-empty'); });
        // ключ сортировки: data-sort-val ячейки (если задан) иначе её текст
        const keyOf = function (r) {
          const c = r.children[idx];
          if (!c) return '';
          return (c.dataset && c.dataset.sortVal != null) ? c.dataset.sortVal : c.textContent.trim();
        };
        rows.sort(function (a, b) {
          const x = keyOf(a), y = keyOf(b);
          let cmp;
          const ix = ipToInt(x), iy = ipToInt(y);
          const nx = parseFloat(x.replace(',', '.')), ny = parseFloat(y.replace(',', '.'));
          if (th.dataset.sortType === 'text') cmp = x.localeCompare(y, 'ru');
          else if (ix !== null && iy !== null) cmp = ix - iy;        // оба — IPv4: числовая сортировка
          else if (ix !== null) cmp = -1;                           // адреса выше «прочерков»/пустых
          else if (iy !== null) cmp = 1;
          else if (!isNaN(nx) && !isNaN(ny)) cmp = nx - ny;         // оба числа
          else cmp = x.localeCompare(y, 'ru');                      // иначе — строки
          return asc ? cmp : -cmp;
        });
        rows.forEach(function (r) { tbody.appendChild(r); });
        table.dispatchEvent(new CustomEvent('table:sorted', { bubbles: true }));
    }
    window.tableFilters = {
      apply: function (key) { if (groups[key]) applyGroup(key, groups[key]); },
      sort: sortTable
    };
    document.querySelectorAll('th[data-sort]').forEach(function (th) {
      th.tabIndex = 0;
      th.addEventListener('click', function () {
        sortTable(th, th.dataset.asc !== 'true');
      });
      th.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); sortTable(th, th.dataset.asc !== 'true'); }
      });
    });
  })();

  // ── Делегирование действий ───────────────────────────────────────────────────
  // Политика безопасности запрещает исполняемый код в атрибутах (onclick и
  // подобные), поэтому разметка лишь объявляет намерение через data-атрибуты,
  // а слушатель один на документ. Страницы регистрируют свои действия
  // Общие помощники интерфейса. Отдаются наружу явно: скрипт обёрнут в
  // функцию, и без этого страничные скрипты их не видят. Раньше они были
  // глобальными просто потому, что глобальным было всё, — и первая же обёртка
  // молча оторвала уведомления у сканирования, пинга и удалённых команд.
  window.toast = toast;
  window.openModal = openModal;
  if (location.hash === '#modal-add' && document.querySelector('[data-modal-open="modal-add"]')) {
    document.addEventListener('DOMContentLoaded', () => {
      openModal('modal-add');
      history.replaceState(null, '', location.pathname + location.search);
    });
  }
  window.closeModal = closeModal;

  // в window.actions — их вызывают с элементом и событием.
  window.actions = window.actions || {};

  const modalOpeners = new WeakMap();
  let modalOverflow = '';
  function activeModal() {
    const open = document.querySelectorAll('.modal-overlay.open');
    return open.length ? open[open.length - 1] : null;
  }
  function modalControls(m) {
    return [...m.querySelectorAll('button, a[href], input, select, textarea, [tabindex]')]
      .filter(el => !el.disabled && el.tabIndex >= 0 && el.getClientRects().length);
  }
  function focusModal(m) {
    const panel = m.querySelector('.modal') || m;
    (modalControls(m)[0] || panel).focus();
  }
  function openModal(id) {
    const m = document.getElementById(id);
    if (!m || m.classList.contains('open')) return;
    modalOpeners.set(m, document.activeElement);
    if (!activeModal()) { modalOverflow = document.body.style.overflow; document.body.style.overflow = 'hidden'; }
    const panel = m.querySelector('.modal') || m;
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-modal', 'true');
    panel.tabIndex = -1;
    const title = panel.querySelector('h3');
    if (title) {
      if (!title.id) title.id = id + '-title';
      panel.setAttribute('aria-labelledby', title.id);
    }
    m.classList.add('open');
    focusModal(m);
  }
  function closeModal(id) {
    const m = document.getElementById(id);
    if (!m || !m.classList.contains('open')) return;
    m.classList.remove('open');
    const next = activeModal();
    if (!next) document.body.style.overflow = modalOverflow;
    const opener = modalOpeners.get(m);
    if (opener && opener.isConnected && (!next || next.contains(opener))) opener.focus();
    else if (next) focusModal(next);
  }
  document.addEventListener('keydown', function (e) {
    const m = activeModal();
    if (!m) return;
    if (e.key === 'Escape') { e.preventDefault(); closeModal(m.id); return; }
    if (e.key !== 'Tab') return;
    const controls = modalControls(m);
    const first = controls[0], last = controls[controls.length - 1];
    if (!first) { e.preventDefault(); focusModal(m); }
    else if (e.shiftKey && (document.activeElement === first || !controls.includes(document.activeElement))) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !controls.includes(document.activeElement))) {
      e.preventDefault(); first.focus();
    }
  });
  document.addEventListener('focusin', function (e) {
    const m = activeModal();
    if (m && !m.contains(e.target)) focusModal(m);
  });

  function runAction(name, el, e) {
    var fn = window.actions[name];
    if (fn) fn(el, e);
  }

  document.addEventListener('click', function (e) {
    var ov = e.target.closest('[data-modal-overlay]');
    if (ov && e.target === ov) { closeModal(ov.dataset.modalOverlay); return; }

    var op = e.target.closest('[data-modal-open]');
    if (op) { openModal(op.dataset.modalOpen); return; }

    var cl = e.target.closest('[data-modal-close]');
    if (cl) { closeModal(cl.dataset.modalClose); return; }

    var go = e.target.closest('[data-href]');
    if (go) { location.href = go.dataset.href; return; }

    var a = e.target.closest('[data-act]');
    if (a) runAction(a.dataset.act, a, e);
  });

  // Подтверждение висит на форме, а не на кнопке: иначе клик и отправка
  // спрашивали бы дважды.
  document.addEventListener('submit', function (e) {
    var f = e.target.closest('form[data-confirm]');
    if (f && !confirm(f.dataset.confirm)) { e.preventDefault(); return; }
    var s = e.target.closest('form[data-act-submit]');
    if (s) runAction(s.dataset.actSubmit, s, e);
  });

  document.addEventListener('input', function (e) {
    var t = e.target.closest('[data-act-input]');
    if (t) runAction(t.dataset.actInput, t, e);
  });

  document.addEventListener('change', function (e) {
    var t = e.target.closest('[data-act-change]');
    if (t) runAction(t.dataset.actChange, t, e);
  });

  // Действия, общие для всех страниц.
  window.actions.theme = function () { toggleTheme(); };
  window.actions.selectAll = function (el) { el.select(); };
  // Копирование в буфер. Выделения мало: команда установки уезжает на другую
  // машину, и лишний шаг «теперь нажмите Ctrl+C» — тот самый, на котором
  // строка теряется, стоит случайно кликнуть мимо.
  //
  // Clipboard API требует защищённого соединения, а панель работает по
  // обычному HTTP: с самого сервера (localhost считается защищённым) он есть,
  // с соседней машины — нет. Поэтому старый execCommand здесь не запасной
  // путь, а основной для половины случаев.
  window.actions.copy = function (el) {
    const src = document.getElementById(el.dataset.target);
    const text = el.dataset.copy || (src && (src.value ?? src.textContent));
    if (!text || text === '—') return;
    const ok = () => {
      if (!el.closest('dialog')) return toast('Скопировано', 'ok');
      const label = el.textContent;
      el.textContent = 'Скопировано';
      el.disabled = true;
      setTimeout(() => { el.textContent = label; el.disabled = false; }, 1200);
    };
    const legacy = () => {
      const area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      (el.closest('dialog') || document.body).append(area);
      area.select();
      let done=false;
      try { done=document.execCommand('copy'); } catch {}
      area.remove();
      el.focus({preventScroll:true});
      if(done) ok(); else window.prompt('Скопируйте значение',text);
    };
    if(navigator.clipboard?.writeText) navigator.clipboard.writeText(text).then(ok,legacy);
    else legacy();
  };
  // Показ/скрытие списка устройств по флажку «все ПК».
  window.actions.toggleList = function (el) {
    var box = document.getElementById(el.dataset.target);
    if (box) box.style.display = el.checked ? 'none' : 'block';
  };
  document.getElementById("print-case")?.addEventListener("click", () => window.print());
  (() => {
  const button = document.getElementById('density');
  if (!button) return;
  const dashDensity = document.getElementById('dash-density');
  dashDensity?.addEventListener('click', () => button.click());
  const modes = {normal:'Обычные', compact:'Компактные', spacious:'Просторные'};
  function apply(mode) {
    if (!Object.hasOwn(modes, mode)) mode = 'normal';
    document.documentElement.dataset.density = mode;
    if (dashDensity) {
      dashDensity.querySelector('span').textContent = modes[mode];
      dashDensity.title = 'Изменить плотность строк';
      dashDensity.setAttribute('aria-label', 'Плотность строк · '+modes[mode]+'. Изменить');
    }
    button.title = 'Таблицы · ' + modes[mode] + '. Изменить плотность';
    button.setAttribute('aria-label', button.title);
  }
  try { apply(localStorage.getItem('rasadix-density.' + document.body.dataset.person) || 'normal'); } catch { apply('normal'); }
  button.addEventListener('click', () => {
    const keys = Object.keys(modes);
    const mode = keys[(keys.indexOf(document.documentElement.dataset.density)+1)%keys.length];
    apply(mode);
    try { localStorage.setItem('rasadix-density.' + document.body.dataset.person,mode); } catch {}
  });
})();
})();
