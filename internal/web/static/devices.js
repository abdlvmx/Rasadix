
// Скрипт целиком в функции: объявления внутри блоков всплывают в общую
// область, а её делят layout.js, search.js и скрипт страницы. Наружу
// отдаётся только то, что явно положено в window.
(function () {
  let updateList = function () {}, saveList = function () {};
  async function scanNetwork(){
    const b = document.getElementById('scan-btn');
    const old = b.textContent;
    b.disabled = true; b.textContent = 'Сканирование…';
    try{
      const r = await fetch('/api/scan',{method:'POST',headers:{'X-CSRF-Token':window.csrfToken}});
      const d = await r.json();
      b.textContent = `Найдено: ${d.found}`;
      toast(`Сканирование завершено: найдено устройств — ${d.found}`, 'ok');
      setTimeout(()=>location.reload(), 900);
    }catch(e){
      b.textContent = 'Ошибка'; b.disabled = false;
      toast('Ошибка сканирования сети', 'err');
      setTimeout(()=>{ b.textContent = old; }, 1500);
    }
  }

  async function pingDevice(ip,id){
    const el = document.getElementById('status-'+id);
    el.innerHTML = '<span class="badge badge-amber">пинг…</span>';
    try{
      const r = await fetch('/api/ping',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':window.csrfToken},body:JSON.stringify({ip})});
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || 'Ошибка пинга');
      el.innerHTML = d.status==='online'
        ? '<span class="badge badge-green">онлайн</span>'
        : '<span class="badge badge-red">оффлайн</span>';
      const row = document.getElementById('row-'+id);
      if (row) row.dataset.status = d.status;
      updateList();
      await refreshStatuses();
    }catch(e){ el.innerHTML = '<span class="badge badge-gray">ошибка</span>'; }
  }

  async function scanPorts(id, btn){
    const old = btn.textContent; btn.disabled = true; btn.textContent = 'Скан…';
    try{
      const r = await fetch(`/devices/${id}/scan-ports`,{method:'POST',headers:{'X-CSRF-Token':window.csrfToken}});
      const d = await r.json();
      if(d.ok){ toast('Открытые порты: ' + (d.ports && d.ports.length ? d.ports.join(', ') : 'нет'), 'ok'); setTimeout(()=>location.reload(), 900); }
      else { toast(d.error || 'Ошибка', 'err'); btn.disabled=false; btn.textContent=old; }
    }catch(e){ toast('Ошибка сканирования портов', 'err'); btn.disabled=false; btn.textContent=old; }
  }

  // ── авто-обновление статусов устройств (без перезагрузки) ──
  function statusBadge(s){
    if(s==='online')  return '<span class="badge badge-green">онлайн</span>';
    if(s==='offline') return '<span class="badge badge-red">оффлайн</span>';
    return '<span class="badge badge-gray">неизвестно</span>';
  }
  async function refreshStatuses(){
    if(document.hidden) return; // не дёргаем сервер, если вкладка не активна
    try{
      const r = await fetch('/api/devices/status');
      if (!r.ok) return;
      const d = await r.json();
      (d.devices||[]).forEach(dev=>{
        const st = document.getElementById('status-'+dev.id);
        if(st) st.innerHTML = statusBadge(dev.status);
        const sn = document.getElementById('seen-'+dev.id);
        if(sn) { sn.textContent = dev.last_seen || '—'; sn.dataset.sortVal = dev.last_seen_sort || ''; }
        const row = document.getElementById('row-'+dev.id);
        if(row) {
          row.dataset.status = dev.status;
          row.dataset.alert = dev.alert ? '1' : '0';
          row.dataset.agent = dev.has_agent ? 'yes' : 'no';
        }
        const agent = document.getElementById('agent-'+dev.id);
        if (agent) {
          agent.dataset.sortVal = dev.has_agent ? '1' : '0';
          agent.innerHTML = dev.has_agent ? '<span class="badge badge-green" title="агент зарегистрирован">✓ агент</span>' : '<span class="text-muted">—</span>';
        }
      });
      updateList();
    }catch(e){}
  }
  setInterval(refreshStatuses, 20000);

  // Состояние списка — на вкладку и пользователя. Явная ссылка с дашборда
  // задаёт новую выборку; обычный возврат /devices восстанавливает предыдущую.
  window.addEventListener('DOMContentLoaded', ()=>{
    const toolbar = document.getElementById('device-filters');
    const body = document.getElementById('dev-body');
    if (!toolbar || !body || !window.tableFilters) return;
    const controls = [...toolbar.querySelectorAll('[data-filter-key]')];
    const table = body.closest('table'), wrap = table.closest('.table-wrap');
    const storageKey = 'netadmin.devices.' + toolbar.dataset.stateUser;
    const kinds = toolbar.querySelector('[data-filter-key="kind"]');
    const names = new Set([...body.querySelectorAll('tr[data-kind]')].map(row=>row.dataset.kind));
    [...names].sort((a,b)=>a.localeCompare(b,'ru')).forEach(name=>kinds.add(new Option(name,name)));
    const allowed = { kind:['all',...names], priority:['all','critical','normal'], status: ['all','online','offline','unknown'], agent: ['all','yes','no'], alerts: ['all','1'] };
    const sortKeys = ['ip','agent','status','seen'];
    let restoring = true, stored = null;
    try { stored = JSON.parse(sessionStorage.getItem(storageKey)); } catch (e) {}
    const p = new URLSearchParams(location.search);
    const explicit = ['q','status','agent','alerts','kind','priority','sort','dir'].some(k => p.has(k));
    const source = explicit ? Object.fromEntries(p) : (stored && stored.filters) || {};
    controls.forEach(c => {
      const key = c.dataset.filterKey, value = source[key];
      c.value = key === 'q' ? (typeof value === 'string' ? value : '') : (allowed[key].includes(value) ? value : 'all');
    });
    const sortKey = explicit ? p.get('sort') : stored && stored.sort && stored.sort.key;
    const sortAsc = explicit ? p.get('dir') !== 'desc' : !(stored && stored.sort && stored.sort.asc === false);
    if (sortKeys.includes(sortKey)) {
      window.tableFilters.sort(table.querySelector('[data-sort-key="'+sortKey+'"]'), sortAsc);
    }
    function view() {
      const filters = Object.fromEntries(controls.map(c => [c.dataset.filterKey, c.value]));
      const th = table.querySelector('th[data-asc]');
      return { filters: filters, sort: th ? { key: th.dataset.sortKey, asc: th.dataset.asc === 'true' } : null };
    }
    function updateURL(state) {
      const params = new URLSearchParams(location.search);
      controls.forEach(c => {
        const key = c.dataset.filterKey, value = state.filters[key];
        if (value && (key === 'q' || value !== 'all')) params.set(key, value); else params.delete(key);
      });
      if (state.sort) { params.set('sort', state.sort.key); params.set('dir', state.sort.asc ? 'asc' : 'desc'); }
      else { params.delete('sort'); params.delete('dir'); }
      const query = params.toString();
      history.replaceState(history.state, '', location.pathname + (query ? '?' + query : ''));
    }
    saveList = function () {
      if (restoring) return;
      const state = view();
      state.scrollTop = window.scrollY;
      state.scrollLeft = wrap.scrollLeft;
      try { sessionStorage.setItem(storageKey, JSON.stringify(state)); } catch (e) {}
    };
    const quick = document.querySelectorAll('.device-scopes button');
    const status = toolbar.querySelector('[data-filter-key="status"]');
    const alerts = toolbar.querySelector('[data-filter-key="alerts"]');
    quick.forEach(button => button.addEventListener('click', () => {
      const key = button.dataset.scope;
      status.value = key === 'alerts' ? 'all' : key;
      alerts.value = key === 'alerts' ? '1' : 'all';
      window.tableFilters.apply('#dev-body');
    }));
    const active = document.getElementById('device-active');
    let lastFilters;
    body.addEventListener('table:filtered', e => {
      const signature = JSON.stringify(controls.map(c=>c.value));
      if (signature !== lastFilters) {
        lastFilters = signature;
        active.replaceChildren();
        for (const control of controls) {
          const search = control.dataset.filterKey === 'q';
          if (!control.value || (!search && control.value === 'all')) continue;
          const chip = document.createElement('button');
          chip.type = 'button';
          const label = search ? 'Поиск «'+control.value+'»' : control.selectedOptions[0].text;
          chip.textContent = label+' ×';
          chip.setAttribute('aria-label','Снять фильтр «'+label+'»');
          chip.onclick = () => {
            control.value = search ? '' : 'all';
            window.tableFilters.apply('#dev-body');
            control.focus();
          };
          active.append(chip);
        }
      }
      const totals = {all:0, online:0, offline:0, alerts:0};
      body.querySelectorAll('tr[data-status]').forEach(row => {
        totals.all++;
        if (row.dataset.status === 'online' || row.dataset.status === 'offline') totals[row.dataset.status]++;
        if (row.dataset.alert === '1') totals.alerts++;
      });
      quick.forEach(button => {
        const key = button.dataset.scope;
        button.querySelector('b').textContent = totals[key];
        button.setAttribute('aria-pressed', alerts.value === '1' ? key === 'alerts' && status.value === 'all' : status.value === key);
      });
      const n = e.detail;
      const count = document.getElementById('dev-count'), text = 'Показано ' + n.shown + ' из ' + n.total;
      if (count.textContent !== text) count.textContent = text;
      document.getElementById('dev-filter-empty').hidden = n.shown > 0 || n.total === 0;
      syncBulk();
      if (!restoring) { updateURL(view()); saveList(); }
    });
    table.addEventListener('table:sorted', () => { if (!restoring) { updateURL(view()); saveList(); } });
    updateList = function () {
      const th = table.querySelector('th[data-asc]');
      if (th) window.tableFilters.sort(th, th.dataset.asc === 'true');
      window.tableFilters.apply('#dev-body');
    };
    window.actions.resetDeviceFilters = function () {
      controls.forEach(c => { c.value = c.dataset.filterKey === 'q' ? '' : 'all'; });
      window.tableFilters.apply('#dev-body');
    };
    initPreview(body);
    initBulk();
    updateList();
    const state = view();
    const sameView = stored && JSON.stringify(stored.filters) === JSON.stringify(state.filters) && JSON.stringify(stored.sort) === JSON.stringify(state.sort);
    updateURL(state);
    requestAnimationFrame(() => {
      if (sameView) {
        const top = Number(stored.scrollTop), left = Number(stored.scrollLeft);
        if (Number.isFinite(top) && top >= 0) window.scrollTo(0, top);
        if (Number.isFinite(left) && left >= 0) wrap.scrollLeft = left;
      }
      restoring = false;
      saveList();
    });
    let scrollTimer;
    function onScroll() { clearTimeout(scrollTimer); scrollTimer = setTimeout(saveList, 120); }
    window.addEventListener('scroll', onScroll, { passive: true });
    wrap.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('pagehide', saveList);
    document.addEventListener('click', e => { if (e.target.closest('a[href]')) saveList(); }, true);
  });

  function initPreview(body) {
    const dialog = document.getElementById('device-preview');
    if (!dialog || !dialog.showModal) return;
    const field = name => document.getElementById('preview-' + name);
    const prev = field('prev'), next = field('next');
    let current, opener;

    function sync() {
      if (!current) return;
      const rows = [...body.querySelectorAll('tr[data-status]')].filter(row => row.style.display !== 'none');
      const index = rows.indexOf(current);
      field('position').textContent = index < 0 ? 'Вне фильтра' : (index + 1) + ' из ' + rows.length;
      prev.disabled = index <= 0;
      next.disabled = !rows[index + 1];
      prev.onclick = () => show(rows[index - 1]);
      next.onclick = () => show(rows[index + 1]);
      field('status').replaceChildren(current.querySelector('[id^="status-"] span').cloneNode(true));
      field('chart').hidden = current.dataset.status !== 'online';
      field('agent').textContent = current.dataset.agent === 'yes' ? 'Зарегистрирован' : 'Не зарегистрирован';
      field('seen').textContent = current.querySelector('[id^="seen-"]').textContent;
      field('alert').hidden = current.dataset.alert !== '1';
    }

    let request;
    async function resources(row) {
      request?.abort();
      request = new AbortController();
      const box = field('resources');
      const note = document.createElement('small');
      note.textContent = 'Загрузка показателей…';
      box.replaceChildren(note);
      try {
        const response = await fetch('/api/devices/'+row.id.slice(4)+'/metrics?hours=24', {signal:request.signal});
        if (!response.ok) throw Error();
        const points = (await response.json()).points || [];
        const point = points.at(-1);
        if (!note.isConnected) return;
        note.textContent = point ? 'Последний замер · '+point.ts : 'За последние сутки нет замеров';
        if (!point) return;
        for (const [key,label,color] of [['cpu','CPU','accent'],['ram','Память','secondary'],['disk','Диск','muted']]) {
          const value = point[key], card = document.createElement('div'), num = document.createElement('b');
          num.textContent = value == null ? '—' : Math.round(value)+'%';
          const track = document.createElement('div');
          track.style.cssText = 'height:5px;padding:0;border:0;overflow:hidden;background:var(--surface-3)';
          const fill = document.createElement('span');
          fill.style.display = 'block';
          fill.style.height = '100%';
          fill.style.background = 'var(--'+(value>=90?'red':value>=85?'amber':color)+')';
          fill.style.width = Math.max(0, Math.min(100, value))+'%';
          track.append(fill);
          card.append(label,num);
          if (points.length > 1) {
            const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
            svg.setAttribute('viewBox','0 0 100 30');
            svg.setAttribute('preserveAspectRatio','none');
            svg.setAttribute('aria-hidden','true');
            const path = document.createElementNS(svg.namespaceURI,'path');
            let line = '', command = 'M';
            points.forEach((p,i)=>{
              if (!Number.isFinite(p[key])) { command='M'; return; }
              line += command+(100*i/(points.length-1))+' '+(29-0.28*Math.max(0,Math.min(100,p[key])));
              command='L';
            });
            path.setAttribute('d',line);
            path.setAttribute('fill','none');
            path.setAttribute('stroke','var(--'+color+')');
            path.setAttribute('stroke-width','1.6');
            svg.append(path);
            card.append(svg);
          }
          card.append(track);
          box.append(card);
        }
      } catch (e) {
        if (e.name !== 'AbortError') note.textContent = 'Показатели недоступны';
      }
    }

    function show(row) {
      if (!row) return;
      if (current) current.classList.remove('previewing');
      current = row;
      current.classList.add('previewing');
      const data = row.querySelector('.device-data').dataset;
      const link = row.querySelector('.dev-link');
      field('host').textContent = link.textContent;
      field('chart').href = '/performance?hours=24&device='+row.id.slice(4);

      dialog.querySelector('.preview-identity use').setAttribute('href',row.querySelector('.device-name use').getAttribute('href'));
      resources(row);
      field('link').href = link.href;
      dialog.querySelectorAll('[data-field]').forEach(el => {
        el.textContent = data[el.dataset.field].trim() || '—';
      });
      field('notes').hidden = !data.notes.trim();
      field('critical').hidden = data.critical !== 'true';
      const ports = row.querySelectorAll('.device-ports .badge');
      field('ports').textContent = ports.length ? '' : '—';
      ports.forEach(port => field('ports').append(port.cloneNode(true), ' '));
      sync();
      if (!dialog.open) dialog.showModal();
      dialog.querySelector('.preview-body').scrollTop = 0;
    }

    body.addEventListener('click', event => {
      const row = event.target.closest('tr[data-status]');
      if (!row || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
      if (event.target.closest('button,input,label,select,textarea') || !window.getSelection().isCollapsed) return;
      event.preventDefault();
      opener = event.target.closest('a') || row.querySelector('.dev-link');
      show(row);
    });
    body.addEventListener('table:filtered', sync);
    dialog.addEventListener('keydown', event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') dialog.close();
    });
    dialog.addEventListener('click', event => {
      if (event.target === dialog && event.clientX < dialog.getBoundingClientRect().left) dialog.close();
    });
    dialog.addEventListener('close', () => {
      request?.abort();
      current.classList.remove('previewing');
      current = null;
      const target = opener.getClientRects().length ? opener : document.querySelector('#device-filters input');
      if (!document.querySelector('#gsearch.on')) target.focus({preventScroll: true});
    });
  }

  // Регистрация действий разметки (диспетчер — в layout.js).
  window.actions = window.actions || {};
  window.actions.scanNetwork = function () { scanNetwork(); };
  window.actions.ping = function (el) { pingDevice(el.dataset.ip, Number(el.dataset.id)); };
  window.actions.ports = function (el) { scanPorts(Number(el.dataset.id), el); };

  // ── Групповые действия ───────────────────────────────────────────────────────
  // Панель показывается, только когда что-то выбрано. Поле значения меняется под
  // выбранное действие: для владельца нужен список, для важности — да/нет,
  // для удаления значение не нужно вовсе.
  let syncBulk = function () {};
  function initBulk() {
    const form = document.getElementById('bulk-form');
    if (!form) return;                       // у наблюдателя панели нет
    const all = document.getElementById('dev-all');
    const action = document.getElementById('bulk-action');
    const fields = {
      text: document.getElementById('bulk-text'),
      employee: document.getElementById('bulk-employee'),
      critical: document.getElementById('bulk-critical'),
    };
    const picks = () => [...document.querySelectorAll('.dev-pick')];
    const chosen = () => picks().filter(c => c.checked);
    const isVisible = c => c.closest('tr').style.display !== 'none';
    let allowSubmit = false, reviewed = '';

    // Отключённое поле не уходит в запрос — так на сервер попадает ровно одно
    // значение, хотя полей с именем value три.
    function showField() {
      const a = action.value;
      const use = a === 'employee' ? 'employee' : a === 'critical' ? 'critical' : a === 'delete' ? null : 'text';
      for (const [k, el] of Object.entries(fields)) {
        const on = k === use;
        el.hidden = !on;
        el.disabled = !on;
      }
    }

    function sync() {
      const n = chosen().length;
      document.getElementById('bulk-n').textContent = n;
      form.hidden = n === 0;
      const hidden = chosen().filter(c => !isVisible(c)).length;
      const warning = document.getElementById('bulk-hidden');
      warning.hidden = hidden === 0;
      warning.textContent = hidden + ' скрыто фильтром';
      if (all) {
        const visible = picks().filter(isVisible);
        all.checked = visible.length > 0 && visible.every(c => c.checked);
        all.indeterminate = visible.some(c => c.checked) && !all.checked;
      }
      // выбранные уезжают в форму скрытыми полями: чекбоксы лежат в таблице
      form.querySelectorAll('input[name="device"]').forEach(el => el.remove());
      for (const c of chosen()) {
        const h = document.createElement('input');
        h.type = 'hidden'; h.name = 'device'; h.value = c.value;
        form.appendChild(h);
      }
    }
    syncBulk = sync;

    function signature() {
      const field = Object.values(fields).find(el => !el.disabled);
      return JSON.stringify([chosen().map(c => c.value).sort(), action.value, field ? field.value : '']);
    }
    function review() {
      sync();
      const selected = chosen();
      if (!selected.length) { toast('Выберите устройства', 'err'); return; }
      const field = Object.values(fields).find(el => !el.disabled);
      const value = field && field.tagName === 'SELECT' ? field.selectedOptions[0].textContent : field ? field.value : '';
      const verb = action.value === 'delete' ? 'Удалить выбранные устройства' : action.selectedOptions[0].textContent + ': ' + (value || '—');
      document.getElementById('bulk-review-action').textContent = verb;
      const hidden = selected.filter(c => !isVisible(c)).length;
      document.getElementById('bulk-review-count').textContent = 'Выбранные устройства: ' + selected.length + (hidden ? '. Скрыто фильтром: ' + hidden + '. Они тоже участвуют в действии.' : '.');
      const list = document.getElementById('bulk-review-list');
      list.replaceChildren();
      selected.forEach(c => {
        const row = c.closest('tr'), item = document.createElement('li');
        const name = document.createElement('strong'), meta = document.createElement('span');
        name.textContent = row.querySelector('.dev-link').textContent;
        meta.textContent = row.querySelector('.device-meta').textContent + (isVisible(c) ? '' : ' · скрыто фильтром');
        item.append(name, meta); list.appendChild(item);
      });
      const button = document.getElementById('bulk-review-apply');
      button.disabled = false;
      button.textContent = action.value === 'delete' ? 'Удалить устройства' : 'Применить';
      button.className = 'btn ' + (action.value === 'delete' ? 'btn-danger' : 'btn-primary');
      reviewed = signature();
      openModal('modal-bulk-review');
    }

    document.addEventListener('change', e => {
      if (e.target.classList && e.target.classList.contains('dev-pick')) sync();
      if (e.target === all) {
        picks().filter(isVisible)
               .forEach(c => { c.checked = all.checked; });
        sync();
      }
      if (e.target === action) showField();
    });

    window.actions = window.actions || {};
    window.actions.bulkClear = function () {
      picks().forEach(c => { c.checked = false; });
      if (all) all.checked = false;
      sync();
    };
    window.actions.bulkReview = review;
    window.actions.bulkConfirm = function (el, e) {
      if (allowSubmit) { allowSubmit = false; saveList(); return; }
      e.preventDefault(); review();
    };
    window.actions.bulkApply = function () {
      if (reviewed !== signature()) { review(); toast('Выбор или действие изменились. Проверьте их ещё раз.', ''); return; }
      if (!form.reportValidity()) return;
      allowSubmit = true;
      document.getElementById('bulk-review-apply').disabled = true;
      form.requestSubmit();
    };

    showField();
    sync();
  }
})();
