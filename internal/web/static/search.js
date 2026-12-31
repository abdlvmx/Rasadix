// Глобальный поиск: Ctrl+K с любой страницы.
//
// Скрипт вынесен из разметки, потому что политика безопасности запрещает
// исполняемый код внутри страницы (script-src 'self' без unsafe-inline).

// Всё внутри функции. Объявления в блоке `if` всплывают в глобальную
// область (правила веб-совместимости), и функция render отсюда перекрывала
// одноимённую функцию карты сети — карта переставала рисоваться. Заодно
// перестают течь наружу open и close, затенявшие window.open.
(function () {
  const box = document.getElementById('gsearch');
  if (box) {
    const input = document.getElementById('gsearch-input');
    const list = document.getElementById('gsearch-results');
    const hint = document.getElementById('gsearch-hint');
    let items = [];   // плоский список ссылок для навигации стрелками
    let active = -1;
    let pending;
    let seq = 0;      // номер запроса: ответы могут прийти не в том порядке

    const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g,
      c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

    const key = 'rd.shortcuts.' + document.body.dataset.person;
    const nav = new Map(Array.from(document.querySelectorAll('#navigation a[title],.workspace a[href="/settings"]'), a =>
      [a.getAttribute('href'), {keywords:a.title,label:a.querySelector('.label')?.textContent.trim() || a.title, href:a.getAttribute('href'), section:true}]));
    const actions = new Map(Array.from(document.getElementById('gs-actions').content.querySelectorAll('a'), a =>
      [a.getAttribute('href'), {label:a.textContent,href:a.getAttribute('href'),section:true}]));
    function link(parent,href,label) {
      if (nav.has(parent)) actions.set(href,{href,label,section:true});
    }
    link('/devices','/devices?agent=no','Найти устройства без агента');
    link('/devices','/devices?alerts=1','Проверить предупреждения');
    link('/dashboard','/dashboard#issues','Открыть список проблем');
    link('/events/cases','/events/cases?filter=open','Открыть активные расследования');
    const tabs = box.querySelectorAll('[data-scope]');
    const categories = {devices:'Устройства',tickets:'Заявки',incidents:'Инциденты'};
    const icons = {'Устройства':'devices','Заявки':'ticket','Инциденты':'shield'};
    let scope = 'all';
    function selectScope(value) {
      scope=value;
      tabs.forEach(b => b.setAttribute('aria-pressed',String(b.dataset.scope===scope)));
      input.placeholder = categories[scope] ? categories[scope]+' · минимум 2 символа' : scope==='actions' ? 'Найти действие…' : scope==='pins' ? 'Избранное и недавние…' : 'Раздел, устройство, IP, заявка…';
    }
    tabs.forEach(b => b.onclick = () => {
      selectScope(b.dataset.scope);
      input.dispatchEvent(new Event('input'));
      input.focus();
    });
    const parse = (storage, name) => {
      try { const a=JSON.parse(window[storage].getItem(name)); return Array.isArray(a) ? a : []; } catch { return []; }
    };
    const persist = (storage,name,values) => {
      try { window[storage].setItem(name,JSON.stringify(values)); } catch { window.toast('Браузер не разрешает сохранение', 'err'); }
    };
    const resolve = href => {
      if (nav.has(href)) return nav.get(href);
      if (actions.has(href)) return actions.get(href);
      if (typeof href !== 'string') return;
      const pc = href.match(/^\/devices\/(\d+)$/);
      if (pc && nav.has('/devices')) return {label:'Устройство №'+pc[1],href};
      const incident = href.match(/^\/events\/cases\?id=(\d+)$/);
      if (incident && nav.has('/events/cases')) return {label:'INC-'+incident[1],sub:'Инцидент',href};
    };
    let pins = parse('localStorage',key).filter(x=>nav.has(x) || actions.has(x));
    const selected = document.querySelector('#navigation a.active,.workspace a[href="/settings"][aria-current=page]');
    const caseID = document.querySelector('.case-head b')?.textContent.match(/^INC-(\d+)$/)?.[1];
    const current = caseID ? '/events/cases?id='+caseID : /^\/devices\/\d+$/.test(location.pathname) ?
      location.pathname : selected?.getAttribute('href');
    const favorites = document.getElementById('nav-favorites');
    const entries = new Map();
    function togglePin(href) {
      pins = pins.includes(href) ? pins.filter(p => p !== href) : [href, ...pins];
      persist('localStorage',key,pins);
      drawFavorites();
    }
    function pinButton(item, saved) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'nav-pin';
      button.onclick = () => {
        togglePin(item.href);
        if (!button.isConnected) {
          const original = entries.get(item.href)?.button;
          (original?.getClientRects().length ? original : document.getElementById('pins-open')).focus();
        }
      };
      setPin(button,item,saved);
      return button;
    }
    function setPin(button,item,saved) {
      button.textContent = saved ? '★' : '☆';
      button.title = (saved ? 'Убрать из избранного · ' : 'В избранное · ') + item.label;
      button.setAttribute('aria-label',button.title);
      button.setAttribute('aria-pressed',String(saved));
    }
    for (const link of document.querySelectorAll('#navigation a[title]')) {
      const href = link.getAttribute('href');
      const row = document.createElement('div');
      row.className = 'nav-entry';
      const button = pinButton(nav.get(href),pins.includes(href));
      entries.set(href,{link,button});
      link.replaceWith(row);
      row.append(link,button);
    }
    function drawFavorites() {
      for (const [href,entry] of entries) setPin(entry.button,nav.get(href),pins.includes(href));
      const shortcuts = pins;
      favorites.hidden = !shortcuts.length;
      favorites.replaceChildren();
      if (!shortcuts.length) return;
      const title = document.createElement('div');
      title.className = 'nav-caption';
      title.textContent = 'Избранное';
      favorites.append(title);
      for (const href of shortcuts) {
        const item = resolve(href);
        const row = document.createElement('div');
        row.className = 'nav-entry';
        const link = document.createElement('a');
        link.href = href;
        link.title = item.label;
        link.setAttribute('aria-label',item.label);
        const icon = entries.get(href)?.link.querySelector('svg') || document.querySelector('#pins-open svg');
        const label = document.createElement('span');
        label.className = 'label';
        label.textContent = item.label;
        link.append(icon.cloneNode(true),label);
        row.append(link,pinButton(item,true));
        favorites.append(row);
      }
    }
    drawFavorites();
    let recent = parse('sessionStorage',key).filter(x=>resolve(x) && x!==current);
    if (resolve(current)) persist('sessionStorage',key,[current,...recent].slice(0,7));
    let previous;
    const opener = document.getElementById('gsearch-open');
    const shortcut = opener.querySelector('kbd');
    if (/Mac|iPhone|iPad/.test(navigator.platform)) shortcut.textContent = '⌘ K';
    document.getElementById('pins-open').addEventListener('click',()=>open(true));
    function open(onlyPins=false) {
      // Поиск не должен перекрывать форму с собственным порядком фокуса.
      if (document.querySelector('.modal-overlay.open,dialog[open]')) return;
      previous = document.activeElement;
      selectScope(onlyPins===true?'pins':'all');
      box.classList.add('on');
      input.value = '';
      list.innerHTML = '';
      items = []; active = -1;
      render([]);
      input.focus();
    }

    function close() {
      pending?.abort();
      clearTimeout(timer);
      seq++;
      box.classList.remove('on');
      previous?.focus();
    }

    function highlight(n) {
      items.forEach((el, i) => el.classList.toggle('on', i === n));
      if (n >= 0 && items[n]) items[n].scrollIntoView({ block: 'nearest' });
      active = n;
    }

    function render(groups) {
      const q = input.value.trim().toLocaleLowerCase();
      const match = it => it && (it.label+' '+(it.keywords || '')).toLocaleLowerCase().includes(q);
      const links = [...nav.values()].filter(it=>match(it) && !pins.includes(it.href));
      const first = [];
      const add = (title, items) => { if(items.length) first.push({title,items}); };
      if (scope!=='actions') add('Избранное', pins.map(resolve).filter(match));
      if (scope!=='pins') add('Быстрые действия',[...actions.values()].filter(it =>
        match(it) && (scope==='actions' || !pins.includes(it.href))));
      if (scope==='pins' || (!q && scope==='all')) {
        add('Недавние',recent.filter(x=>!pins.includes(x)).map(resolve).filter(match).slice(0,5));
      }
      if (scope==='all') add(q ? 'Разделы' : 'Все разделы', links.filter(it=>q || !recent.includes(it.href)));
      groups = categories[scope] ? groups.filter(g=>g.title===categories[scope]) : first.concat(groups);
      list.innerHTML = '';
      items = []; active = -1;
      if (!groups.length) {
        hint.textContent = scope==='pins' && !q ? 'Отметьте звёздочкой раздел или действие во вкладке «Всё».' : 'Ничего не найдено';
        return;
      }
      hint.textContent = !q && !pins.length ? '★ — добавить в избранное · ↑↓ — выбор · Enter — открыть' : '↑↓ — выбор · Enter — открыть · Esc — закрыть';
      for (const g of groups) {
        const h = document.createElement('div');
        h.className = 'gs-group';
        h.textContent = g.title+' · '+g.items.length;
        list.appendChild(h);
        for (const it of g.items) {
          const a = document.createElement('a');
          a.className = 'gs-item';
          a.href = it.href;
          a.innerHTML = `<span class="gs-label">${esc(it.label)}</span>` +
            (it.sub ? `<span class="gs-sub">${esc(it.sub)}</span>` : '');
          if (icons[g.title]) {
            a.classList.add('gs-object');
            a.insertAdjacentHTML('afterbegin','<svg aria-hidden="true" class="ico"><use href="#i-'+icons[g.title]+'"/></svg>');
          }
          const row = document.createElement('div');
          row.className='gs-row';
          row.append(a);
          if(it.section){
            const star=document.createElement('button'), saved=pins.includes(it.href);
            star.type='button'; star.className='gs-pin';star.textContent=saved?'★':'☆';
            star.setAttribute('aria-pressed',String(saved));
            star.title=(saved?'Убрать из избранного · ':'В избранное · ')+it.label;
            star.setAttribute('aria-label',star.title);
            star.onclick=()=>{
              togglePin(it.href);
              render([]);
              input.focus();
              if(q.length>=2) input.dispatchEvent(new Event('input'));
            };
            row.append(star);
          }
          list.append(row);
          items.push(a);
        }
      }
      highlight(0);
    }

    let timer = null;
    input.addEventListener('input', () => {
      pending?.abort();
      clearTimeout(timer);
      seq++;
      const q = input.value.trim();
      // Show matching commands synchronously so Enter cannot open an old result.
      render([]);
      if (scope!=='all' && !categories[scope]) return;
      if (q.length < 2) {
        if(categories[scope]) hint.textContent='Введите хотя бы два символа';
        return;
      }
      if (!items.length) hint.textContent = 'Идёт поиск…';
      // ждём паузу в наборе: иначе на каждую букву уходит запрос
      timer = setTimeout(async () => {
        const mine = ++seq;
        try {
          pending = new AbortController();
          const res = await fetch('/api/search?q=' + encodeURIComponent(q), {signal:pending.signal});
          if (!res.ok) throw new Error(res.status);
          const data = await res.json();
          if (mine !== seq) return; // пришёл ответ на устаревший запрос
          render(data.groups || []);
        } catch (e) {
          if (mine === seq) hint.textContent = 'Поиск недоступен';
        }
      }, 180);
    });

    document.addEventListener('keydown', e => {
      // Ctrl+K (Cmd+K на Mac) — открыть; браузерный поиск по строке не трогаем
      if ((e.ctrlKey || e.metaKey) && (e.code === 'KeyK' || e.key.toLowerCase() === 'k')) {
        e.preventDefault();
        box.classList.contains('on') ? close() : open();
        return;
      }
      if (!box.classList.contains('on')) return;
      if (e.key === 'Escape') { e.preventDefault(); close(); return; }
      if (e.key === 'Tab') {
        const last=list.querySelector('.gs-row:last-child')?.lastElementChild || tabs[tabs.length-1];
        if(e.shiftKey && e.target===input){e.preventDefault();last.focus();}
        else if(!e.shiftKey && e.target===last){e.preventDefault();input.focus();}
      }
      if(e.target!==input) return;
      if (e.key === 'ArrowDown' && items.length) {
        e.preventDefault(); highlight((active + 1) % items.length);
      } else if (e.key === 'ArrowUp' && items.length) {
        e.preventDefault(); highlight((active - 1 + items.length) % items.length);
      } else if (e.key === 'Enter' && active >= 0) {
        e.preventDefault(); items[active].click();
      }
    });

    // клик мимо окна закрывает поиск
    box.addEventListener('click', e => { if (e.target === box) close(); });

    document.querySelectorAll('#gsearch-open,.nav-search').forEach(button => button.addEventListener('click', open));
  }
})();
