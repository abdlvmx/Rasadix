// Reuse the links allowed by the server, after search has indexed them.
(function () {
  const sidebar = document.getElementById('navigation');
  const favorites = document.getElementById('nav-favorites');
  const header = document.querySelector('.workspace');
  if (!sidebar || !header || !sidebar.querySelector('.nav-entry')) return;
  const person = document.body.dataset.person;
  const prefix = 'rasadix.navigation.' + person + '.';
  function load(name) {
    try { return localStorage.getItem(prefix + name); } catch { return null; }
  }
  function save(name,value) {
    try { localStorage.setItem(prefix + name,value); } catch { /* session only */ }
  }
  const element = (tag, cls, text = '') => {
    const node = document.createElement(tag);
    node.className = cls;
    node.textContent = text;
    return node;
  };
  const top = [...sidebar.querySelectorAll(':scope > .nav-entry')];
  const rowLink = row => row.querySelector('a');
  const byPath = path => top.find(row => rowLink(row).pathname === path);
  const groups = [];
  function group(id,label,icon,...paths) {
    const section = sidebar.querySelector('[data-section="'+id+'"]');
    const rows = paths.map(byPath).filter(Boolean);
    if (section) rows.push(...section.querySelectorAll('.nav-entry'));
    if (rows.length) groups.push({id,label,icon,rows});
  }
  group('overview','Обзор','dashboard','/dashboard','/reports');
  group('fleet','Инфраструктура','server','/devices');
  group('monitoring','Мониторинг','pulse');
  group('security','SIEM','shield');
  group('service','Сервис','terminal','/tickets','/jobs');
  group('inventory','Учёт','package');
  group('admin','Система','settings');
  const active = sidebar.querySelector('a.active');
  const current = groups.find(g => g.rows.some(row => rowLink(row) === active)) ||
    groups.find(g => g.id === 'admin' && location.pathname.startsWith('/settings')) || groups[0];
  const modules = element('div','module-links');
  const sections = element('div','section-links');
  const title = element('div','nav-caption', current.label);
  const quick = element('div','nav-quick');
  quick.append(element('div','nav-caption','Быстрый доступ'));
  for (const path of ['/tickets','/jobs','/reports']) {
    const row = byPath(path);
    if (!row || current.rows.includes(row)) continue;
    const link = rowLink(row).cloneNode(true);
    link.querySelector('.nav-total')?.remove();
    quick.append(link);
  }
  // Store only known subsection URLs, never a device ID, filter or arbitrary query.
  const settings = header.querySelector('a[href="/settings"]');
  for (const g of groups) {
    const tab = g.tab = element('a','module-link');
    tab.title = g.label;
    tab.setAttribute('aria-label',g.label);
    const icon = document.createElementNS('http://www.w3.org/2000/svg','svg');
    icon.classList.add('ico');
    icon.setAttribute('aria-hidden','true');
    const use = document.createElementNS(icon.namespaceURI,'use');
    use.setAttribute('href','#i-'+g.icon);
    icon.append(use);
    tab.append(icon,element('span','label',g.label));
    if (g === current) tab.setAttribute('aria-current','true');
    else {
      for (const row of g.rows) {
        const count = row.querySelector('.nav-total');
        if (count) tab.append(count);
      }
    }
    modules.append(tab);
    g.urls = g.rows.map(row => rowLink(row).getAttribute('href'));
    if (g.id === 'admin' && settings) g.urls.push('/settings','/settings/directory','/settings?tab=integrations');
    if (g.id === 'inventory' && g.urls.includes('/licenses?view=catalog')) g.urls.push('/licenses');
  }
  function destinations() {
    for (const g of groups) {
      const remembered = load('last.'+g.id);
      g.tab.href = g.urls.includes(remembered) ? remembered : g.urls[0];
    }
  }
  function remember() {
    let path = active?.getAttribute('href');
    if (current.id === 'admin' || current.id === 'inventory') {
      const exact = location.pathname + location.search;
      if (current.urls.includes(exact)) path = exact;
      else if (current.urls.includes(location.pathname)) path = location.pathname;
    }
    if (current.urls.includes(path)) save('last.'+current.id,path);
    destinations();
  }
  remember();
  window.addEventListener('pageshow',remember);
  window.addEventListener('storage',e => {
    if (e.key?.startsWith(prefix+'last.')) destinations();
  });
  const shortLabels = new Map([
    ['/device-groups','Группы'],['/network-changes','Изменения'],['/topology','Связи']
  ]);
  for (const row of current.rows) {
    const link = rowLink(row);
    const short = shortLabels.get(link.pathname);
    if (short) link.append(element('span','short-label',short));
    sections.append(row);
  }
  const strip = element('nav','nav-strip');
  const viewport = element('div','nav-track');
  function arrow(text,label,direction) {
    const b = element('button','nav-arrow',text);
    b.type = 'button';
    b.setAttribute('aria-label',label);
    b.onclick = () => viewport.scrollBy({left: direction * viewport.clientWidth * .75});
    return b;
  }
  const prev = arrow('‹','Прокрутить влево',-1);
  const next = arrow('›','Прокрутить вправо',1);
  strip.append(prev,viewport,next);
  header.querySelector('.crumb').after(strip);
  const size = document.getElementById('nav-size');
  const picker = document.getElementById('navigation-mode');
  const mobile = matchMedia('(max-width:860px)');
  const small = matchMedia('(max-width:1366px)');
  let mode = load('mode') || 'auto';
  const options = [...picker.querySelectorAll('[data-layout]')];
  if (!options.some(b => b.dataset.layout === mode)) mode = 'auto';
  function scrollState() {
    prev.disabled = viewport.scrollLeft <= 1;
    next.disabled = viewport.scrollLeft + viewport.clientWidth >= viewport.scrollWidth - 1;
  }
  function fit() {
    const content = viewport.firstElementChild;
    if (!content || mobile.matches) return;
    strip.classList.toggle('has-overflow',content.offsetWidth > strip.clientWidth + 1);
    const selected = viewport.querySelector('[aria-current]');
    if (selected) {
      const rect = selected.getBoundingClientRect();
      const bounds = viewport.getBoundingClientRect();
      if (rect.left < bounds.left || rect.right > bounds.right)
        viewport.scrollLeft += rect.left - bounds.left - 10;
    }
    scrollState();
  }
  function arrange() {
    const compact = !mobile.matches && (mode === 'compact' || (mode === 'auto' && small.matches));
    document.body.classList.toggle('compact',compact);
    document.body.classList.add('hybrid');
    strip.setAttribute('aria-label',compact ? current.label : 'Модули');
    if (mobile.matches) {
      picker.hidePopover?.();
      sidebar.replaceChildren(modules,title,sections,favorites,quick);
    } else {
      viewport.replaceChildren(compact ? sections : modules);
      if (compact) sidebar.replaceChildren(modules,favorites,quick);
      else sidebar.replaceChildren(title,sections,favorites,quick);
    }
    for (const b of options) b.setAttribute('aria-pressed',String(b.dataset.layout === mode));
    requestAnimationFrame(fit);
  }
  for (const b of options) b.onclick = () => {
    mode = b.dataset.layout;
    save('mode',mode);
    picker.hidePopover();
    arrange();
    size.focus();
  };
  picker.addEventListener('beforetoggle',e => {
    if (e.newState !== 'open') return;
    const r = size.getBoundingClientRect();
    picker.style.left = r.left+'px';
    picker.style.top = (r.bottom+6)+'px';
  });
  viewport.addEventListener('scroll',scrollState,{passive:true});
  const observer = new ResizeObserver(fit);
  for (const target of [strip,modules,sections]) observer.observe(target);
  mobile.addEventListener('change',arrange);
  small.addEventListener('change',arrange);
  arrange();
})();
