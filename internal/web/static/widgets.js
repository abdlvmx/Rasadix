(function () {
  const root = document.getElementById('widgets');
  const controls = document.querySelector('.widget-controls');
  if (!root || !controls) return;
  const blocks = new Map(Array.from(root.querySelectorAll(':scope > [data-widget]'), el => [el.dataset.widget, el]));
  const defaults = [...blocks.keys()];
  if (!defaults.length) return;
  const slots = defaults.map(name => {
    const slot = document.createComment(name);
    blocks.get(name).before(slot);
    return slot;
  });
  const menu = document.getElementById('widget-buttons');
  const picker = document.getElementById('widget-pick');
  const remove = document.getElementById('widget-delete');
  const title = document.getElementById('widget-name');
  const note = document.getElementById('widget-note');
  const filters = document.getElementById('issue-filters');
  const key = 'rd.layouts.' + document.body.dataset.person + '.' + root.dataset.board;
  function read(k) {
    try { return JSON.parse(localStorage.getItem(k)); } catch { return null; }
  }
  const saved = read(key);
  const legacy = root.dataset.board === 'center' && read('rs-siem-widgets-' + controls.dataset.user);
  const layouts = Array.isArray(saved?.layouts) ? saved.layouts.filter(l => typeof l?.name === 'string').slice(0,10) : [];
  let base = saved?.base || legacy || {};
  let current = saved?.current || base;
  function save(message = '') {
    const index = layouts.findIndex(l=>l.name===current.name);
    if (index >= 0) layouts[index] = current;
    else base = current;
    try {
      localStorage.setItem(key, JSON.stringify({current,base,layouts}));
      note.textContent = message;
    } catch { note.textContent = 'Браузер не разрешает сохранение.'; }
  }
  function apply() {
    const target = document.getElementById(location.hash.slice(1))?.closest('[data-widget]');
    current.order.forEach((name,i) => {
      const block = blocks.get(name);
      slots[i].after(block);
      block.hidden = current.hidden.includes(name) && block !== target;
    });
    document.getElementById('layout-summary').textContent =
      (current.name || 'Мой обзор') + ' · ' + (defaults.length-current.hidden.length) + ' из ' + defaults.length;
  }
  function move(i,j) {
    if (i===j) return;
    current.order.splice(j,0,current.order.splice(i,1)[0]);
    draw();
    save();
    menu.children[j].querySelector('input').focus();
  }
  function draw() {
    apply();
    menu.replaceChildren();
    let dragging = -1;
    current.order.forEach((name,i) => {
      const row = document.createElement('div');
      row.draggable = true;
      row.ondragstart = e => { dragging=i; e.dataTransfer.setData('text/plain',name); };
      row.ondragover = e => { if (dragging>=0) { e.preventDefault(); row.classList.add('drop'); } };
      row.ondragleave = () => row.classList.remove('drop');
      row.ondragend = () => { dragging=-1; row.classList.remove('drop'); };
      row.ondrop = e => {
        e.preventDefault();
        row.classList.remove('drop');
        if (dragging>=0) move(dragging,i);
      };
      const label = document.createElement('label');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = !current.hidden.includes(name);
      box.onchange = () => {
        if (!box.checked && current.hidden.length === defaults.length-1) {
          box.checked=true;
          note.textContent='Оставьте хотя бы один блок.';
          return;
        }
        current.hidden = current.hidden.filter(x => x!==name);
        if (!box.checked) current.hidden.push(name);
        apply();
        save();
      };
      label.append(box,name);
      row.append(label);
      for (const step of [-1,1]) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-ghost btn-sm';
        button.textContent = step<0 ? '↑' : '↓';
        button.setAttribute('aria-label',name+(step<0?' выше':' ниже'));
        button.disabled = !current.order[i+step];
        button.onclick = () => move(i,i+step);
        row.append(button);
      }
      menu.append(row);
    });
  }
  function activate(layout) {
    const order = Array.isArray(layout.order) ? layout.order : [];
    const hidden = defaults.filter(x => Array.isArray(layout.hidden) && layout.hidden.includes(x));
    const level = ['critical','warning'].includes(layout.level) ? layout.level : 'all';
    current = {name:typeof layout.name==='string'?layout.name:'', level,
      order:[...new Set([...order,...defaults])].filter(x => blocks.has(x)),
      hidden:hidden.length===defaults.length?[]:hidden};
    picker.replaceChildren(new Option('Мой обзор',''));
    layouts.forEach(l => picker.add(new Option(l.name,l.name)));
    picker.value=current.name;
    remove.disabled=!current.name;
    filters?.querySelector('[data-level="'+level+'"]')?.click();
    draw();
  }
  picker.onchange = () => {
    activate(layouts.find(l => l.name===picker.value) || base);
    save();
  };
  document.getElementById('widget-save').onsubmit = event => {
    event.preventDefault();
    const name=title.value.trim();
    if (!name || layouts.some(l=>l.name.toLowerCase()===name.toLowerCase())) {
      note.textContent='Введите новое название.'; return;
    }
    if (layouts.length>=10) { note.textContent='Можно сохранить до 10 раскладок.'; return; }
    layouts.push({...current,name});
    activate(layouts.at(-1));
    title.value='';
    save('Раскладка сохранена.');
  };
  remove.onclick = () => {
    const i=layouts.findIndex(l=>l.name===current.name);
    if (i<0 || !confirm('Удалить раскладку «'+current.name+'»?')) return;
    layouts.splice(i,1);
    activate(base);
    save('Раскладка удалена.');
  };
  document.getElementById('reset-widgets').onclick = () => { activate({name:current.name}); save(); };
  window.addEventListener('hashchange',apply);
  document.addEventListener('DOMContentLoaded',() => {
    activate(current);
    controls.hidden=false;
    filters?.addEventListener('click',e => {
      const level=e.target.closest('button[data-level]')?.dataset.level;
      if (level) { current.level=level; save(); }
    });
  });
})();
