// Скрипт целиком в функции: рядом на каждой странице работают layout.js и
// search.js, а общая глобальная область — источник трудноуловимых
// столкновений имён.
(function () {
  const SVGNS = "http://www.w3.org/2000/svg";
  const cv = name => `var(${name})`;
  // i — идентификатор значка в общем спрайте (layout.html), s — радиус узла.
  const TYPE = {
    pc:      { i:'devices', l:'ПК',              s:8 },
    server:  { i:'server',  l:'Сервер',          s:12 },
    phone:   { i:'phone',   l:'Телефон',         s:5 },
    camera:  { i:'camera',  l:'Камера',          s:6 },
    ap:      { i:'antenna', l:'Точка доступа',    s:9 },
    printer: { i:'printer', l:'Принтер',         s:7 },
    network: { i:'switch',  l:'Сеть/коммутатор', s:12 },
    other:   { i:'dot',     l:'Прочее',          s:7 },
  };

  // tico — значок типа для вставки в HTML (подсказка, легенда, список проблем).
  const tico = t => `<svg class="ico ico-sm"><use href="#i-${(TYPE[t]||TYPE.other).i}"/></svg>`;
  const STC = { online: cv('--green'), stale: cv('--amber'), offline: cv('--red'), unknown: cv('--muted') };
  const STL = { online:'онлайн', stale:'давно не отвечал', offline:'оффлайн', unknown:'неизвестно' };
  const SORD = { online:0, stale:1, unknown:2, offline:3 };

  let allNodes = [], allLinks = [];
  const statusOn = new Set(['online','stale','offline','unknown']);
  const typeOn = new Set();
  let groupBy = 'links';

  function el(tag, attrs) { const e = document.createElementNS(SVGNS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; }
  function esc(s){ return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function trunc(s,n){ s=s||''; return s.length>n ? s.slice(0,n-1)+'…' : s; }
  function nodeKey(n){ return (n.hostname+' '+n.ip+' '+n.mac+' '+n.vendor).toLowerCase(); }

  // blockLayout раскладывает узлы блоками по группам: внутри блока — сетка,
  // блоки переносятся по строкам. Раньше был круг, где положение узла не значило
  // ничего, а подписи отключались уже на 40 устройствах.
  const CELL_W = 104, CELL_H = 74, BOX_PAD = 14, BOX_HEAD = 22, BOX_GAP = 18;

  function blockLayout(groups, maxW) {
    const boxes = [];
    let x = 0, y = 0, rowH = 0;
    for (const g of groups) {
      const cols = Math.max(1, Math.min(8, Math.ceil(Math.sqrt(g.nodes.length))));
      const rows = Math.ceil(g.nodes.length / cols);
      const w = BOX_PAD * 2 + cols * CELL_W;
      const h = BOX_PAD * 2 + BOX_HEAD + rows * CELL_H;
      if (x > 0 && x + w > maxW) { x = 0; y += rowH + BOX_GAP; rowH = 0; }
      const pos = g.nodes.map((n, i) => ({
        node: n,
        x: x + BOX_PAD + (i % cols) * CELL_W + CELL_W / 2,
        y: y + BOX_PAD + BOX_HEAD + Math.floor(i / cols) * CELL_H + 22,
      }));
      boxes.push({ title: g.title, x, y, w, h, pos });
      x += w + BOX_GAP;
      rowH = Math.max(rowH, h);
    }
    const width = boxes.length ? Math.max(...boxes.map(b => b.x + b.w)) : 0;
    const height = y + rowH;
    return { boxes, width, height };
  }

  function visibleNodes(){ return allNodes.filter(n => statusOn.has(n.status) && typeOn.has(n.type)); }
  function groupKeyOf(n){ return groupBy==='type' ? (TYPE[n.type]?.l || n.type) : groupBy==='subnet' ? (n.subnet||'—') : ''; }

  // Раскладываем объявленные связи по уровням. Без корней или при
  // большой сети остаётся обычная сетка с теми же рёбрами.
  function topology(nodes, groups, width) {
    const grid = () => blockLayout(groups, Math.max(360, width));
    if (groupBy !== 'links' || nodes.length > 60) return grid();
    const byId = new Map(nodes.map(n => [n.id,n]));
    const child = new Map(), incoming = new Set();
    for (const {from,to} of allLinks) {
      if (!byId.has(from) || !byId.has(to)) continue;
      if (!child.has(from)) child.set(from, []);
      child.get(from).push(byId.get(to));
      incoming.add(to);
    }
    const roots = nodes.filter(n => child.has(n.id) && !incoming.has(n.id));
    if (!roots.length) return grid();
    const levels = [roots], seen = new Set(roots.map(n=>n.id));
    for (const level of levels) {
      const next = [];
      for (const n of level) for (const item of child.get(n.id) || []) {
        if (!seen.has(item.id)) { seen.add(item.id); next.push(item); }
      }
      if (next.length) levels.push(next);
    }
    const extra = nodes.filter(n => !seen.has(n.id));
    if (extra.length) levels.push(extra);
    const rows = Math.max(...levels.map(l=>l.length));
    if (rows>8 || levels.length>7) return grid();
    const w = Math.max(420,levels.length*106), h = Math.max(250,rows*72);
    const pos = levels.flatMap((level,i)=>level.map((node,j)=>({
      node, x:55+i*(w-110)/(levels.length-1), y:(j+.5)*h/level.length-6
    })));
    return {boxes:[{pos}], width:w, height:h};
  }

  function summary() {
    const count = status => allNodes.filter(n=>n.status===status).length;
    const total = allNodes.length;
    const stats = [['Всего устройств', total],['В сети',count('online')],['Вне сети',count('offline')],
      ['Нет свежих данных',count('stale')+count('unknown')]];
    document.getElementById('map-stats').innerHTML = stats.map(([label,value])=>
      `<div class="map-kpi">${label}<b>${value}</b></div>`).join('');
    const pct = total ? Math.round(100*allNodes.filter(n=>n.agent).length/total) : 0;
    document.querySelector('.map-ring').style.setProperty('--pct',pct+'%');
    document.getElementById('map-percent').textContent = total ? pct+'%' : '—';
    const cpu = allNodes.filter(n=>n.status==='online' && Number.isFinite(n.cpu)).sort((a,b)=>b.cpu-a.cpu);
    document.querySelector('.map-load').innerHTML = cpu.slice(0,4).map(n=>
      `<a href="/devices/${n.id}"><span>${esc(n.hostname||n.ip)}</span><i style="--pct:${Math.round(n.cpu)}%"></i>${Math.round(n.cpu)}%</a>`
    ).join('') || 'Нет данных';
    const recent = allNodes.filter(n=>n.seen_raw).sort((a,b)=>b.seen_raw.localeCompare(a.seen_raw));
    document.getElementById('map-recent').innerHTML = recent.slice(0,6).map(n=>
      `<a class="map-kpi" href="/devices/${n.id}"><b>${esc(n.hostname||n.ip)}</b><time>${esc(n.last_seen)}</time></a>`
    ).join('') || 'Нет данных';
  }

  function render() {
    const svg = document.getElementById('netmap');
    const empty = document.getElementById('map-empty');
    const tip = document.getElementById('map-tip');
    const nodes = visibleNodes();

    document.getElementById('map-count').textContent = nodes.length+' из '+allNodes.length;
    tip.style.display='none';
    svg.innerHTML = '';
    if (!nodes.length) { empty.textContent=allNodes.length?'Нет устройств по выбранным фильтрам':'Нет устройств'; empty.style.display='block'; svg.style.display='none'; applySearch(); return; }
    empty.style.display='none'; svg.style.display='block';

    // группируем и сортируем: проблемные вперёд, чтобы взгляд цеплялся за них
    const byKey = new Map();
    nodes.forEach(n => {
      const k = groupKeyOf(n) || 'Все устройства';
      if (!byKey.has(k)) byKey.set(k, []);
      byKey.get(k).push(n);
    });
    const groups = [...byKey.entries()].sort((a,b)=> a[0]<b[0]?-1:1).map(([title, list]) => ({
      title,
      nodes: list.sort((a,b)=> (SORD[a.status]??2)-(SORD[b.status]??2) ||
                               (a.hostname||a.ip||'').localeCompare(b.hostname||b.ip||'')),
    }));

    const wrapW = svg.closest('.map-wrap').clientWidth - 24;
    const { boxes, width, height } = topology(nodes, groups, wrapW);
    svg.style.maxHeight = boxes.length===1 && !boxes[0].title ? "365px" : "";
    svg.style.minWidth = Math.min(width, Math.max(320,width*.78))+'px';
    svg.style.maxWidth = Math.max(380,width*1.35)+'px';
    svg.style.margin = 'auto';
    const M = 12;
    svg.setAttribute('viewBox', `${-M} ${-M} ${width + M*2} ${height + M*2}`);

    // рамки групп
    const gBoxes = el('g', {});
    boxes.forEach(b => {
      if (!b.title) return;
      gBoxes.appendChild(el('rect', {class:'gbox', x:b.x, y:b.y, width:b.w, height:b.h, rx:6}));
      const t = el('text', {class:'gtitle', x:b.x + BOX_PAD, y:b.y + 15});
      t.textContent = b.title + ' · ' + b.pos.length;
      gBoxes.appendChild(t);
    });
    svg.appendChild(gBoxes);

    // рёбра — только объявленные связи, у которых видны оба конца
    const at = new Map();
    boxes.forEach(b => b.pos.forEach(p => at.set(p.node.id, p)));
    const gEdges = el('g', {});
    allLinks.forEach(l => {
      const a = at.get(l.from), b = at.get(l.to);
      if (!a || !b) return;
      const mid = (a.x+b.x)/2;
      const ln = el('path', {class:'edge', fill:'none',
        d:`M${a.x} ${a.y} C${mid} ${a.y} ${mid} ${b.y} ${b.x} ${b.y}`});
      if (a.node.status==='online' && b.node.status==='online') ln.classList.add('live');
      ln.dataset.a = l.from; ln.dataset.b = l.to;
      gEdges.appendChild(ln);
    });
    svg.appendChild(gEdges);

    // узлы
    boxes.forEach(b => b.pos.forEach(p => {
      const n = p.node, t = TYPE[n.type] || TYPE.other;
      const g = el('g', {});
      const color = STC[n.status] || STC.unknown;
      const c = el('rect', {class:'node', x:p.x-16,y:p.y-16,width:32,height:32,rx:7,
        tabindex:0,role:'link','aria-label':(n.hostname||n.ip)+' · '+STL[n.status],
        fill:`color-mix(in srgb,${color} 12%,var(--surface))`,stroke:color,'stroke-width':n.critical?2:1});
      c.addEventListener('keydown', e=>{ if(e.key==='Enter') c.dispatchEvent(new Event('click')); });
      c.dataset.key = nodeKey(n);
      g.appendChild(c);
      const ic = el('use', {href:'#i-'+t.i, stroke:color,x:p.x-9, y:p.y-9, width:18, height:18, class:'ntype'});
      g.appendChild(ic);
      const lt = el('text', {class:'nlabel', x:p.x, y:p.y+30, 'text-anchor':'middle'});
      lt.textContent = trunc(n.hostname || n.ip, 13);
      g.appendChild(lt);
      c.addEventListener('mouseenter', ()=>{ highlightLinks(n.id); showTip(n); });
      c.addEventListener('mousemove', e=>moveTip(e));
      c.addEventListener('mouseleave', ()=>{ highlightLinks(null); tip.style.display='none'; });
      c.addEventListener('click', ()=>{ if (n.id) location.href = '/devices/' + n.id; });
      svg.appendChild(g);
    }));

    applySearch();
  }

  // highlightLinks выделяет рёбра, которыми узел связан с другими.
  function highlightLinks(id){
    document.querySelectorAll('#netmap .edge').forEach(e=>{
      e.classList.toggle('hot', id != null && (e.dataset.a == id || e.dataset.b == id));
    });
  }

  // linkInfo — строки подсказки о связях узла: вверх (куда подключён) и вниз.
  function linkInfo(n){
    const byId = new Map(allNodes.map(x=>[x.id, x]));
    const name = id => { const x = byId.get(id); return x ? esc(x.hostname || x.ip || '—') : '—'; };
    const out = [];
    allLinks.filter(l=>l.to===n.id).forEach(l=>{
      out.push('подключено к ' + name(l.from) + (l.port ? ', порт ' + esc(l.port) : ''));
    });
    const kids = allLinks.filter(l=>l.from===n.id);
    if (kids.length) out.push('к нему подключено: ' + kids.length);
    return out.length ? '<br>' + out.join('<br>') : '';
  }

  function showTip(n){
    const tip = document.getElementById('map-tip');
    const t = TYPE[n.type] || TYPE.other;
    tip.innerHTML =
      `<b>${tico(n.type)} ${esc(n.hostname||'—')}</b>${n.critical?' ★':''}<br>${esc(n.ip||'IP —')}` +
      (n.mac?`<br>MAC: ${esc(n.mac)}`:'') + (n.vendor?`<br>${esc(n.vendor)}`:'') +
      `<br>тип: ${t.l}` + linkInfo(n) +
      `<br>статус: <span class="st" style="background:color-mix(in srgb,${STC[n.status]} 14%,transparent);color:${STC[n.status]}">${STL[n.status]}</span>` +
      (n.last_seen?`<br>онлайн: ${esc(n.last_seen)}`:'');
    tip.style.display='block';
  }
  function moveTip(e){
    const tip = document.getElementById('map-tip');
    const wrap = document.getElementById('netmap').closest('.map-wrap').getBoundingClientRect();
    const panel = tip.parentElement;
    tip.style.left = panel.scrollLeft + Math.max(0, Math.min(e.clientX-wrap.left+14, panel.clientWidth-tip.offsetWidth))+'px';
    tip.style.top = panel.scrollTop + Math.max(0, Math.min(e.clientY-wrap.top+14, panel.clientHeight-tip.offsetHeight))+'px';
  }

  function applySearch(){
    const q = (document.getElementById('map-search').value||'').trim().toLowerCase();
    document.querySelectorAll('#netmap .node').forEach(c=>{
      const match = !q || (c.dataset.key||'').includes(q);
      // гасим весь узел целиком: кружок, значок типа и подпись
      c.parentNode.style.opacity = match ? 1 : 0.12;
    });
  }

  function buildChips(){
    const box = document.getElementById('map-filters');
    box.innerHTML = '';
    // статусы
    ['online','stale','offline','unknown'].forEach(s=>{
      const cnt = allNodes.filter(n=>n.status===s).length; if(!cnt) return;
      const b = document.createElement('button'); b.className='on';
      b.innerHTML = `<span class="cdot" style="background:${STC[s]}"></span>${STL[s]} ${cnt}`;
      b.onclick = ()=>{ b.classList.toggle('on'); b.classList.contains('on')?statusOn.add(s):statusOn.delete(s); render(); };
      box.appendChild(b);
    });
    // типы (только присутствующие)
    const present = [...new Set(allNodes.map(n=>n.type))];
    ['pc','server','phone','camera','ap','printer','network','other'].filter(t=>present.includes(t)).forEach(t=>{
      typeOn.add(t);
      const cnt = allNodes.filter(n=>n.type===t).length;
      const b = document.createElement('button'); b.className='on';
      b.innerHTML = `${tico(t)} ${TYPE[t].l} ${cnt}`;
      b.onclick = ()=>{ b.classList.toggle('on'); b.classList.contains('on')?typeOn.add(t):typeOn.delete(t); render(); };
      box.appendChild(b);
    });
  }

  function buildPanel(){
    const list = document.getElementById('pp-list');
    const probs = allNodes.filter(n => n.status==='offline' || n.status==='stale' || (n.critical && n.status!=='online'))
      .sort((a,b)=>{
        const w = n => (n.critical?0:2) + (n.status==='offline'?0:1);
        return w(a)-w(b);
      });
    document.getElementById('pp-count').textContent = probs.length;
    if (!probs.length){ list.innerHTML = '<div class="pp-empty">Проблемных устройств нет</div>'; return; }
    list.innerHTML = '';
    probs.forEach(n=>{
      const t = TYPE[n.type] || TYPE.other;
      const d = document.createElement('div'); d.className='pp-item';
      d.innerHTML = `<div class="nm"><span class="cdot" style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${STC[n.status]}"></span>${tico(n.type)} ${esc(n.hostname||n.ip||'—')}${n.critical?' ★':''}</div>`+
        `<div class="meta">${esc(n.ip||'')} · ${STL[n.status]}${n.last_seen?' · '+esc(n.last_seen):''}</div>`;
      d.onclick = ()=>{ document.getElementById('map-search').value = n.hostname || n.ip || ''; applySearch(); };
      list.appendChild(d);
    });
  }

  async function load(){
    let data;
    try {
      const res = await fetch('/api/network-map');
      if(!res.ok) throw Error();
      data = await res.json();
    } catch {
      const error = document.getElementById('map-empty');
      error.textContent = 'Не удалось загрузить карту. Обновите страницу.';
      error.style.display = 'block';
      return;
    }
    allNodes = data.nodes || []; allLinks = data.links || [];
    summary(); buildChips(); buildPanel(); render();
  }
  document.getElementById('map-search').addEventListener('input', applySearch);
  document.getElementById('map-group').addEventListener('change', e=>{ groupBy = e.target.value; render(); });
  load();
})();
