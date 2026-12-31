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
  const statusGlyph = {
    online:'M-2.6 0 L-0.7 2 L2.8 -2',
    offline:'M-2 -2 L2 2 M2 -2 L-2 2',
    stale:'M0 -3 V0 L2 1',
    unknown:'M-2 0 H2'
  };
  const SORD = { online:0, stale:1, unknown:2, offline:3 };

  let allNodes = [], allLinks = [];
  const workspace = document.getElementById('map-workspace');
  const stage = workspace.querySelector('.map-stage');
  const svg = document.getElementById('netmap');
  const mini = document.getElementById('map-mini');
  const miniGraph = document.getElementById('mini-graph');
  const frame = document.getElementById('mini-frame');
  const expand = document.getElementById('map-expand');
  const ports = document.getElementById('map-ports');
  const route = document.getElementById('map-route');
  const neighbors = document.getElementById('map-neighbors');
  const zoomButtons = workspace.querySelectorAll('[data-zoom]');
  let zoom = 100;
  let visibleEdges = [], positions = new Map();

  function setExpanded(on) {
    workspace.classList.toggle('expanded',on);
    expand.setAttribute('aria-pressed',String(on));
    expand.title = on ? 'Выйти из полноэкранного режима' : 'На весь экран';
    expand.setAttribute('aria-label',expand.title);
    expand.querySelector('path').setAttribute('d',on ?
      'M9 3v6H3m18 0h-6V3m0 18v-6h6M3 15h6v6' : 'M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6');
  }
  expand.onclick = async () => {
    if (document.fullscreenElement === workspace) return document.exitFullscreen();
    if (workspace.classList.contains('expanded')) return setExpanded(false);
    // Встроенные браузеры могут запрещать Fullscreen API.
    if (document.fullscreenEnabled && workspace.requestFullscreen) {
      try { await workspace.requestFullscreen(); return; } catch {}
    }
    setExpanded(true);
  };
  document.addEventListener('fullscreenchange',()=>setExpanded(document.fullscreenElement===workspace));
  ports.onclick = ()=>{
    ports.setAttribute('aria-pressed',String(!svg.classList.toggle('hide-ports')));
  };

  function updateFrame(){
    if (mini.hidden || !svg.clientWidth || !svg.clientHeight) return;
    const rect = svg.getBoundingClientRect(), viewport = stage.getBoundingClientRect();
    const box = svg.viewBox.baseVal;
    const x = Math.max(0,viewport.left-rect.left), y = Math.max(0,viewport.top-rect.top);
    frame.setAttribute('x',box.x+x*box.width/rect.width);
    frame.setAttribute('y',box.y+y*box.height/rect.height);
    frame.setAttribute('width',Math.min(1,stage.clientWidth/rect.width)*box.width);
    frame.setAttribute('height',Math.min(1,stage.clientHeight/rect.height)*box.height);
  }
  function panMini(e){
    const p = new DOMPoint(e.clientX,e.clientY).matrixTransform(mini.getScreenCTM().inverse());
    const box = svg.viewBox.baseVal;
    stage.scrollLeft = (p.x-box.x)*svg.clientWidth/box.width-stage.clientWidth/2;
    stage.scrollTop = (p.y-box.y)*svg.clientHeight/box.height-stage.clientHeight/2;
  }
  mini.onpointerdown = e=>{
    mini.setPointerCapture(e.pointerId);
    panMini(e);
  };
  mini.onpointermove = e=>{ if(mini.hasPointerCapture(e.pointerId)) panMini(e); };
  mini.onkeydown = e=>{
    const delta = {ArrowLeft:[-80,0],ArrowRight:[80,0],ArrowUp:[0,-80],ArrowDown:[0,80]}[e.key];
    if(delta){ e.preventDefault(); stage.scrollBy(...delta); }
  };
  stage.addEventListener('scroll',updateFrame,{passive:true});

  function scaleMap(reset=false){
    const box = svg.viewBox.baseVal;
    if (!box.width || mini.hidden) return;
    const cx = (stage.scrollLeft+stage.clientWidth/2)/(stage.scrollWidth || 1);
    const cy = (stage.scrollTop+stage.clientHeight/2)/(stage.scrollHeight || 1);
    const fit = Math.min(stage.clientWidth/box.width,stage.clientHeight/box.height);
    const factor = Math.min(1.7,Math.max(.82,fit))*zoom/100;
    svg.style.width=box.width*factor+'px';
    svg.style.height=box.height*factor+'px';
    stage.scrollLeft=reset ? 0 : cx*stage.scrollWidth-stage.clientWidth/2;
    stage.scrollTop=reset ? 0 : cy*stage.scrollHeight-stage.clientHeight/2;
    zoomButtons.forEach(b=>{
      const delta=Number(b.dataset.zoom);
      if(!delta)b.textContent=zoom+'%';
      b.disabled=(delta<0&&zoom<=50)||(delta>0&&zoom>=250);
    });
    updateFrame();
  }
  new ResizeObserver(()=>scaleMap()).observe(stage);
  zoomButtons.forEach(b=>b.addEventListener('click',()=>{
    const delta=Number(b.dataset.zoom);
    zoom=delta ? zoom+delta*25 : 100;
    scaleMap(!delta);
  }));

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

  const risk = document.getElementById('map-signals');
  if (risk) risk.onchange=()=>{ render(); };
  function visibleNodes(){ return allNodes.filter(n => statusOn.has(n.status) && typeOn.has(n.type) && (!risk?.value || n.signals?.[risk.value]>0)); }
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
    const w = Math.max(480,110+(levels.length-1)*178), h = Math.max(250,rows*76);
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

  const panel = document.getElementById('map-detail');
  const closeButton = document.getElementById('map-close');
  let selected = null, opener;
  function markSelection(){
    document.querySelectorAll('[data-map-id]').forEach(item=>{
      item.setAttribute('aria-pressed',String(Number(item.dataset.mapId)===selected));
    });
    showRoute();
  }
  function selectDevice(n, source){
    document.getElementById('map-tip').style.display='none';
    opener = source;
    selected = n.id;
    const type = TYPE[n.type] || TYPE.other;
    const cpu = Number.isFinite(n.cpu) ? Math.round(n.cpu)+'%' : '—';
    const rows = [['IP', n.ip],['MAC',n.mac],['Вендор',n.vendor],['Последняя связь',n.last_seen],
      ['Агент',n.agent?'Есть':'Нет'],[n.status==='online'?'CPU':'CPU при последней связи',cpu]];
    document.getElementById('map-name').innerHTML = tico(n.type)+esc(n.hostname||n.ip||type.l);
    document.getElementById('map-info').innerHTML =
      '<span class="map-state" style="color:'+STC[n.status]+'">'+STL[n.status]+'</span> · '+type.l+
      (n.critical?' · ★ Критичное':'')+
      '<dl>'+rows.map(([k,v])=>'<div><dt>'+k+'</dt><dd>'+esc(v||'—')+'</dd></div>').join('')+'</dl>';
    if(n.signals){
      const [opened,urgent,patches]=n.signals;
      const link=document.createElement('a');
      link.href='/events/operations?view=asset&device='+n.id;
      link.textContent='Инциденты: '+opened+' · высокий риск: '+urgent+' · совпадения CVE: '+patches+' →';
      document.getElementById('map-info').append(link);
    }
    document.getElementById('map-full').href='/devices/'+n.id;
    document.getElementById('map-cpu').hidden=true;
    panel.hidden=false;
    markSelection();
    const match=positions.get(n.id);
    if(match) match.button.scrollIntoView({block:'nearest',inline:'nearest'});
    panel.scrollTop=0;
    closeButton.focus({preventScroll:true});
    panel.scrollIntoView({block:'nearest'});
  }
  function closeDevice(){
    selected=null;
    panel.hidden=true;
    document.getElementById('map-cpu').hidden=false;
    markSelection();
    if(opener?.isConnected) opener.focus({preventScroll:true});
  }
  closeButton.onclick=closeDevice;
  document.addEventListener('keydown',e=>{
    if (e.key!=='Escape') return;
    if (workspace.classList.contains('expanded')) {
      if (!document.fullscreenElement) setExpanded(false);
    } else if (!panel.hidden) closeDevice();
  });

  function render() {
    const empty = document.getElementById('map-empty');
    const tip = document.getElementById('map-tip');
    const nodes = visibleNodes();

    document.getElementById('map-count').textContent = nodes.length+' из '+allNodes.length;
    tip.style.display='none';
    svg.replaceChildren();
    miniGraph.replaceChildren();
    visibleEdges=[];
    positions=new Map();
    mini.hidden=!nodes.length;
    ports.disabled=!nodes.length;
    route.hidden=!nodes.length;
    if(selected!==null && !nodes.some(n=>n.id===selected)) closeDevice();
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

    const wrapW = svg.closest('.map-stage').clientWidth - 24;
    const { boxes, width, height } = topology(nodes, groups, wrapW);
    const M = 12;
    svg.setAttribute('viewBox',[-M,-M,width+2*M,height+2*M].join(' '));
    mini.setAttribute('viewBox',[-M-6,-M-6,width+2*M+12,height+2*M+12].join(' '));
    scaleMap(true);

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
    boxes.forEach(b => b.pos.forEach(p => positions.set(p.node.id, p)));
    const gEdges = el('g', {});
    allLinks.forEach(l => {
      const a = positions.get(l.from), b = positions.get(l.to);
      if (!a || !b) return;
      const mid = (a.x+b.x)/2;
      const ln = el('path', {class:'edge', fill:'none',
        d:`M${a.x} ${a.y} C${mid} ${a.y} ${mid} ${b.y} ${b.x} ${b.y}`});
      if (a.node.status==='online' && b.node.status==='online') ln.classList.add('live');
      const group=el('g',{class:'map-edge'});
      group.append(ln);
      gEdges.append(group);
      const thumb=el('path',{d:ln.getAttribute('d')});
      miniGraph.append(thumb);
      visibleEdges.push({link:l,group,line:ln,mini:thumb});
    });
    svg.appendChild(gEdges);
    labelPorts();

    // узлы
    boxes.forEach(b => b.pos.forEach(p => {
      const n = p.node, t = TYPE[n.type] || TYPE.other;
      const g = el('g', {});
      const state = STC[n.status] || STC.unknown;
      const color = n.signals?.[1]?'var(--red)':n.signals?.some(Boolean)?'var(--amber)':n.status==='online' ? 'var(--accent)' : state;
      const c = el('rect', {class:'node', x:p.x-18,y:p.y-18,width:36,height:36,rx:9,
        tabindex:0,role:'button','aria-controls':'map-detail','data-map-id':n.id,'aria-label':(n.hostname||n.ip)+' · '+STL[n.status],
        fill:`color-mix(in srgb,${color} 12%,var(--surface))`,stroke:color,'stroke-width':n.signals?.some(Boolean)?3:n.critical?2:1});
      c.addEventListener('keydown', e=>{ if(e.key==='Enter'||e.key===' '){e.preventDefault();selectDevice(n,c);} });
      p.button=c;
      p.dot=el('circle',{cx:p.x,cy:p.y,r:7,fill:state});
      miniGraph.append(p.dot);
      c.dataset.key = nodeKey(n);
      g.appendChild(c);
      const ic = el('use', {href:'#i-'+t.i, stroke:color,x:p.x-9, y:p.y-9, width:18, height:18, class:'ntype'});
      g.appendChild(ic);
      g.appendChild(el('circle',{cx:p.x+15,cy:p.y-15,r:6.5,fill:state,stroke:'var(--surface)','stroke-width':1.5,'pointer-events':'none'}));
      g.appendChild(el('path',{d:statusGlyph[n.status]||statusGlyph.unknown,
        transform:`translate(${p.x+15} ${p.y-15})`,fill:'none',stroke:'var(--surface)',
        'stroke-width':1.5,'stroke-linecap':'round','pointer-events':'none'}));
      const lt = el('text', {class:'nlabel', x:p.x, y:p.y+32, 'text-anchor':'middle'});
      lt.textContent = trunc(n.hostname || n.ip, 13);
      g.appendChild(lt);
      c.addEventListener('mouseenter', ()=>{ if(selected===null){ highlightLinks(n.id); showTip(n); } });
      c.addEventListener('mousemove', e=>moveTip(e));
      c.addEventListener('mouseleave', ()=>{ if(selected===null) highlightLinks(null); tip.style.display='none'; });
      c.addEventListener('click', ()=>{ selectDevice(n,c); });
      svg.appendChild(g);
    }));

    applySearch();
    markSelection();
  }

  // Проходим вверх и вниз раздельно, не переходя на соседнюю ветвь через общего родителя.
  function traceLinks(id){
    const result = new Set();
    if (!positions.has(id)) return result;
    for (const [start,end] of [['to','from'],['from','to']]){
      const graph = new Map();
      for (const edge of visibleEdges) {
        const key = edge.link[start];
        if (!graph.has(key)) graph.set(key,[]);
        graph.get(key).push(edge);
      }
      const visited = new Set([id]);
      for(const node of visited){
        for(const edge of graph.get(node)||[]){
          result.add(edge);
          visited.add(edge.link[end]);
        }
      }
    }
    return result;
  }

  // Подписываем только однозначную цепочку, не выбирая произвольную ветвь.
  function pathLabel(paths, nodes){
    const summary = 'Связей · '+paths.size+' / Узлов · '+nodes.size;
    if (paths.size!==nodes.size-1 || nodes.size>6) return summary;
    const next = new Map(), roots = new Set(nodes);
    for(const {link} of paths){
      if(next.has(link.from)) return summary;
      next.set(link.from,link.to);
      roots.delete(link.to);
    }
    if(roots.size!==1) return summary;
    const names=[];
    for(let id=roots.values().next().value; id!==undefined && names.length<nodes.size; id=next.get(id)){
      const n=positions.get(id).node;
      names.push(trunc(n.hostname||n.ip||'—',24));
    }
    return names.length===nodes.size ? names.join(' → ') : summary;
  }

  function showRoute(){
    const paths = traceLinks(selected);
    const nodes = new Set();
    visibleEdges.forEach(edge=>{
      const active=paths.has(edge);
      edge.group.classList.toggle('muted-link',paths.size>0 && !active);
      edge.group.classList.toggle('hot',active);
      edge.line.classList.toggle('hot',active);
      edge.mini.classList.toggle('hot',active);
      if(active){ nodes.add(edge.link.from); nodes.add(edge.link.to); }
    });
    for(const [id,p] of positions){
      p.button.parentNode.classList.toggle('on-route',nodes.has(id));
      p.dot.setAttribute('r',id===selected?14:nodes.has(id)?10:7);
      p.dot.setAttribute('stroke',id===selected?'var(--accent)':'none');
    }
    route.textContent = selected===null ? 'Выберите узел, чтобы увидеть его связи' :
      !positions.has(selected) ? 'Выбранное устройство скрыто фильтрами' :
      paths.size ? pathLabel(paths,nodes) : 'Нет видимых связей';
    neighbors.replaceChildren();
    neighbors.scrollTop=0;
    if (selected===null) return;
    for (const {link} of visibleEdges){
      const incoming=link.to===selected;
      if (!incoming && link.from!==selected) continue;
      const peer=positions.get(incoming?link.from:link.to);
      const button=document.createElement('button');
      button.type='button';
      const label=document.createElement('span');
      label.textContent=(incoming?'← ':'→ ')+(peer.node.hostname||peer.node.ip||'—');
      const port=document.createElement('small');
      port.textContent=link.port||'—';
      button.title=(incoming?'Подключено к ':'Подключено устройство ')+label.textContent.slice(2)+(link.port?' · порт '+link.port:'');
      button.append(label,port);
      button.onclick=()=>selectDevice(peer.node,peer.button);
      neighbors.append(button);
    }
  }

  // Короткое имя порта на свободном участке кривой. Полное имя доступно в карточке.
  function labelPorts(){
    const occupied=[];
    for(const p of positions.values()){
      occupied.push([p.x-24,p.y-24,p.x+24,p.y+21],[p.x-47,p.y+21,p.x+47,p.y+36]);
    }
    for(const {link,line,group} of visibleEdges){
      if(!link.port) continue;
      const label=trunc(link.port,11), half=label.length*3.1+5;
      const length=line.getTotalLength();
      for(const t of [.68,.54,.8,.4,.27]){
        const {x,y}=line.getPointAtLength(length*t);
        if(occupied.some(([l,u,r,d])=>x+half>=l && x-half<=r && y+10>=u && y-10<=d)) continue;
        occupied.push([x-half,y-10,x+half,y+10]);
        const tag=el('g',{class:'port-tag',transform:'translate('+x+' '+y+')'});
        const text=el('text',{'text-anchor':'middle',y:3.5});
        text.textContent=label;
        tag.append(el('rect',{x:-half,y:-9,width:2*half,height:18,rx:4}),text);
        group.append(tag);
        break;
      }
    }
  }

  // highlightLinks выделяет рёбра, которыми узел связан с другими.
  function highlightLinks(id){
    visibleEdges.forEach(({line,link})=>{
      line.classList.toggle('hot', id != null && (link.from === id || link.to === id));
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
    return out.join('<br>');
  }

  function showTip(n){
    const tip = document.getElementById('map-tip');
    if (!panel.hidden) return;
    const t = TYPE[n.type] || TYPE.other;
    tip.innerHTML =
      `<b>${tico(n.type)} ${esc(n.hostname||'—')}</b>${n.critical?' ★':''}<br>${esc(n.ip||'IP —')}` +
      (n.mac?`<br>MAC: ${esc(n.mac)}`:'') + (n.vendor?`<br>${esc(n.vendor)}`:'') +
      `<br>тип: ${t.l}` + '<br>' +
      `статус: <span class="st" style="background:color-mix(in srgb,${STC[n.status]} 14%,transparent);color:${STC[n.status]}">${STL[n.status]}</span>` +
      (n.last_seen?`<br>последняя связь: ${esc(n.last_seen)}`:'') + '<br>' + linkInfo(n);
    tip.style.display='block';
  }
  function moveTip(e){
    const tip = document.getElementById('map-tip');
    const wrap = document.getElementById('netmap').closest('.map-stage').getBoundingClientRect();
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
      const d = document.createElement('button'); d.type='button'; d.className='pp-item';
      d.dataset.mapId=n.id; d.setAttribute('aria-controls','map-detail');
      d.innerHTML = `<div class="nm"><span class="cdot" style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${STC[n.status]}"></span>${tico(n.type)} ${esc(n.hostname||n.ip||'—')}${n.critical?' ★':''}</div>`+
        `<div class="meta">${esc(n.ip||'')} · ${STL[n.status]}${n.last_seen?' · '+esc(n.last_seen):''}</div>`;
      d.onclick = ()=>selectDevice(n,d);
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
