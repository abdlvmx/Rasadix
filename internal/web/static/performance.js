(function () {
  const form = document.querySelector('#perf-form'), refresh = form.querySelector('#interval');
  let timer;
  function schedule() {
    clearInterval(timer);
    if (+refresh.value) timer = setInterval(() => {
      if (!document.hidden) location.reload();
    }, +refresh.value * 1000);
  }
  refresh.value = sessionStorage.getItem('perf-refresh') || '0';
  schedule();
  form.onchange = e => {
    if (e.target !== refresh) return form.requestSubmit();
    sessionStorage.setItem('perf-refresh', refresh.value);
    schedule();
  };
  document.querySelectorAll('.heat i').forEach(cell => {
    const v = cell.dataset.load;
    cell.title += v ? ' · ' + Math.round(v) + '%' : ' · Нет данных';
    if (v) cell.style.background = v >= 85 ? 'var(--amber)' :
      'color-mix(in srgb,var(--accent) ' + (12 + v * 0.95) + '%,var(--surface-3))';
  });
  const plot = document.querySelector('#plot'), points = JSON.parse(plot.dataset.series) || [];
  const keys = ['cpu','ram','disk'], labels = ['CPU','Память','Диск'], colors = ['var(--accent)','#689fea','var(--muted)'];
  const tabs = [...document.querySelectorAll('#metrics button')];
  const stamp = p => Date.parse(p.ts.replace(' ','T')+'Z');
  document.querySelectorAll('.rd-four section').forEach((card,i) => {
    if (!keys[i] || points.length < 2) return;
    const tail = points.slice(-15);
    const line = tail.map((p,j) => (100*j/(tail.length-1))+','+(30-p[keys[i]]*.3)).join(' ');
    card.querySelector('strong').insertAdjacentHTML('beforebegin',
      '<svg class="spark" aria-hidden="true" viewBox="0 0 100 30"><polyline fill="none" stroke="currentColor" stroke-width="2" points="'+line+'"/></svg>');
  });
  document.querySelectorAll('.rd section td,.rd-alerts strong').forEach(el => {
    const v = el.textContent.trim();
    if (/^\d+%$/.test(v) && parseInt(v)>=85) el.classList.add(parseInt(v)>=90?'hot':'warm');
  });
  function render(active) {
    tabs.forEach((b,i) => b.setAttribute('aria-pressed', i === active));
    if (!points.length) { plot.textContent = 'За выбранный период нет данных'; return; }
    const start = stamp(points[0]), span = stamp(points.at(-1))-start || 1;
    const x = p => 700*(stamp(p)-start)/span;
    let svg = '', legend = '';
    for (let i=0;i<5;i++) {
      const y = i*40, p = points[Math.round(i*(points.length-1)/4)];
      svg += '<path stroke="var(--border)" d="M0 '+y+'H700"/><text x="-8" y="'+(y+4)+'" text-anchor="end">'+(100-i*25)+'%</text>';
      if (points.length>=5 || i===0) svg += '<text x="'+x(p)+'" y="182" text-anchor="middle">'+p.ts.slice(span>86400000?5:11,span>86400000?10:16)+'</text>';
    }
    keys.forEach((key,i) => {
      if (active && active!==i+1) return;
      legend += '<span style="color:'+colors[i]+'">●</span> '+labels[i]+'　';
      const y = p => 160-1.6*p[key];
      svg += '<polyline fill="none" stroke="'+colors[i]+'" stroke-width="2.4" points="'+points.map(p=>x(p)+','+y(p)).join(' ')+'"/><circle fill="'+colors[i]+'" cx="'+x(points.at(-1))+'" cy="'+y(points.at(-1))+'" r="4"/>';
    });
    document.querySelector('#legend').innerHTML = legend;
    plot.innerHTML = '<svg viewBox="-50 -10 780 200" preserveAspectRatio="none">'+svg+'</svg><output hidden></output>';
    const tip = plot.querySelector('output');
    plot.onpointermove = e => {
      const pos = e.clientX-plot.getBoundingClientRect().left, target = pos*780/plot.clientWidth-50;
      const p = points.reduce((a,b)=>Math.abs(x(a)-target)<Math.abs(x(b)-target)?a:b);
      tip.hidden=false;
      tip.textContent = p.ts.slice(0,16)+'\n'+keys.map((k,i)=>labels[i]+'  '+p[k]+'%').join('\n');
      tip.style.left = Math.max(0,Math.min(pos+8,plot.clientWidth-tip.offsetWidth))+'px';
    };
    plot.onpointerleave = () => tip.hidden=true;
  }
  tabs.forEach((b,i)=> b.onclick=()=>{sessionStorage.setItem('perf-tab',i); render(i);});
  render(Number(sessionStorage.getItem('perf-tab')) || 0);
})();
