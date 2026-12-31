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
  const keys = ['cpu','ram','disk'], labels = ['CPU','Память','Диск'], colors = ['var(--accent)','var(--secondary)','var(--muted)'];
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
    if (/^\d+(?:\.\d+)?%$/.test(v) && parseFloat(v)>=85) el.classList.add(parseInt(v)>=90?'hot':'warm');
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
      if (points.length>=5 || i===0 || (i===4 && points.length>1)) svg += '<text x="'+x(p)+'" y="182" text-anchor="middle">'+p.ts.slice(span>86400000?5:11,span>86400000?10:16)+'</text>';
    }
    svg += '<path d="M0 24H700" stroke="var(--amber)" stroke-dasharray="5 5"/><text x="-8" y="26" text-anchor="end" style="fill:var(--amber)">85%</text>';
    keys.forEach((key,i) => {
      if (active && active!==i+1) return;
      legend += '<span style="color:'+colors[i]+'">●</span> '+labels[i]+'　';
      const y = p => 160-1.6*p[key];
      svg += '<polyline fill="none" stroke="'+colors[i]+'" stroke-width="2.4" points="'+points.map(p=>x(p)+','+y(p)).join(' ')+'"/><circle fill="'+colors[i]+'" cx="'+x(points.at(-1))+'" cy="'+y(points.at(-1))+'" r="4"/>';
    });
    document.querySelector('#legend').innerHTML = legend;
    plot.innerHTML = '<svg viewBox="-50 -10 780 200" preserveAspectRatio="none">'+svg+'</svg><output hidden></output>';
    const tip = plot.querySelector('output');
    const cursor = document.createElementNS('http://www.w3.org/2000/svg','path');
    cursor.setAttribute('stroke','var(--text)');
    cursor.setAttribute('opacity','0.5');
    plot.querySelector('svg').append(cursor);
    let index = points.length-1;
    function inspect(n) {
      index = Math.max(0, Math.min(points.length-1,n));
      const p = points[index], pos = (x(p)+50)*plot.clientWidth/780;
      cursor.setAttribute('d','M'+x(p)+' 0V160');
      tip.hidden = false;
      tip.textContent = p.ts.slice(0,16)+'\n'+keys.map((k,i)=>labels[i]+'  '+p[k]+'%')
        .filter((_,i)=>!active || active===i+1).join('\n');
      tip.style.left = Math.max(0,pos+tip.offsetWidth+10>plot.clientWidth ? pos-tip.offsetWidth-10 : pos+10)+'px';
    }
    function hide() {
      tip.hidden = true;
      cursor.removeAttribute('d');
    }
    plot.onpointermove = e => {
      const target = (e.clientX-plot.getBoundingClientRect().left)*780/plot.clientWidth-50;
      inspect(points.reduce((a,p,i)=>Math.abs(x(points[a])-target)<=Math.abs(x(p)-target)?a:i,0));
    };
    plot.onpointerleave = plot.onblur = hide;
    plot.onfocus = () => inspect(index);
    plot.onkeydown = e => {
      if (e.key==='Escape') return hide();
      if (!['ArrowLeft','ArrowRight','Home','End'].includes(e.key)) return;
      e.preventDefault();
      inspect({ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:points.length-1}[e.key]);
    };
  }
  tabs.forEach((b,i)=> b.onclick=()=>{sessionStorage.setItem('perf-tab',i); render(i);});
  render(Number(sessionStorage.getItem('perf-tab')) || 0);
})();
