(function () {
  let state = { hours:24, metric:'cpu' }, lastPoints = [];

  document.getElementById('range').addEventListener('click', e=>{
    const b = e.target.closest('button[data-h]'); if(!b) return;
    state.hours = +b.dataset.h;
    document.querySelectorAll('#range button').forEach(x=>x.classList.toggle('on', x===b));
    loadCharts();
  });
  document.getElementById('tabs').addEventListener('click', e=>{
    const b = e.target.closest('button[data-m]'); if(!b) return;
    state.metric = b.dataset.m;
    document.querySelectorAll('#tabs button').forEach(x=>x.classList.toggle('on', x===b));
    drawTrends(document.getElementById('trends'), lastPoints, state.metric);
  });

  function fmtTs(ts){
    return state.hours <= 24 ? ts.slice(11,16) : ts.slice(8,10)+'.'+ts.slice(5,7)+' '+ts.slice(11,16);
  }

  async function loadCharts(){
    const hours = state.hours;
    const empty = document.getElementById('trends-empty');
    try {
      const response = await fetch(`/api/metrics/fleet?hours=${hours}`);
      if (!response.ok) throw Error();
      const data = await response.json();
      if (hours !== state.hours) return;
      lastPoints = data.points || [];
      empty.textContent = 'Нет данных о нагрузке за период.';
    } catch {
      if (hours !== state.hours) return;
      lastPoints = [];
      empty.textContent = 'Не удалось загрузить показатели.';
    }
    redraw();
  }

  function drawTrends(canvas, points, primary){
    const empty = document.getElementById('trends-empty');
    if(!points.length){ canvas.style.display='none'; empty.style.display='block'; return; }
    canvas.style.display='block'; empty.style.display='none';
    const dpr = window.devicePixelRatio||1, w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width=w*dpr; canvas.height=h*dpr;
    const ctx = canvas.getContext('2d'); ctx.setTransform(dpr,0,0,dpr,0,0); ctx.clearRect(0,0,w,h);
    const padL=34,padR=10,padT=10,padB=22, plotW=w-padL-padR, plotH=h-padT-padB;
    const yOf=v=>padT+plotH*(1-v/100), xOf=i=>padL+(points.length===1?plotW/2:plotW*i/(points.length-1));
    const css=getComputedStyle(document.documentElement);
    ctx.strokeStyle=css.getPropertyValue('--border').trim(); ctx.fillStyle=css.getPropertyValue('--muted').trim();
    ctx.font=css.getPropertyValue('--fs-axis').trim()+' '+css.getPropertyValue('--font-ui').trim(); ctx.lineWidth=1; ctx.textAlign='right'; ctx.textBaseline='middle';
    for(let v=0;v<=100;v+=25){const y=yOf(v);ctx.beginPath();ctx.moveTo(padL,y);ctx.lineTo(w-padR,y);ctx.stroke();ctx.fillText(v+'%',padL-6,y);}
    ctx.textBaseline='top';
    const ticks=Math.min(points.length,Math.max(2,Math.min(7,Math.floor(plotW/(state.hours<=24?70:98)))));
    for(let i=0;i<ticks;i++){
      const index=ticks===1?0:Math.round((points.length-1)*i/(ticks-1));
      const x=xOf(index);
      ctx.beginPath(); ctx.moveTo(x,padT); ctx.lineTo(x,h-padB); ctx.stroke();
      ctx.textAlign=i===0?'left':i===ticks-1?'right':'center';
      ctx.fillText(fmtTs(points[index].ts),x,h-padB+5);
    }
    const secondary = primary==='cpu'?'ram':'cpu';
    canvas.setAttribute('aria-label', 'Нагрузка, основная линия — '+primary.toUpperCase()+', вторая — '+secondary.toUpperCase());
    for(const k of [secondary,primary]){
      const isP = k===primary;
      const color = css.getPropertyValue(isP?'--accent':'--muted').trim();
      if(isP){ // заливка под основной линией
        ctx.beginPath(); let st=false;
        points.forEach((p,i)=>{const v=p[k]; if(v==null){return;} const x=xOf(i),y=yOf(v); st?ctx.lineTo(x,y):(ctx.moveTo(x,y),st=true);});
        ctx.lineTo(xOf(points.length-1), yOf(0)); ctx.lineTo(xOf(0), yOf(0)); ctx.closePath();
        const shade=ctx.createLinearGradient(0,padT,0,h-padB);
        shade.addColorStop(0,color+'36');
        shade.addColorStop(1,color+'00');
        ctx.fillStyle=shade; ctx.fill();
      }
      ctx.strokeStyle=color; ctx.globalAlpha = isP?1:0.7; ctx.lineWidth = isP?2:1.4; ctx.beginPath();
      let st=false;
      points.forEach((p,i)=>{const v=p[k]; if(v==null){st=false;return;} const x=xOf(i),y=yOf(v); st?ctx.lineTo(x,y):(ctx.moveTo(x,y),st=true);});
      ctx.stroke(); ctx.globalAlpha=1;
      const end=points.length-1;
      if(points[end][k]!=null){
        ctx.fillStyle=color;
        ctx.beginPath(); ctx.arc(xOf(end),yOf(points[end][k]),3,0,Math.PI*2); ctx.fill();
      }
    }
  }
  const trends = document.getElementById('trends');
  const redraw = () => drawTrends(trends, lastPoints, state.metric);
  loadCharts();
  new ResizeObserver(redraw).observe(trends.parentElement);
  new MutationObserver(redraw).observe(document.documentElement, { attributeFilter: ['data-theme'] });

})();
