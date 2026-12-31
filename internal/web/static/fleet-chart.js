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
    updateStrip();
    redraw();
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
    updateStrip();
    redraw();
  }

  function updateStrip(){
    const strip = document.getElementById('fleet-strip');
    if (!strip) return;
    strip.replaceChildren();
    const count = Math.min(48,lastPoints.length);
    for(let i=0;i<count;i++){
      const values = lastPoints.slice(Math.floor(i*lastPoints.length/count),Math.floor((i+1)*lastPoints.length/count))
        .map(p=>p[state.metric]).filter(Number.isFinite);
      const cell = document.createElement('i');
      const peak = values.reduce((a,b)=>Math.max(a,b),0);
      cell.style.opacity = values.length ? Math.min(1,0.12+peak*0.0088) : 0;
      cell.title = values.length ? labels[state.metric]+' · максимум '+peak+'%' : 'Нет измерений';
      strip.append(cell);
    }
  }

  const legend = document.getElementById('fleet-legend');
  const labels = {cpu:'CPU', ram:'Память', disk:'Диск'};
  let hover = null;
  function drawTrends(canvas, points, primary){
    if (legend) legend.replaceChildren();
    const empty = document.getElementById('trends-empty');
    if(!points.length){ canvas.style.display='none'; empty.style.display='block'; return; }
    canvas.style.display='block'; empty.style.display='none';
    const dpr = window.devicePixelRatio||1, w = canvas.clientWidth, h = canvas.clientHeight;
    canvas.width=w*dpr; canvas.height=h*dpr;
    const ctx = canvas.getContext('2d'); ctx.setTransform(dpr,0,0,dpr,0,0); ctx.clearRect(0,0,w,h);
    const padL=34,padR=10,padT=10,padB=22, plotW=w-padL-padR, plotH=h-padT-padB;
    const yOf=v=>padT+plotH*(1-v/100), xOf=i=>padL+(points.length===1?plotW/2:plotW*i/(points.length-1));
    if(plotW<=0||plotH<=0)return;
    const css=getComputedStyle(document.documentElement);
    ctx.strokeStyle=css.getPropertyValue('--border').trim(); ctx.fillStyle=css.getPropertyValue('--muted').trim();
    ctx.font=css.getPropertyValue('--fs-axis').trim()+' '+css.getPropertyValue('--font-ui').trim(); ctx.lineWidth=1; ctx.textAlign='right'; ctx.textBaseline='middle';
    for(let v=0;v<=100;v+=25){const y=yOf(v);ctx.beginPath();ctx.moveTo(padL,y);ctx.lineTo(w-padR,y);ctx.stroke();ctx.fillText(v+'%',padL-6,y);}
    ctx.textBaseline='top';
    const ticks=Math.min(points.length,Math.max(2,Math.min(7,Math.floor(plotW/(state.hours<=24?70:98)))));
    for(let i=0;i<ticks;i++){
      const index=ticks===1?0:Math.round((points.length-1)*i/(ticks-1));
      const x=xOf(index);

      ctx.textAlign=i===0?'left':i===ticks-1?'right':'center';
      ctx.fillText(fmtTs(points[index].ts),x,h-padB+5);
    }
    const secondary = primary==='cpu'?'ram':'cpu';
    const index=hover===null?points.length-1:Math.round(Math.max(0,Math.min(1,(hover-padL)/plotW))*(points.length-1));
    if(legend){
      const p=points[index];
      const value=k=>labels[k]+' '+(p[k]==null?'—':p[k]+'%');
      const main=document.createElement('b');
      main.textContent='● '+value(primary);
      const second=document.createElement('span');
      second.style.color='var(--secondary)';
      second.textContent='● '+value(secondary);
      legend.append(fmtTs(p.ts)+'　',main,second);
    }
    if(hover!==null){
      ctx.save();ctx.setLineDash([3,3]);ctx.strokeStyle=css.getPropertyValue('--muted');
      ctx.beginPath();ctx.moveTo(xOf(index),padT);ctx.lineTo(xOf(index),h-padB);ctx.stroke();ctx.restore();
    }
    canvas.setAttribute('aria-label' , 'Нагрузка, основная линия — '+primary.toUpperCase()+', вторая — '+secondary.toUpperCase());
    for(const k of [secondary,primary]){
      const isP = k===primary;
      const color = css.getPropertyValue(isP?'--accent':'--secondary').trim();
      ctx.strokeStyle=color; ctx.globalAlpha=isP?1:0.82; ctx.lineWidth=isP?2:1.55;
      // Break at missing samples and keep each curve within its adjacent values.
      let first=0;
      for(let i=0;i<points.length;i++){
        if(points[i][k]==null){ first=i+1; continue; }
        const x=xOf(i),y=yOf(points[i][k]);
        if(i===first){ctx.beginPath();ctx.moveTo(x,y);}
        else{
          const mid=(xOf(i-1)+x)/2;
          ctx.bezierCurveTo(mid,yOf(points[i-1][k]),mid,y,x,y);
        }
        if(points[i+1]?.[k]!=null) continue;
        ctx.stroke();
        if(i>first){
          ctx.lineTo(x,yOf(0)); ctx.lineTo(xOf(first),yOf(0)); ctx.closePath();
          const shade=ctx.createLinearGradient(0,padT,0,h-padB);
          shade.addColorStop(0,color+(isP?'52':'30'));
          shade.addColorStop(1,color+'00');
          ctx.fillStyle=shade; ctx.fill();
        }
      }
      ctx.globalAlpha=1;
      const end=points.length-1;
      if(points[end][k]!=null){
        ctx.fillStyle=color;
        ctx.beginPath(); ctx.arc(xOf(end),yOf(points[end][k]),3,0,Math.PI*2); ctx.fill();
      }
    }
  }
  const trends = document.getElementById('trends');
  const redraw = () => drawTrends(trends, lastPoints, state.metric);
  if(legend){
    trends.addEventListener('pointermove',e=>{hover=e.offsetX;redraw();});
    trends.addEventListener('pointerleave',()=>{hover=null;redraw();});
  }
  loadCharts();
  new ResizeObserver(redraw).observe(trends.parentElement);
  new MutationObserver(redraw).observe(document.documentElement, { attributeFilter: ['data-theme'] });

})();
