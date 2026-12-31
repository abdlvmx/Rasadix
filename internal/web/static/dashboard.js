// Скрипт целиком в функции: объявления внутри блоков всплывают в общую
// область, а её делят layout.js, search.js и скрипт страницы. Наружу
// отдаётся только то, что явно положено в window.
(function () {
  const filters = document.getElementById('issue-filters');
  if (filters) {
    const groups = document.querySelectorAll('.issue-group');
    filters.hidden = false;
    filters.addEventListener('click', event => {
      const button = event.target.closest('button[data-level]');
      if (!button) return;
      const level = button.dataset.level;
      filters.querySelectorAll('button').forEach(item => {
        item.setAttribute('aria-pressed', String(item === button));
      });
      let visible = 0;
      groups.forEach(group => {
        group.hidden = level !== 'all' && group.dataset.level !== level;
        if (!group.hidden) visible++;
      });
      document.getElementById('issues-empty').hidden = visible > 0;
    });
  }

  // ── авто-обновление статусов парка (без перезагрузки) ──
  function dPct(part, total){ return total ? Math.round(part*100/total) : 0; }
  async function refreshDashboard(){
    if(document.hidden) return;
    let d;
    try{
      const response = await fetch('/api/devices/status?summary=1');
      if(!response.ok) return;
      d = await response.json();
    }catch(e){ return; }
    const s = d.summary || {}; const set = (id,v)=>{ const el=document.getElementById(id); if(el) el.textContent=v; };
    const total=s.total||0, online=s.online||0, offline=s.offline||0, unknown=s.unknown||0;
    set('d-online', online); set('d-total', total); set('d-offline', offline);
    if(s.issues !== undefined) set('d-issues', s.issues);
    set('d-alerts', s.alerts||0);
    const onPct=dPct(online,total);
    const meter=document.getElementById('online-meter');
    if(meter) meter.value=onPct;
    set('d-onpct', onPct+'%'); set('d-donut-pct', onPct+'%');
    set('d-lg-on', online);   set('d-lg-on-pct', onPct+'%');
    set('d-lg-off', offline); set('d-lg-off-pct', dPct(offline,total)+'%');
    set('d-lg-unk', unknown); set('d-lg-unk-pct', dPct(unknown,total)+'%');
    if(window.dashMarkUpdated) window.dashMarkUpdated(s.issues, d.issues_revision);
    const donut = document.getElementById('d-donut');
    if(donut && total){
      const on=online/total*100, off=on+offline/total*100;
      donut.style.background = `conic-gradient(var(--accent) 0 ${on.toFixed(1)}%, var(--red) ${on.toFixed(1)}% ${off.toFixed(1)}%, var(--amber) ${off.toFixed(1)}% 100%)`;
    }
  }
  setInterval(refreshDashboard, 20000);

  // ── отметка свежести ──
  // Числа на странице подтягиваются фоном, а список «Требует внимания» — нет:
  // он собирается на сервере. Раньше страница молча менялась под руками, и
  // понять, свежее ли перед тобой, было неоткуда.
  const stale = document.getElementById('issues-stale');
  const baseIssues = stale ? (parseInt(stale.dataset.base, 10) || 0) : 0;
  const baseRevision = stale ? stale.dataset.revision : '';
  let lastOK = Date.now();

  function markUpdated(issues, revision){
    lastOK = Date.now();
    if(stale){
      const changed = baseRevision && typeof revision === 'string'
        ? revision !== baseRevision : issues !== undefined && issues !== baseIssues;
      stale.style.display = changed ? '' : 'none';
    }
  }
  function tickUpdated(){
    const el = document.getElementById('dash-updated');
    if(!el) return;
    const sec = Math.round((Date.now() - lastOK)/1000);
    el.textContent = sec < 60 ? 'обновлено ' + sec + ' с назад'
      : 'обновлено ' + Math.round(sec/60) + ' мин назад';
  }
  setInterval(tickUpdated, 1000);
  tickUpdated();
  window.dashMarkUpdated = markUpdated;
})();
