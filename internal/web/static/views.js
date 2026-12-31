// Named views store filter values and column preferences, never table rows.
(function () {
  const who = document.body.dataset.person;
  const body = document.querySelector('#dev-body,#tk-body,#sm-body');
  if (!who || !body) return;
  const table = body.closest('table'), wrap = table.closest('.table-wrap');
  if (!wrap || !table.tHead) return;
  const fields = [...document.querySelectorAll('[data-filter-target="#'+body.id+'"]')];
  const heads = [...table.tHead.rows[0].cells];
  const columns = heads.map(th=>th.textContent.trim());
  const optional = columns.filter(name=>name && !['Хост / IP','Код','Тема','Сервис','Статус'].includes(name));
  const key = 'rd.views.'+who+'.'+body.id;
  const initial = [...body.rows];
  function load(storage,name) {
    try { return JSON.parse(window[storage].getItem(name)); } catch { return null; }
  }
  function save(storage,name,value) {
    try { window[storage].setItem(name,JSON.stringify(value)); return true; }
    catch { window.toast('Не удалось сохранить настройки браузера','err');return false; }
  }
  const stored = load('localStorage',key);
  const views = Array.isArray(stored) ? stored.filter(v=>v && typeof v.name==='string' && Array.isArray(v.filters)).slice(0,12) : [];
  const bar = document.createElement('div');
  bar.className='view-bar';
  bar.innerHTML='<select aria-label="Сохранённые представления"></select><button type="button" class="btn btn-ghost btn-sm" data-edit>Сохранить вид</button><button type="button" class="btn btn-ghost btn-sm" data-cols>Столбцы</button>';
  wrap.before(bar);
  wrap.classList.add('view-scroll');
  const picker = bar.querySelector('select');
  const dialog = document.createElement('dialog');
  dialog.className='view-config';
  dialog.setAttribute('aria-labelledby','view-title');
  dialog.innerHTML='<form><header><h2 id="view-title">Представление</h2><button class="icon-btn" type="button" aria-label="Закрыть">×</button></header>'+
    '<fieldset><legend>Видимые столбцы</legend></fieldset><label>Название<input maxlength="48" autocomplete="off" placeholder="Например, без агента"></label>'+
    '<p class="text-muted">Фильтры, сортировка и столбцы сохраняются в этом браузере для вашей учётной записи.</p>'+
    '<footer><button type="button" class="btn btn-ghost" data-remove>Удалить</button><button class="btn btn-primary" type="submit">Сохранить</button></footer></form>';
  document.body.append(dialog);
  const form=dialog.querySelector('form'), name=form.querySelector('input'), remove=form.querySelector('[data-remove]');
  const choices=optional.map(col=>{
    const label=document.createElement('label'), box=document.createElement('input');
    box.type='checkbox';box.value=col;label.append(box,col);form.querySelector('fieldset').append(label);return box;
  });
  let hidden=[], applying=false;
  function paint(value) {
    hidden=Array.isArray(value)?optional.filter(c=>value.includes(c)):[];
    for(const row of [table.tHead.rows[0],...body.rows]){
      if(row.cells.length!==heads.length) continue;
      [...row.cells].forEach((cell,i)=>cell.classList.toggle('view-off',hidden.includes(columns[i])));
    }
    bar.querySelector('[data-cols]').textContent='Столбцы'+(hidden.length?' · −'+hidden.length:'');
  }
  function current() {
    const th=heads.find(el=>el.hasAttribute('data-asc'));
    return {filters:fields.map(el=>el.value),sort:th?.textContent.trim(),asc:th?.dataset.asc==='true',hidden};
  }
  function options() {
    picker.replaceChildren(new Option('Текущий вид',''));
    views.forEach((v,i)=>picker.add(new Option(v.name,String(i))));
  }
  function apply(v) {
    applying=true;
    fields.forEach((el,i)=>{
      const value=v.filters?.[i];
      if(el.tagName==='SELECT') el.value=[...el.options].some(o=>o.value===value)?value:'all';
      else el.value=typeof value==='string'?value:'';
    });
    const sort=heads.find(h=>h.hasAttribute('data-sort') && h.textContent.trim()===v.sort);
    if(sort) window.tableFilters.sort(sort,v.asc===true);
    else {
      heads.forEach(h=>{delete h.dataset.asc;h.removeAttribute('aria-sort');});
      initial.forEach(row=>{if(row.parentNode===body)body.append(row);});
    }
    paint(v.hidden);
    const status=fields.find(el=>el.hasAttribute('data-choice-select'));
    if(status) status.dispatchEvent(new Event('change'));
    else window.tableFilters.apply('#'+body.id);
    applying=false;
    remember();
  }
  function remember(){
    if(applying) return;
    if(body.id!=='dev-body') save('sessionStorage',key,current());
    const state=JSON.stringify(current());
    const index=views.findIndex(({name,...v})=>JSON.stringify(v)===state);
    picker.value=index<0?'':String(index);
  }
  function edit(cols) {
    const selected=picker.value===''?null:views[Number(picker.value)];
    name.value=selected?.name||'';
    name.parentElement.hidden=cols;name.required=!cols;
    form.querySelector('p').hidden=cols;
    remove.hidden=cols||!selected;
    choices.forEach(c=>c.checked=!hidden.includes(c.value));
    form.querySelector('h2').textContent=cols?'Столбцы таблицы':'Сохранить представление';
    dialog.showModal();
    if(!cols) name.select();
  }
  form.querySelector('.icon-btn').onclick=()=>dialog.close();
  form.onsubmit=e=>{
    e.preventDefault();
    const cols=choices.filter(c=>!c.checked).map(c=>c.value);
    const title=name.value.trim();
    if(!name.parentElement.hidden){
      if(!title){name.focus();return;}
      const i=views.findIndex(v=>v.name===title);
      if(i<0 && views.length>=12){window.toast('Лимит 12 представлений. Удалите ненужное.','err');return;}
      if(i>=0 && !confirm('Обновить представление «'+title+'»?')) return;
      const next=[...views];next[i<0?views.length:i]={name:title,...current(),hidden:cols};
      if(!save('localStorage',key,next)) return;
      views.splice(0,views.length,...next);options();
    }
    paint(cols);save('localStorage',key+'.columns',cols);remember();dialog.close();
    window.toast('Вид сохранён','ok');
  };
  remove.onclick=()=>{
    if(picker.value===''||!confirm('Удалить сохранённое представление?')) return;
    const next=views.filter((_,i)=>String(i)!==picker.value);
    if(!save('localStorage',key,next))return;
    views.splice(0,views.length,...next);options();dialog.close();
  };
  bar.querySelector('[data-edit]').onclick=()=>edit(false);
  bar.querySelector('[data-cols]').onclick=()=>edit(true);
  picker.onchange=()=>{
    const v=picker.value===''?{filters:[],hidden:[]}:views[Number(picker.value)];
    apply(v);save('localStorage',key+'.columns',hidden);
  };
  options();
  document.addEventListener('DOMContentLoaded',()=>{
    const last=body.id!=='dev-body' && load('sessionStorage',key);
    if(last && !location.search) apply(last);else paint(load('localStorage',key+'.columns'));
    fields.forEach(el=>el.addEventListener(el.tagName==='SELECT'?'change':'input',remember));
    table.addEventListener('table:sorted',remember);
    body.addEventListener('table:filtered',remember);
    remember();
  });
})();
