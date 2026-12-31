(function () {
  const bell=document.getElementById('inbox-open');
  if(!bell) return;
  const badge=bell.querySelector('span');
  const dialog=document.createElement('dialog');
  dialog.className='notice-panel';
  dialog.setAttribute('aria-labelledby','notice-title');
  dialog.innerHTML='<header><button type="button" class="btn btn-ghost btn-sm" hidden>← Назад</button><h2 id="notice-title"></h2><button class="icon-btn" type="button" aria-label="Закрыть">×</button></header>'+
    '<div class="notice-body" aria-live="polite"></div><footer><a class="btn btn-primary"></a></footer>';
  document.body.append(dialog);
  const title=dialog.querySelector('h2'),content=dialog.querySelector('.notice-body');
  const back=dialog.querySelector('button'),link=dialog.querySelector('footer a');
  dialog.querySelector('.icon-btn').onclick=()=>dialog.close();
  dialog.addEventListener('click',e=>{if(e.target===dialog && e.clientX<dialog.getBoundingClientRect().left)dialog.close();});
  const el=(tag,text)=>{const node=document.createElement(tag);node.textContent=text;return node;};
  const date=value=>new Date(value).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'});
  let seq=0, busy=false;
  function show(heading,href,label,returnToList){
    title.textContent=heading;link.href=href;link.textContent=label;back.hidden=!returnToList;
    content.replaceChildren(el('p','Загрузка…'));
    content.setAttribute('aria-busy','true');
    if(!dialog.open)dialog.showModal();
    content.scrollTop=0;
    dialog.querySelector('.icon-btn').focus();
    return ++seq;
  }
  dialog.onclose=()=>{seq++;content.replaceChildren();};
  function failed(){
    content.removeAttribute('aria-busy');
    content.replaceChildren(el('p','Данные недоступны. Проверьте соединение и права доступа.'));
  }
  async function preview(id,fromInbox){
    const href='/events/cases?id='+id;
    const token=show('INC-'+id,href+'#detail','Открыть расследование',fromInbox);
    try{
      const res=await fetch(href+'&preview=1',{cache:'no-store',signal:AbortSignal.timeout(12000)});
      if(!res.ok)throw Error();
      const item=await res.json();
      if(token!==seq)return;
      if(String(item.id)!==String(id))throw Error();
      const details=el('dl','');
      for(const [k,v] of [['Важность',item.level],['Состояние',item.state],['Исполнитель',item.owner||'Не назначен'],['Время',date(item.at)],['Срок',item.deadline?item.deadline+' UTC':'Не задан'],['Обнаружения',item.members]]){
        details.append(el('dt',k),el('dd',v));
      }
      content.removeAttribute('aria-busy');
      content.replaceChildren(el('h3',item.title),details);
      if(item.result)content.append(el('p',item.result));
      const copy=el('button','Копировать INC-'+id);
      copy.type='button';copy.className='btn btn-ghost';copy.dataset.act='copy';copy.dataset.copy='INC-'+id;
      content.append(copy);
    }catch{if(token===seq)failed();}
  }
  function draw(rows){
    content.removeAttribute('aria-busy');
    content.replaceChildren();
    const shortcuts=el('div','');
    shortcuts.className='notice-shortcuts';
    for(const [key,label,href] of [
      ['devices','Устройства с проблемами','/devices?alerts=1'],
      ['tickets','Открытые заявки','/tickets']
    ]){
      const counter=document.querySelector('[data-count="'+key+'"]');
      if(!counter)continue;
      const jump=el('a',label);
      jump.href=href;
      jump.append(el('strong',counter.hidden?'→':counter.textContent+' →'));
      shortcuts.append(jump);
    }
    if(shortcuts.childElementCount)content.append(shortcuts);
    if(!rows.length)content.append(el('p','Непрочитанных уведомлений нет.'));
    const levels=['Критическая','Высокая','Средняя','Низкая'];
    const rank=n=>levels.indexOf(n.Importance)===-1?levels.length:levels.indexOf(n.Importance);
    let previous=null;
    for(const n of [...rows].sort((a,b)=>rank(a)-rank(b)||a.Importance.localeCompare(b.Importance))){
      if(previous!==n.Importance){
        previous=n.Importance;
        const heading=el('h4','Важность · '+previous);
        heading.className='notice-level';
        heading.dataset.rank=rank(n);
        content.append(heading);
      }
      const row=document.createElement('article');
      const open=el('button',n.Title);
      open.className='notice-link';open.onclick=()=>preview(n.ID,true);
      row.append(el('small','INC-'+n.ID+' · '+date(n.At)+(n.Events>1?' · событий '+n.Events:'')),open);
      if(bell.dataset.read==='yes'){
        const read=el('button','Прочитано');
        read.className='btn btn-sm btn-ghost';
        read.onclick=async()=>{
          read.disabled=true;
          const token=seq;
          try{
            const res=await fetch(bell.href,{method:'POST',headers:{Accept:'application/json'},body:new URLSearchParams({
              csrf_token:window.csrfToken,action:'read',id:n.ID,revision:n.Revision
            })});
            if(res.status!==204)throw Error();
            if(seq===token)list();
          }catch{read.disabled=false;read.textContent='Не удалось · повторить';}
        };
        row.append(read);
      }
      content.append(row);
    }
  }
  async function refresh(token){
    if(!token && (document.hidden||dialog.open||busy))return;
    busy=true;
    const current=seq;
    try{
      const res=await fetch('/events/api/v1/inbox',{cache:'no-store',signal:AbortSignal.timeout(12000)});
      if(!res.ok)throw Error();
      const data=await res.json();
      if(current!==seq)return;
      badge.hidden=!data.count;badge.textContent=data.count>=50?'50+':String(data.count);
      bell.setAttribute('aria-label','Уведомления · '+badge.textContent+' непрочитанных');
      if(token)draw(data.items);
    }catch{
      if(current!==seq)return;
      badge.hidden=true;bell.setAttribute('aria-label','Уведомления · данные недоступны');
      if(token)failed();
    }finally{busy=false;}
  }
  function list(){refresh(show('Уведомления',bell.href,'Открыть все уведомления',false));}
  back.onclick=list;
  bell.addEventListener('click',e=>{if(e.ctrlKey||e.metaKey||e.shiftKey)return;e.preventDefault();list();});
  document.querySelectorAll('a[href^="/events/cases?id="]').forEach(a=>{
    const id=new URL(a.href).searchParams.get('id');
    if(!/^\d+$/.test(id)||a.closest('dialog,header,#navigation,.report'))return;
    const b=el('button','Просмотр');
    b.type='button';b.className='inc-quick';b.setAttribute('aria-label','Быстрый просмотр INC-'+id);
    b.onclick=()=>preview(id,false);
    if(a.classList.contains('case-link')){
      const row=document.createElement('div');row.className='inc-row';a.before(row);row.append(a,b);
    }else a.after(b);
  });
  refresh();
  setInterval(()=>refresh(),60000);
})();
