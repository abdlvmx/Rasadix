(function () {
  const form=document.querySelector('form[action="/events/chains"],form[data-play-builder]');
  if (!form) return;
  const chain=form.matches('[action="/events/chains"]');
  const field=name=>form.elements.namedItem(name);
  const label=name=>field(name)?.selectedOptions?.[0]?.textContent.trim();
  const steps=[...form.querySelectorAll('input[name=step]')];
  const diagram=document.createElement('section');
  diagram.className='rd-flow';
  diagram.setAttribute('aria-label',chain?'Схема корреляции':'Схема реагирования');
  const line=document.createElement('ol');
  line.setAttribute('aria-live','polite');
  diagram.append(line);
  const button=(text,action)=>{
    const b=document.createElement('button');
    b.type='button';
    b.className='btn btn-ghost btn-sm';
    b.textContent=text;
    b.onclick=action;
    return b;
  };
  function updateSteps(values,focus) {
    steps.forEach((s,i)=>s.value=values[i]||'');
    form.dispatchEvent(new Event('input',{bubbles:true}));
    if (focus) steps[Math.min(values.length,steps.length-1)].focus();
  }
  const values=()=>steps.map(s=>s.value.trim()).filter(Boolean);
  if (steps.length) {
    const choices=document.createElement('div');
    choices.className='ops-line';
    for (const opt of document.querySelectorAll('#actions option')) {
      choices.append(button('+ '+(opt.textContent||opt.value),()=>{
        if (values().length<steps.length) updateSteps([...values(),opt.value],false);
      }));
    }
    diagram.append(choices);
  }
  function draw() {
    line.replaceChildren();
    function node(title,text) {
      const item=document.createElement('li');
      const small=document.createElement('small');
      small.textContent=title;
      item.append(small,text);
      line.append(item);
      return item;
    }
    if (chain) {
      const list=values();
      if (!steps.length) node('Условие',label('match')||'Событие');
      if (steps.length && !list.length) node('Первый шаг','Выберите событие ниже');
      list.forEach((v,i)=>{
        const item=node('Шаг '+(i+1),v);
        const tools=document.createElement('div');
        for (const [glyph,delta,description] of [['←',-1,'Раньше'],['→',1,'Позже'],['×',0,'Удалить']]) {
          const b=button(glyph,()=>{
            if (!delta) list.splice(i,1);
            else [list[i],list[i+delta]]=[list[i+delta],list[i]];
            updateSteps(list,false);
            line.querySelectorAll('li')[Math.min(i+delta,Math.max(0,list.length-1))]?.querySelector('button:not(:disabled)')?.focus();
          });
          b.disabled=!!delta&&!list[i+delta];
          b.setAttribute('aria-label',description+' · '+v);
          tools.append(b);
        }
        item.append(tools);
      });
      diagram.querySelectorAll('.ops-line button').forEach(b=>b.disabled=list.length>=steps.length);
      node(label('group')||'Порог', (field('threshold')?.value||'—')+' за '+(field('minutes')?.value||'—')+' мин');
    } else {
      node('Источник',label('origin'));
      node('Приоритет',label('level')+(field('free').checked?' · без исполнителя':''));
      const h=Number(field('hours').value);
      node('Результат','Заметка'+(field('ticket').checked?' + заявка':'')+(h>0?' · срок '+h+' ч':''));
    }
  }
  form.prepend(diagram);
  form.addEventListener('input',event=>{
    if (event.target.name==='confirm') return;
    draw();
    const confirm=field('confirm');
    if (confirm) confirm.checked=false;
    const stale=form.querySelector('[data-preview-result]');
    if (stale) stale.hidden=true;
  });
  draw();
})();
