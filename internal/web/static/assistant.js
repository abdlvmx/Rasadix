(function () {
  const form=document.getElementById('incident-chat');
  if(!form)return;
  const output=form.querySelector('[role=log]'),status=form.querySelector('[role=status]');
  const input=form.elements.question, stop=form.querySelector('[data-stop]');
  const submit=form.querySelector('[type=submit]');
  const patch=form.querySelector('[data-patch]');
  let active,loaded=false;

  function message(question) {
    const row=document.createElement('article');
    const title=document.createElement('strong'),answer=document.createElement('p');
    title.textContent=question;
    row.append(title,answer);output.append(row);
    while(output.children.length>6)output.firstElementChild.remove();

    return answer;
  }
  function sources(answer,labels){
    if(!labels?.length)return;
    const refs=document.createElement('details'),head=document.createElement('summary');
    head.textContent='Материалы для проверки · '+labels.length;
    refs.append(head);
    for(const text of labels){
      const m=text.match(/^(INC|KB)-(\d+)\b/),cve=text.match(/^CVE-\d{4}-\d{4,}\b/);
      const a=document.createElement(m||cve?'a':'span');
      a.textContent=text;
      if(m)a.href=m[1]==='INC'?'/events/cases?id='+m[2]+'#detail':'/events/operations?view=knowledge#kb-'+m[2];
      if(cve)a.href='https://nvd.nist.gov/vuln/detail/'+cve[0];
      if(a.href){a.target='_blank';a.rel='noopener noreferrer';}
      refs.append(a);
    }
    answer.after(refs);
  }
  function payload(action){
    const body=new URLSearchParams(new FormData(form));
    body.set('csrf_token',window.csrfToken);
    body.set('chat_action',action);
    if(action==='clear'||action==='history')body.delete('question');
    return body;
  }
  function busy(value){
    input.readOnly=value;submit.disabled=value;stop.disabled=!value;
    form.querySelectorAll('[data-prompt]').forEach(b=>b.disabled=value);
    output.setAttribute('aria-busy',String(value));
  }
  async function recover(){
    if(loaded||active)return;
    loaded=true;
    const controller=new AbortController();active=controller;busy(true);
    try{
      const res=await fetch(form.action,{method:'POST',body:payload('history'),signal:controller.signal,redirect:'error'});
      if(!res.ok)throw Error();
      const turns=await res.json();
      if(active!==controller)return;
      for(const t of turns||[]){
        const answer=message(t.Question);answer.textContent=t.Answer;sources(answer,t.Sources);
      }
    }catch{if(active===controller)status.textContent='История недоступна. Обновите карточку.';}
    finally{if(active===controller){active=null;busy(false);}}
  }
  const panel=form.closest('details');
  panel.addEventListener('toggle',()=>{if(panel.open)recover();});
  if(panel.open)recover();
  form.querySelectorAll('[data-prompt]').forEach(b=>b.addEventListener('click',()=>{
    input.value=b.dataset.prompt;input.focus();
  }));
  stop.onclick=()=>active?.abort();
  form.querySelector('[data-clear]').onclick=async()=>{
    active?.abort();
    const controller=new AbortController();active=controller;busy(true);
    output.replaceChildren();input.value='';
    try{
      const res=await fetch(form.action,{method:'POST',body:payload('clear'),signal:controller.signal,redirect:'error'});
      if(res.status!==204)throw Error();
      status.textContent='История очищена';
    }catch{status.textContent='Не удалось подтвердить очистку истории на сервере.';}
    finally{if(active===controller){active=null;busy(false);}}
  };
  form.addEventListener('submit',async e=>{
    e.preventDefault();
    const question=input.value.trim();
    if(active||!question)return;
    const controller=new AbortController();active=controller;
    const body=payload(patch && question===patch.dataset.prompt?'patch':'');
    busy(true);status.textContent='Запрос к локальной модели…';
    let answer,done=false;
    try{
      const res=await fetch(form.action,{method:'POST',body,signal:controller.signal,redirect:'error',headers:{Accept:'application/x-ndjson'}});
      if(!res.ok){status.textContent=(await res.text()).slice(0,250);return;}
      const reader=res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer='';
      while(true){
        const part=await reader.read();
        if(active!==controller)return;
        if(part.done)break;
        buffer+=part.value;
        const lines=buffer.split('\n');buffer=lines.pop();
        for(const line of lines){
          if(!line)continue;
          const frame=JSON.parse(line);
          if(frame.error)throw Error();
          if(frame.delta){
            if(!answer)answer=message(question);
            answer.append(frame.delta);
            status.textContent='Модель отвечает…';
          }
          if(frame.done && answer){
            done=true;sources(answer,frame.sources);input.value='';
            status.textContent=frame.cached?'Повторный ответ из памяти текущей сессии.':'Ответ готов. Сверьте выводы с источниками.';
          }
        }
      }
      if(!done)throw Error();
    }catch(err){
      if(active!==controller)return;
      if(answer&&!done)answer.append('\n[Ответ неполный]');
      status.textContent=err.name==='AbortError'?'Остановлено':'Ответ прерван. Проверьте соединение и повторите запрос.';
    }finally{if(active===controller){busy(false);active=null;}}
  });
})();
