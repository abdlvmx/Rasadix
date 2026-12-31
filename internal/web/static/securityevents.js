(function () {
  'use strict';
  function openRuleTarget() {
    var id;
    try { id = decodeURIComponent(window.location.hash.slice(1)); } catch (_) { return; }
    var page = document.querySelector('[data-events-tab]');
    if (!page) return;
    var tab = '';
    if (id === 'events-rules' || id === 'events-exceptions' || id.indexOf('rule-') === 0) tab = 'rules';
    else if (id === 'events-backups' || id === 'events-backup-list' || id === 'events-restore') tab = 'backups';
    else if (id === 'events-delivery' || id === 'events-devices' || id.indexOf('events-device-') === 0) tab = 'collection';
    else if (id === 'events-recent') tab = 'logs';
    else if (id === 'events-findings') tab = 'findings';
    // Old fragment links cannot tell the server which section to render. Replace
    // that initial entry with a regular URL, keeping filters and Back behavior.
    if (tab && tab !== page.dataset.eventsTab) {
      var next = new URL(window.location.href);
      next.searchParams.set('tab', tab);
      window.location.replace(next.href);
      return;
    }
    var target = document.getElementById(id);
    if (!target) return;
    if (id === 'events-rules') {
      var settings = target.querySelector('details');
      if (settings) settings.open = true;
    }
    var parent = target.parentElement;
    while (parent) {
      if (parent.tagName === 'DETAILS') parent.open = true;
      parent = parent.parentElement;
    }
  }
  openRuleTarget();
  window.addEventListener('hashchange', openRuleTarget);
})();

(function () {
  document.querySelectorAll('[data-rule-test]').forEach(button=>{
    button.addEventListener('click',async()=>{
      const form=button.form, out=form.querySelector('output');
      if(!form.reportValidity())return;
      const body=new URLSearchParams(new FormData(form));
      body.set('action','preview');body.set('csrf_token',window.csrfToken);
      button.disabled=true;out.textContent='Проверяем события за сутки…';
      try{
        const res=await fetch(form.action,{method:'POST',body,redirect:'error'});
        if(!res.ok)throw Error();
        const d=await res.json();
        out.textContent='За 24 ч · событий проверено '+d.Scanned+(d.Limited?' (лимит выборки)':'')+
          ' · окон срабатывания '+d.Windows+' · устройств '+d.Devices+' · исключено '+d.Excluded+'. Без сохранения и отправки уведомлений.';
      }catch{out.textContent='Не удалось проверить правило. Проверьте параметры и доступ.';}
      finally{button.disabled=false;}
    });
  });
})();
