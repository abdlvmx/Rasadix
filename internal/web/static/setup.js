(function () {
  const form = document.querySelector('form[action="/setup"]');
  const mode = form.querySelector('#server-mode');
  const server = form.querySelector('#server'), account = form.querySelector('#account');
  const next = form.querySelector('#next'), back = form.querySelector('#back');
  const steps = form.querySelector('.steps');
  if (mode) {
    const describe = () => {
      form.querySelector('#mode-note').textContent = mode.value === 'siem'
        ? 'События и расследования доступны вместе с устройствами. Сбор журналов включается отдельно после настройки HTTPS.'
        : 'Устройства, заявки и мониторинг. Режим можно изменить позже в настройках.';
    };
    mode.addEventListener('change', describe);
    describe();
  }
  function show(second) {
    server.hidden = second;
    account.hidden = !second;
    for (const field of account.querySelectorAll('input')) field.disabled = !second;
    for (const step of steps.children) step.removeAttribute('aria-current');
    steps.children[Number(second)].setAttribute('aria-current','step');
    (second ? account : server).querySelector('input').focus();
  }
  steps.hidden = next.hidden = back.hidden = false;
  next.onclick = () => show(true);
  back.onclick = () => show(false);
  form.addEventListener('submit', event => {
    if (account.hidden) { event.preventDefault(); show(true); }
  });
  show(!!document.querySelector('[role=alert]'));
})();
