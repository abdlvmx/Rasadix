(function () {
  const buttons = [...document.querySelectorAll('.jacks button')];
  if (!buttons.length) return;
  const panel = document.querySelector('#port-info');
  const peers = new Map([...document.querySelectorAll('[data-peers]')].map(el => [el.dataset.peers, el]));
  const links = document.querySelector('#port-peers');
  function select(button) {
    buttons.forEach(b => b.setAttribute('aria-pressed', b === button));
    const d = button.dataset;
    const source = peers.get(d.index);
    links.replaceChildren(...(source ? [...source.children].map(link => link.cloneNode(true)) : ['Нет привязки']));
    panel.querySelector('h2').textContent = 'Порт ' + d.index;
    panel.querySelector('span').textContent = button.classList.contains('up') ? '● Активен' : 'Нет связи';
    const values = [d.name, d.speed === '0' ? '—' : d.speed, d.in, d.out, d.load < 0 ? '—' : Math.round(d.load)+'%'];
    panel.querySelectorAll('strong').forEach((el,i) => el.textContent = values[i]);
    panel.querySelector('meter').value = Math.max(0,d.load);
  }
  buttons.forEach(b => b.onclick = () => select(b));
  document.querySelectorAll('[data-pick]').forEach(b => b.onclick = () => select(buttons.find(p=>p.dataset.index===b.dataset.pick)));
  select(buttons.find(b=>b.classList.contains('up')) || buttons[0]);
})();
