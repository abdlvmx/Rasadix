(function () {
  const page = document.querySelector('.sw-page');
  page.addEventListener('table:filtered', ({detail}) => {
    page.querySelector('output').textContent = detail.shown ? detail.shown + ' из ' + detail.total : 'Нет совпадений';
  });
  const panel = page.querySelector('.sw-detail');
  if (!panel) return;
  const version = panel.querySelector('select');
  const search = panel.querySelector('input');
  const list = panel.querySelector('.notice-shortcuts');
  const status = panel.querySelector('p');
  let request, rows = [];
  function draw() {
    const term = search.value.trim().toLowerCase();
    const devices = new Map();
    for (const row of rows) {
      if (version.value && 'v:' + row.Version !== version.value) continue;
      if (!(row.Host + ' ' + row.IP).toLowerCase().includes(term)) continue;
      if (!devices.has(row.ID)) devices.set(row.ID, {...row, versions:[]});
      devices.get(row.ID).versions.push(row.Version || 'Не указана');
    }
    status.textContent = devices.size ? 'Устройства · ' + devices.size : 'Устройства не найдены';
    list.replaceChildren();
    for (const device of devices.values()) {
      const link = document.createElement('a');
      link.href = '/devices/' + device.ID;
      const name = document.createElement('span');
      name.textContent = device.Host || 'ПК №' + device.ID;
      const ip = document.createElement('small');
      ip.textContent = device.IP;
      name.append(ip);
      const label = document.createElement('strong');
      label.textContent = device.versions.join(', ') + ' →';
      link.append(name, label);
      list.append(link);
    }
  }
  search.oninput = version.onchange = draw;
  panel.querySelector('button').onclick = () => panel.close();
  panel.onclose = () => request?.abort();
  panel.onclick = e => {
    if (e.target === panel && e.clientX < panel.getBoundingClientRect().left) panel.close();
  };
  page.querySelector('#sw-body').onclick = async event => {
    const button = event.target.closest('.sw-name');
    if (!button) return;
    const name = button.querySelector('span').textContent;
    request?.abort();
    request = new AbortController();
    const {signal} = request;
    panel.querySelector('h3').textContent = name;
    version.replaceChildren(new Option('Все версии',''));
    search.value = '';
    search.disabled = version.disabled = true;
    list.replaceChildren();
    status.textContent = 'Загрузка устройств…';
    panel.showModal();
    panel.querySelector('.notice-body').scrollTop = 0;
    try {
      const response = await fetch('/licenses?' + new URLSearchParams({view:'devices',name}), {signal});
      if (!response.ok) throw Error();
      const items = await response.json();
      if (signal.aborted) return;
      rows = items;
      for (const v of new Set(rows.map(row => row.Version))) {
        version.add(new Option(v || 'Не указана', 'v:' + v));
      }
      search.disabled = version.disabled = false;
      draw();
    } catch {
      if (!signal.aborted) status.textContent = 'Не удалось загрузить список устройств.';
    }
  };
})();
