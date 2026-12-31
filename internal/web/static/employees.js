(function () {
  const EMPLOYEES = JSON.parse(document.getElementById("emp-data").dataset.json || "[]");
  const EFIELDS = ["full_name","position","email","phone","department_id","notes"];
  function openEditEmp(id){
    const e = EMPLOYEES.find(x=>x.id===id); if(!e) return;
    const form = document.getElementById('edit-form');
    form.action = `/employees/${id}/update`;
    EFIELDS.forEach(n=>{ const el=form.elements[n]; if(el) el.value = n==="department_id" ? (e.department_id||"") : (e[n]||""); });
    openModal('modal-edit');
  }

  // Регистрация действий разметки (диспетчер — в layout.js).
  window.actions = window.actions || {};
  window.actions.editEmp = function (el) { openEditEmp(Number(el.dataset.id)); };

  const panel = document.querySelector('.staff-detail');
  const body = panel.querySelector('.notice-body');
  const query = document.querySelector('#staff-query');
  const state = document.querySelector('#staff-state');
  const units = document.querySelectorAll('#staff-depts button');
  const rows = [...document.querySelectorAll('#emp-body tr[data-person]')];
  const people = new Map((EMPLOYEES || []).map(e => [String(e.id), e]));
  const counts = new Map();
  let unit = '';

  function node(tag, text) {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  }
  function show(e) {
    body.replaceChildren(node('h3', e.full_name), node('p', e.position || 'Должность не указана'));
    const details = node('dl', '');
    for (const [label, value] of [
      ['Подразделение', e.department], ['Статус', e.active ? 'Активен' : 'Отключён'],
      ['AD / LDAP', e.directory || 'Локальная запись'], ['Почта', e.email], ['Телефон', e.phone]
    ]) details.append(node('dt', label), node('dd', value || '—'));
    body.append(details);
    if (e.notes) body.append(node('p', e.notes));
    const links = node('div', '');
    links.className = 'notice-shortcuts';
    for (const device of e.devices) {
      const link = node('a', device.name || 'Устройство №' + device.id);
      link.href = '/devices/' + device.id;
      link.append(node('strong', (device.ip || '') + ' →'));
      links.append(link);
    }
    body.append(node('h4', 'Закреплённые устройства · ' + e.devices.length),
      e.devices.length ? links : node('p', 'Нет закреплённых устройств'));
    panel.showModal();
    body.scrollTop = 0;
  }
  panel.querySelector('button').onclick = () => panel.close();
  panel.onclick = event => {
    if (event.target === panel && event.clientX < panel.getBoundingClientRect().left) panel.close();
  };
  for (const row of rows) {
    const e = people.get(row.dataset.person);
    counts.set(e.department_id, (counts.get(e.department_id) || 0) + 1);
    row.dataset.search = [e.full_name,e.position,e.email,e.phone,e.department,
      ...e.devices.flatMap(d => [d.name,d.ip])].join(' ').toLowerCase();
    row.onclick = event => {
      if (!event.target.closest('.row-actions') && !window.getSelection().toString()) show(e);
    };
  }
  function filter() {
    const q = query.value.trim().toLowerCase();
    let total = 0;
    for (const row of rows) {
      const e = people.get(row.dataset.person);
      const matches = {active:e.active, off:!e.active, linked:e.directory,
        disabled:e.directory === 'Отключена', local:!e.directory};
      row.hidden = !!((unit && String(e.department_id) !== unit) ||
        (state.value && !matches[state.value]) || !row.dataset.search.includes(q));
      if (!row.hidden) total++;
    }
    document.querySelector('#staff-result').textContent = total ?
      'Показано ' + total + ' из ' + rows.length : rows.length ? 'Ничего не найдено' : 'Сотрудников нет';
  }
  for (const button of units) {
    const id = button.dataset.unit;
    button.append(node('span', id ? counts.get(Number(id)) || 0 : rows.length));
    button.onclick = () => {
      unit = id;
      units.forEach(b => b.setAttribute('aria-pressed', String(b === button)));
      filter();
    };
  }
  query.oninput = state.onchange = filter;
  filter();
})();
