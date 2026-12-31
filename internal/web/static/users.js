document.addEventListener('DOMContentLoaded', () => {
  const role = document.querySelector('.accounts select[data-col="role"]');
  const result = document.getElementById('account-result');
  const body = document.querySelector('#users-body, #audit-body');
  body.addEventListener('table:filtered', ({detail}) => {
    result.textContent = detail.shown ? 'Показано ' + detail.shown + ' из ' + detail.total : 'Нет совпадений';
  });
  if (role) {
    const rows = [...body.querySelectorAll('tr[data-role]')];
    for (const card of document.querySelectorAll('[data-account-role]')) {
      const value = card.dataset.accountRole;
      card.querySelector('b').textContent = rows.filter(row => row.dataset.role === value).length;
      role.addEventListener('change', () => card.setAttribute('aria-pressed', String(role.value === value)));
      card.onclick = () => {
        role.value = role.value === value ? 'all' : value;
        role.dispatchEvent(new Event('change'));
      };
    }
    return;
  }
  const actor = new URLSearchParams(location.search).get('actor');
  for (const select of document.querySelectorAll('select[data-filter-target="#audit-body"]')) {
    const values = new Set([...body.querySelectorAll('tr[data-actor]')].map(row => row.dataset[select.dataset.col]));
    const selected = select.dataset.col === 'actor' && actor ? 'u:' + actor : '';
    if (selected) values.add(selected);
    for (const value of [...values].sort((a,b) => a.localeCompare(b,'ru'))) {
      select.add(new Option(value.slice(2) || 'Без имени', value));
    }
    if (selected) {
      select.value = selected;
      select.dispatchEvent(new Event('change'));
    }
  }
});
