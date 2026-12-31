(function () {
  const panel = document.querySelector('.ops[data-table]');
  if (!panel) return;
  const target = panel.dataset.table;
  const body = document.querySelector(target);
  const selector = panel.querySelector('[data-choice-select]');
  const choices = panel.querySelectorAll('[data-choice]');
  const controls = panel.querySelectorAll('[data-filter-target]');
  const protocol = panel.querySelector('[data-col="type"]');
  if (protocol) {
    const types = new Set([...body.querySelectorAll('[data-type]')].map(r => r.dataset.type));
    for (const type of types) protocol.add(new Option(type.toUpperCase(), type));
  }
  function update() {
    selector.dataset.col = selector.value === 'open' ? 'open' : 'status';
    window.tableFilters.apply(target);
  }
  choices.forEach(button => button.addEventListener('click', () => {
    selector.value = button.dataset.choice;
    update();
  }));
  panel.querySelector('[data-clear]').addEventListener('click', () => {
    controls.forEach(c => c.value = c.tagName === 'SELECT' ? 'all' : '');
    update();
  });
  selector.addEventListener('change', () => {
    selector.dataset.col = selector.value === 'open' ? 'open' : 'status';
  }, true);
  body.addEventListener('table:filtered', ({detail}) => {
    choices.forEach(b => b.setAttribute('aria-pressed', b.dataset.choice === selector.value));
    panel.querySelector('[data-shown]').textContent = detail.shown + ' из ' + detail.total;
    panel.querySelector('[data-no-match]').hidden = detail.total === 0 || detail.shown > 0;
  });
  document.addEventListener('DOMContentLoaded', update);

  const rank = document.getElementById('latency-rank');
  if (!rank) return;
  const rows = [...body.querySelectorAll('[data-status="up"]')].sort((a,b) => b.dataset.ms - a.dataset.ms).slice(0,5);
  if (rows.length) rank.replaceChildren();
  rows.forEach(row => {
    const line = document.createElement('div'), label = document.createElement('span');
    const bar = document.createElement('i'), fill = document.createElement('i');
    label.textContent = row.querySelector('b').textContent;
    label.title = label.textContent;
    fill.style.width = 100 * row.dataset.ms / Math.max(1, rows[0].dataset.ms) + '%';
    bar.append(fill);
    line.append(label, bar, row.dataset.ms);
    rank.append(line);
  });
  const readout = document.getElementById('hour-readout');
  const bins = panel.querySelectorAll('.sm-history span');
  function select(bin) {
    bins.forEach(b => b.classList.toggle('picked', b === bin));
    readout.textContent = bin.getAttribute('aria-label');
  }
  bins.forEach(bin => {
    for (const event of ['pointerenter','focus','click']) bin.addEventListener(event, () => select(bin));
  });
  if (bins.length) select(bins[bins.length - 1]);
})();
