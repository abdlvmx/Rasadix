(function () {
  document.getElementById('rep-print').onclick = () => window.print();
  const day = document.getElementById('rep-day');
  const bars = document.querySelectorAll('.rep-plot button');
  for (const bar of bars) {
    bar.onclick = () => {
      for (const item of bars) item.setAttribute('aria-pressed', String(item === bar));
      day.textContent = bar.getAttribute('aria-label');
    };
  }
  const metric = document.getElementById('rep-metric');
  const chart = document.getElementById('rep-load');
  const rows = [...document.querySelectorAll('#rep-devices tr[data-cpu]')];
  function draw() {
    chart.replaceChildren();
    if (!rows.length) chart.textContent = 'Нет доступных устройств';
    const value = row => Number(row.dataset[metric.value]);
    for (const row of rows.sort((a,b) => value(b)-value(a)).slice(0,5)) {
      const link = row.querySelector('a').cloneNode(true);
      const label = document.createElement('span');
      label.textContent = link.textContent;
      const meter = document.createElement('progress');
      meter.className = 'jobs-meter';
      meter.max = 100;
      meter.value = value(row);
      meter.setAttribute('aria-label', metric.selectedOptions[0].textContent);
      link.replaceChildren(label, meter, value(row).toFixed(1)+'%');
      chart.append(link);
    }
  }
  metric.onchange = draw;
  draw();
})();
