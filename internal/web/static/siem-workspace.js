(function () {
  'use strict';
  function load(key) {
    try { return JSON.parse(localStorage.getItem(key)); } catch { return null; }
  }
  function save(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private window */ }
  }
  const search = document.getElementById('timeline-search');
  if (search) {
    const list = document.querySelector('.case-time');
    const entries = Array.from(list.children);
    const sort = document.getElementById('timeline-sort');
    let reversed = false;
    sort.addEventListener('click', () => {
      entries.reverse().forEach(entry => list.append(entry));
      reversed = !reversed;
      sort.textContent = reversed ? 'Сначала старые' : 'Сначала новые';
    });
    function filterTimeline() {
      const term = search.value.toLowerCase().trim();
      let count = 0;
      for (const entry of entries) {
        entry.hidden = !entry.textContent.toLowerCase().includes(term);
        if (!entry.hidden) count++;
      }
      document.getElementById('timeline-count').textContent = count + ' из ' + entries.length;
    }
    search.addEventListener('input', filterTimeline);
    filterTimeline();
  }
  const inventory = document.querySelector('[data-inventory-user]');
  if (inventory) {
    const key = 'rs-patch-filter-' + inventory.dataset.inventoryUser;
    const filter = document.getElementById('device-filter');
    filter.value = load(key) || 'all';
    if (!filter.value) filter.value = 'all';
    function update() {
      let count = 0;
      inventory.querySelectorAll('[data-device-tags]').forEach(row => {
        row.hidden = filter.value !== 'all' && !row.dataset.deviceTags.split(' ').includes(filter.value);
        if (!row.hidden) count++;
      });
      document.getElementById('visible-count').textContent = 'Видно устройств · ' + count;
      save(key, filter.value);
    }
    filter.addEventListener('change', update);
    update();
    inventory.querySelectorAll('[data-preview]').forEach(button => {
      button.addEventListener('click', () => document.getElementById(button.dataset.preview).showModal());
    });
  }
})();

(function () {
  const panel = document.getElementById('widgets');
  if (!panel) return;
  const readout = panel.querySelector('#incident-hour');
  if (readout) {
    const bins = panel.querySelectorAll('.ic-bin');
    const peak = panel.querySelector('.ic-peak') || bins[0];
    const show = bin => { readout.textContent = bin.getAttribute('aria-label'); };
    if (peak) show(peak);
    bins.forEach(bin => {
      bin.addEventListener('focus', () => show(bin));
      bin.addEventListener('pointerenter', () => show(bin));
    });
  }
  const input = panel.querySelector('#incident-search');
  if (!input) return;
  const entries = [...panel.querySelectorAll('.ic-entry')];
  function filterIncidents() {
    const query = input.value.trim().toLowerCase();
    let shown = 0;
    for (const entry of entries) {
      entry.hidden = !entry.textContent.toLowerCase().includes(query);
      if (!entry.hidden) shown++;
    }
    panel.querySelector('#incident-count').textContent = shown+' из '+entries.length+' на странице';
    panel.querySelector('#incident-none').hidden = shown > 0;
  }
  input.addEventListener('input', filterIncidents);
  filterIncidents();
})();
