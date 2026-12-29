// Тема применяется до первой отрисовки, иначе светлая страница мигает перед
// переключением на тёмную. Поэтому файл подключается в <head> без defer.
(function () {
  try {
    var t = localStorage.getItem('theme');
    if (t === 'dark' || (!t && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
      document.documentElement.setAttribute('data-theme', 'dark');
    }
  } catch (e) {}

  window.toggleRasadixTheme = function () {
    const root = document.documentElement;
    const dark = root.dataset.theme === 'dark';
    if (dark) root.removeAttribute('data-theme');
    else root.dataset.theme = 'dark';
    try { localStorage.setItem('theme', dark ? 'light' : 'dark'); } catch {}
  };
  document.addEventListener('DOMContentLoaded', () => {
    document.querySelector('.theme-switch')?.addEventListener('click', window.toggleRasadixTheme);
  });
})();
