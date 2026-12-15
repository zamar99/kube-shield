// Runs before first paint (loaded in <head>) so there is no flash. Saved choice wins; otherwise follow the OS.
(function () {
  var saved = null;
  try { saved = localStorage.getItem('ks-theme'); } catch (e) { /* storage blocked */ }
  var q = new URLSearchParams(location.search).get('theme');
  var theme = (q === 'dark' || q === 'light') ? q : (saved === 'dark' || saved === 'light') ? saved
    : (window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.dataset.theme = theme;
})();
