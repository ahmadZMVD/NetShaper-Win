(function () {
  var params = new URLSearchParams(window.location.search);
  var root = document.documentElement;
  root.dataset.theme = params.get('theme') === 'light' ? 'light' : 'dark';
  root.dataset.glass = params.get('glass') === '0' ? '0' : '1';
})();
