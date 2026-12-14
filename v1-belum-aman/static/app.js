// Semua script eksternal (kompatibel dengan Content-Security-Policy "script-src 'self'")
document.querySelectorAll('[data-w]').forEach(function (el) {
  var w = el.getAttribute('data-w');
  requestAnimationFrame(function () { el.style.width = w + '%'; });
});

document.querySelectorAll('form[data-confirm]').forEach(function (f) {
  f.addEventListener('submit', function (e) {
    if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
  });
});

document.querySelectorAll('textarea[data-counter]').forEach(function (t) {
  var out = t.parentElement.querySelector('.counter');
  var max = t.getAttribute('maxlength');
  function upd() { out.textContent = t.value.length + ' / ' + max + ' karakter'; }
  t.addEventListener('input', upd); upd();
});

setTimeout(function () {
  document.querySelectorAll('.flash.ok').forEach(function (f) { f.classList.add('hide'); });
}, 4000);
