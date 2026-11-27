// confirm.js replaces inline onsubmit="return confirm(...)" attributes so the
// Content-Security-Policy can stay strict (script-src 'self'). Any <form
// data-confirm="message"> asks before submitting.
document.addEventListener('submit', function (event) {
  var form = event.target;
  var message = form.getAttribute('data-confirm');
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});