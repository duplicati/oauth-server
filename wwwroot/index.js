// Starts the login directly if the page was requested with a redirect id.
// The id is validated server-side against the known provider ids.
document.addEventListener('DOMContentLoaded', function () {
  var redirectId = document.body.getAttribute('data-redirect-id');
  if (!redirectId)
    return;

  var buttons = document.querySelectorAll('a[data-provider-id]');
  for (var i = 0; i < buttons.length; i++) {
    var el = buttons[i];
    if (el.getAttribute('data-provider-id') !== redirectId)
      continue;

    document.getElementById('normal-login').hidden = true;
    document.getElementById('fast-login').hidden = false;
    document.getElementById('fast-login-text').textContent =
      'Redirecting to ' + el.getAttribute('data-provider-display') + ' for login ...';
    window.location.href = el.getAttribute('href');
    return;
  }
});
