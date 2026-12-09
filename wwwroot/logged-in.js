// Reports the AuthID to the window that opened the login
(function () {
  var authId = document.getElementById('auth-token').textContent;

  if (window.opener && !window.opener.closed) {
    window.opener.postMessage('authid:' + authId, '*');
  }
})();
