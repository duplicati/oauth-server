// Reports the AuthID to the window that opened the login, and checks if it has been fetched
(function () {
  var authId = document.getElementById('auth-token').textContent;

  if (window.opener && !window.opener.closed) {
    window.opener.postMessage('authid:' + authId, '*');
  }

  if (authId == null || authId == '' || authId == 'None')
    return;

  var countDown = 30;
  var recheck = function () {
    countDown--;
    if (countDown <= 0)
      return;

    fetch('/token-state?token=' + encodeURIComponent(authId))
      .then(function (resp) { return resp.json(); })
      .then(function (data) {
        if (data.success) {
          document.getElementById('auto-id').hidden = false;
        } else {
          setTimeout(recheck, 1000);
        }
      })
      .catch(function () {
        setTimeout(recheck, 1000);
      });
  };

  setTimeout(recheck, 3000);
})();
