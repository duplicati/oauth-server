// Reports the AuthID to the window that opened the login.
// The AuthID is only sent to the origin that opened the login, which the browser enforces,
// and only after the user has confirmed that origin.
(function () {
  var authId = document.getElementById('auth-token').textContent;
  var origin = document.body.getAttribute('data-opener-origin');

  // Without a known origin, the AuthID can only be copied from this page
  if (!origin || !window.opener || window.opener.closed)
    return;

  var confirmBox = document.getElementById('send-confirm');
  var send = function () {
    if (window.opener && !window.opener.closed)
      window.opener.postMessage('authid:' + authId, origin);

    confirmBox.hidden = true;
    document.getElementById('sent-origin').textContent = origin;
    document.getElementById('send-done').hidden = false;
  };

  document.getElementById('send-origin').textContent = origin;
  document.getElementById('send-button').addEventListener('click', send);
  confirmBox.hidden = false;
})();
