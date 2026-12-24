(() => {
  const { pairing, seconds } = document.querySelector('main').dataset;
  const deadline = Date.now() + Number(seconds) * 1000;
  const remaining = document.getElementById('remaining');
  const renew = document.getElementById('renew');
  const cancel = document.getElementById('cancel');
  let stopped = false;

  function resume() {
    stopped = true;
    HTMLFormElement.prototype.submit.call(document.querySelector('form'));
  }
  function finish(message) {
    stopped = true;
    document.querySelector('output').hidden = true;
    document.getElementById('instructions').hidden = true;
    remaining.textContent = message;
    renew.hidden = false;
  }
  function request(value) {
    return fetch(location.pathname, {
      method: 'POST', headers: { 'X-Scimtest-Pairing': value },
      redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(5000)
    });
  }
  cancel.onclick = () => {
    finish('Sign-in canceled. You can close this tab.');
    cancel.hidden = renew.hidden = true;
    request('cancel ' + pairing).catch(() => {});
  };
  renew.onclick = resume;
  function tick() {
    if (stopped) return;
    const left = Math.ceil((deadline - Date.now()) / 1000);
    if (left <= 0) return finish('Code expired.');
    remaining.textContent = 'Expires in ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0');
    setTimeout(tick, 500);
  }
  async function poll() {
    if (stopped) return;
    try {
      const response = await request(pairing);
      if (stopped) return;
      if (response.status === 204) return resume();
      if (response.status === 410) return finish('Code expired or cookies unavailable.');
      if (response.status === 403) return finish('Sign-in is limited to the network running scimtest.');
    } catch { /* Retry transient tunnel failures until the code expires. */ }
    setTimeout(poll, 1500);
  }
  tick();
  setTimeout(poll, 1000);
})();
