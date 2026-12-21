let authEpoch = 0;
let activePollAbort = null;
let refreshQueued = false;

function resetPollState() {
  authEpoch += 1;
  refreshing = false;
  refreshQueued = false;
  if (activePollAbort) {
    activePollAbort.abort();
    activePollAbort = null;
  }
}

function locked(message) {
  resetPollState();
  for (const dialog of document.querySelectorAll('dialog')) {
    if (dialog.open) {
      try {
        dialog.close();
      } catch {
        dialog.open = false;
      }
    }
  }
  $('workspace').hidden = true;
  $('locked').hidden = false;
  $('logout').hidden = true;
  saveStoredAuth('', '');
  if (message) $('login-message').textContent = message;
}

async function api(path, body, signal) {
  const reqEpoch = authEpoch;
  const options = {
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'error',
    headers: {},
  };
  if (signal) options.signal = signal;
  if (session) {
    options.headers['X-Reach-Session'] = session;
  }
  if (body !== undefined) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    if (csrf) {
      options.headers['X-Reach-CSRF'] = csrf;
    }
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const text = await response.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!response.ok) {
    if (response.status === 401 && !signal?.aborted && reqEpoch === authEpoch) {
      locked(data.error);
    }
    throw new Error(data.error || '请求失败');
  }
  return data;
}

function extractTicketFromHash() {
  const ticket = new URLSearchParams(location.hash.slice(1)).get('ticket');
  if (location.hash) {
    history.replaceState(null, '', location.pathname);
  }
  return ticket;
}

async function bootstrapAuth() {
  const ticket = extractTicketFromHash();
  if (ticket) {
    try {
      const data = await api('/api/login', { ticket });
      resetPollState();
      saveStoredAuth(data.session, data.csrf);
    } catch (err) {
      locked(err.message);
      return false;
    }
  }
  return true;
}
