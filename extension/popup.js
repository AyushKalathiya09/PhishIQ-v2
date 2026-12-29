const $ = (id) => document.getElementById(id);

chrome.storage.local.get(['server', 'token']).then(({ server = '', token = '' }) => {
  $('server').value = server;
  $('token').value = token;
  if (!token) document.querySelector('details').open = true;
});

$('save').addEventListener('click', async () => {
  const server = $('server').value.trim().replace(/\/+$/, '');
  const local = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(server);
  if (!server.startsWith('https://') && !local) {
    $('result').textContent = 'The site address must start with https://';
    return;
  }
  await chrome.storage.local.set({ server, token: $('token').value.trim() });
  $('result').textContent = 'Saved.';
});

$('check').addEventListener('click', async () => {
  const out = $('result');
  $('reasons').replaceChildren();
  out.className = '';
  const { server, token } = await chrome.storage.local.get(['server', 'token']);
  if (!server || !token) { out.textContent = 'Add the site address and token in Settings.'; return; }
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!/^https?:/.test(tab?.url || '')) { out.textContent = 'This page cannot be checked.'; return; }
  out.textContent = 'Checking…';
  try {
    const response = await fetch(`${server}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ url: tab.url }),
    });
    const data = await response.json();
    if (!response.ok) { out.textContent = data.error || 'The check failed.'; return; }
    out.textContent = `${data.risk} (${data.score}/100)`;
    out.className = data.risk.split(' ')[0];
    data.reasons.forEach((reason) => {
      const li = document.createElement('li');
      li.textContent = reason;
      $('reasons').append(li);
    });
  } catch {
    out.textContent = 'Could not reach your PhishIQ site.';
  }
});
