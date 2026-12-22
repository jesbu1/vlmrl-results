/* Where GitHub's sign-in comes back to (opened by collab.js in a small window, or in the same tab). It trades the
   one-time code and the secret this browser kept for a session, stores it for the open pages, and closes itself. */
(async () => {
  'use strict';
  const say = (t) => { document.querySelector('#msg').textContent = t; document.querySelector('#back').hidden = false; };
  const WHY = { list: 'This GitHub account is not on the list of people for this site. Ask the owner to add you.', expired: 'The sign-in took too long. Try again.',
    cancelled: 'The sign-in was cancelled.', github: 'GitHub did not confirm the sign-in. Try again.', secret: 'GitHub does not accept the service\u2019s client secret. The owner has to store it again.', account: 'This username now belongs to another GitHub account. Ask the owner.' };
  const q = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, '', location.pathname);            // the code does not stay in the address or history
  if (q.get('error')) { say((WHY[q.get('error')] || 'The sign-in did not work. Try again.') + (q.get('why') ? ` (${q.get('why').slice(0, 60)})` : '')); return; }
  const mine = JSON.parse(localStorage.getItem('rs-signin') || 'null');
  localStorage.removeItem('rs-signin');
  if (!mine || !q.get('code')) { say('This sign-in was not started in this browser. Start again from the site.'); return; }
  try {
    const r = await fetch(mine.url + '/auth/token', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: q.get('code'), verifier: mine.verifier }) });
    const d = await r.json();
    if (!r.ok) { say(d.message || WHY.expired); return; }
    localStorage.setItem('rs-session', JSON.stringify({ url: mine.url, token: d.token, login: d.login, expires: d.expires }));
    say(`Signed in as ${d.login}. You can close this window.`);
    window.close();
  } catch (e) { say('The comments service cannot be reached. Try again later.'); }
})();
