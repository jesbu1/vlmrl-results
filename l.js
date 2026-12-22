/* Loader of the encrypted site (scripts/results_site_crypt.py): asks for the passphrase, derives the keys with
   WebCrypto (PBKDF2-SHA256, the bundle's salt and iteration count), then decrypts each page and file on demand
   (AES-256-GCM, its path as additional data) and renders the same pages as the localhost site. "Remember on this
   device" keeps the derived key bytes (never the passphrase) in localStorage; "Forget" removes them. */
(() => {
  'use strict';
  const te = new TextEncoder(), td = new TextDecoder();
  const $ = (s) => document.querySelector(s);
  let K = null;                       // {aes, mac}
  let cssDone = false, current = null, appJs = null;
  const cache = new Map();            // path -> Promise<ArrayBuffer>
  const blobs = new Map();            // path -> Promise<blob URL>
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  let P = null;                       // p.json: {v, i, s}

  async function keysFrom(raw) {
    const aes = await crypto.subtle.importKey('raw', raw.slice(0, 32), { name: 'AES-GCM' }, false, ['decrypt']);
    const mac = await crypto.subtle.importKey('raw', raw.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const kdf = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveBits']);
    return { aes, mac, kdf };
  }
  async function derive(pass) {
    const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(P.s), iterations: P.i }, base, 512);
    return new Uint8Array(bits);
  }
  async function nameOf(path) {
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', K.mac, te.encode('name:' + path)));
    return Array.from(sig.slice(0, 12), (x) => x.toString(16).padStart(2, '0')).join('') + '.bin';
  }
  function get(path) {
    if (!cache.has(path)) {
      cache.set(path, (async () => {
        const r = await fetch('b/' + await nameOf(path));
        if (!r.ok) throw new Error('missing');
        const buf = new Uint8Array(await r.arrayBuffer());
        return crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12), additionalData: te.encode(path) }, K.aes, buf.slice(12));
      })());
    }
    return cache.get(path);
  }
  const TYPES = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', mp4: 'video/mp4', svg: 'image/svg+xml', js: 'text/javascript', css: 'text/css' };
  function blobUrl(path) {
    if (!blobs.has(path)) {
      blobs.set(path, get(path).then((buf) => URL.createObjectURL(new Blob([buf], { type: TYPES[path.split('.').pop()] || 'application/octet-stream' }))));
    }
    return blobs.get(path);
  }

  // ------------------------------------------------------------------ routing: #p=<page>&a=<anchor>
  function route() {
    const h = new URLSearchParams(location.hash.slice(1));
    return { page: h.get('p') || 'index.html', anchor: h.get('a') || '' };
  }
  function go(page, anchor) {
    const h = '#p=' + encodeURIComponent(page) + (anchor ? '&a=' + encodeURIComponent(anchor) : '');
    if (location.hash === h) show(); else location.hash = h;
  }
  window.RSEnc = {
    anchor: {
      get: () => route().anchor,
      set: (a) => history.replaceState(null, '', '#p=' + encodeURIComponent(route().page) + (a ? '&a=' + encodeURIComponent(a) : '')),
    },
    img: (el, path) => { el.dataset.esrc = path; watch(el); },
    url: (path) => blobUrl(path),                                   // a decrypted file as a blob URL (clips, scripts)
    text: async (path) => td.decode(await get(path)),               // a decrypted text file (label records)
    // 32 bytes for another use of the passphrase (the comments); they reveal nothing about the page keys, or back
    secret: async (label) => new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode(label) }, K.kdf, 256)),
  };

  // ------------------------------------------------------------------ media, lazily
  const io = 'IntersectionObserver' in window ? new IntersectionObserver((entries) => {
    for (const e of entries) if (e.isIntersecting) { io.unobserve(e.target); load(e.target); }
  }, { rootMargin: '600px' }) : null;
  function load(el) {
    const p = el.dataset.esrc;
    if (!p) return;
    blobUrl(p).then((u) => { el.src = u; }).catch(() => { el.alt = '(missing)'; });
  }
  function watch(el) { if (io) io.observe(el); else load(el); }

  // ------------------------------------------------------------------ rendering
  async function show() {
    const { page, anchor } = route();
    if (page !== current) {
      let html;
      try { html = td.decode(await get(page)); } catch (e) { html = null; }
      if (html === null) { go('index.html'); return; }
      const doc = new DOMParser().parseFromString(html, 'text/html');
      if (!cssDone) {
        const st = document.createElement('style');
        st.textContent = td.decode(await get('static/style.css'));
        document.head.appendChild(st);
        cssDone = true;
      }
      try {
        const t = new URLSearchParams(location.search).get('theme') || localStorage.getItem('theme');
        if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
      } catch (e) { /* private mode */ }
      document.title = doc.title;
      document.body.className = '';
      for (const a of Array.from(document.body.attributes)) document.body.removeAttribute(a.name);
      for (const a of Array.from(doc.body.attributes)) document.body.setAttribute(a.name, a.value);
      document.body.innerHTML = doc.body.innerHTML;
      addForget();
      document.querySelectorAll('img[data-esrc]').forEach(watch);
      current = page;
      if (!appJs) appJs = await blobUrl('static/app.js');
      const s = document.createElement('script');
      s.src = appJs;
      document.body.appendChild(s);
      await new Promise((r) => { s.onload = r; s.onerror = r; });
    }
    if (anchor) {
      const el = document.getElementById(anchor);
      if (el) el.scrollIntoView();
    } else {
      window.scrollTo(0, 0);
    }
  }
  document.addEventListener('click', (ev) => {
    const a = ev.target.closest && ev.target.closest('a[href]');
    if (!a || !K) return;
    const href = a.getAttribute('href');
    let m = href.match(/^([A-Za-z0-9_\-]+\.html)(?:\?[^#]*)?(?:#(.*))?$/);
    if (m) { ev.preventDefault(); go(m[1], m[2] || ''); return; }
    m = href.match(/^#(.+)$/);
    if (m) { ev.preventDefault(); go(current || 'index.html', m[1]); }
  }, true);
  window.addEventListener('hashchange', () => { if (K) show(); });

  function addForget() {
    if (!localStorage.getItem(storeKey())) return;
    const b = document.createElement('button');
    b.className = 'forget';
    b.type = 'button';
    b.textContent = 'Forget this device';
    b.addEventListener('click', () => {
      for (const k of Object.keys(localStorage)) if (k.startsWith('rs-')) localStorage.removeItem(k);
      sessionStorage.clear();
      location.hash = ''; location.reload();
    });
    document.body.appendChild(b);
  }
  const storeKey = () => 'rs-key-' + (P ? P.s : '');

  async function unlockWith(raw, remember) {
    K = await keysFrom(raw);
    try {
      await get('\u0000verify');
    } catch (e) {
      K = null; cache.clear();
      return false;
    }
    if (remember) localStorage.setItem(storeKey(), b64(raw));
    await show();
    return true;
  }

  async function start() {
    const msg = $('#msg');
    if (window.top !== window.self) {              // so no other site can lay its own page over the buttons here
      document.body.textContent = 'This page cannot be opened inside another page.';
      return;
    }
    let ready;
    const loaded = new Promise((r) => { ready = r; });
    // attached at once, so a submit before p.json has loaded never reloads the page
    $('#lock').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const pass = $('#pass').value;
      if (!pass) return;
      msg.className = 'msg';
      msg.textContent = 'Unlocking…';
      $('#go').disabled = true;
      if (!(await loaded)) { $('#go').disabled = false; return; }
      const raw = await derive(pass);
      $('#pass').value = '';
      const ok = await unlockWith(raw, $('#remember').checked);
      if (!ok) {
        msg.className = 'msg err';
        msg.textContent = 'That passphrase is not right.';
        $('#go').disabled = false;
        $('#pass').focus();
      }
    });
    try {
      P = await (await fetch('p.json')).json();
    } catch (e) {
      msg.textContent = 'This page has to be opened from a web server (the browser blocks reading its files from disk).';
      msg.className = 'msg err';
      ready(false);
      return;
    }
    const saved = localStorage.getItem(storeKey());
    if (saved && await unlockWith(unb64(saved), false)) { ready(true); return; }
    if (saved) localStorage.removeItem(storeKey());
    ready(true);
  }
  start();
})();
