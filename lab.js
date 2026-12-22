(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const help = {
    1: 'Task 1: Generate a key pair. Finish the message with your name, then Sign. Capture the message, public key and signature.',
    2: 'Task 2: Fill from the Sign panel and Verify. Capture the green result with all three inputs visible.',
    3: 'Task 3: In the Verify panel, change exactly ONE character of the message and Verify again. Write your explanation. Capture the red result and your explanation together.'
  };
  let task = 1, signed = null;
  function setTask(n) {
    task = n;
    document.querySelectorAll('[data-task]').forEach((b) => b.setAttribute('aria-pressed', String(+b.dataset.task === n)));
    $('sign-panel').hidden = n !== 1;
    $('verify-panel').hidden = n === 1;
    $('note-box').hidden = n !== 3;
    $('sign-status').textContent = n === 1 ? help[1] : '';
    $('task-help').textContent = help[n];
    $('verify-title').textContent = n === 3 ? 'Anyone: verify a tampered certificate' : 'Anyone: verify a certificate';
    $('verdict').textContent = ''; $('verdict').className = 'verdict';
    if (n === 3 && !$('vmsg').value && signed) fill();
  }
  function fill() { if (!signed) { $('verdict').className = 'verdict bad'; $('verdict').textContent = 'Sign a message in Task 1 first.'; return; } $('vmsg').value = signed.msg; $('vpub').value = signed.pub; $('vsig').value = signed.sig; }
  $('gen').addEventListener('click', () => {
    const b = new Uint8Array(32); crypto.getRandomValues(b);
    const k = hx(b); const d = derive(k); if (!d) return $('gen').click();
    $('priv').value = k; $('pub').value = d.pub; $('sig').value = ''; signed = null;
    $('sign-status').textContent = 'New key pair ready. Only the public key will ever leave this panel.';
  });
  $('sign').addEventListener('click', () => {
    const k = $('priv').value, m = $('msg').value;
    if (!k) { $('sign-status').textContent = 'Generate a key pair first.'; return; }
    if (!/Certificate 2026 issued to \S/.test(m)) { $('sign-status').textContent = 'Finish the message with your name, e.g. “Certificate 2026 issued to Asha Rao”.'; return; }
    const sig = ecSign(k, m); $('sig').value = sig; signed = { msg: m, pub: $('pub').value, sig };
    $('sign-status').textContent = `Signed. SHA-256 of the message was signed with the private key. Signature: ${sig.length / 2} bytes (r ‖ s).`;
  });
  $('msg').addEventListener('input', () => { $('sig').value = ''; signed = null; });
  $('fill').addEventListener('click', fill);
  $('verify').addEventListener('click', () => {
    const m = $('vmsg').value, p = $('vpub').value.trim().toLowerCase(), s = $('vsig').value.trim().toLowerCase();
    const ok = ecVerify(p, m, s);
    $('verdict').className = 'verdict ' + (ok ? 'good' : 'bad');
    let why = '';
    if (!ok && signed) {
      if (m !== signed.msg && p === signed.pub && s === signed.sig) why = ` The message differs from the signed one (${diffNote(signed.msg, m)}), so its SHA-256 hash differs and the signature no longer matches.`;
      else if (p !== signed.pub) why = ' The public key is not the one that matches the signing key.';
      else if (s !== signed.sig) why = ' The signature was changed.';
    }
    $('verdict').textContent = ok
      ? `✓ Valid signature. This exact message was signed by the private key matching this public key.`
      : `✗ Invalid signature.${why}`;
  });
  function diffNote(a, b) { let i = 0; while (i < a.length && a[i] === b[i]) i++; const was = a[i] ?? '(nothing)', now = b[i] ?? '(nothing)'; return `position ${i + 1}: “${was}” → “${now}”`; }
  $('note').addEventListener('input', () => { $('count').textContent = ($('note').value.trim().match(/\S+/g) || []).length; });
  document.querySelectorAll('[data-task]').forEach((b) => b.addEventListener('click', () => setTask(+b.dataset.task)));
  setTask(1);
})();
