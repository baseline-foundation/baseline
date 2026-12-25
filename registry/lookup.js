// Baseline Registry lookup (format baseline-registry-sealed-v1; see tools/registry_entry.py).
//
// The registry ID never leaves this page. Its name and keys are derived here with Web Crypto,
// the whole store (/registry/unlisted.json) is fetched, and the one entry is checked and opened
// locally, so the server never learns which entry was looked up. The same functions run in the
// self-test under Node, against entries the Python tool sealed.
(function (root) {
  'use strict';
  var ID = /^blr-u-[0-9a-f]{32}$/;
  var PREFIX = 'baseline-registry-v1/';
  var enc = function (s) { return new TextEncoder().encode(s); };
  var hex = function (buf) {
    return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  };
  var unhex = function (h) {
    var out = new Uint8Array(h.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  };
  var concat = function () {
    var n = 0, i, parts = arguments;
    for (i = 0; i < parts.length; i++) n += parts[i].length;
    var out = new Uint8Array(n), o = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], o); o += parts[i].length; }
    return out;
  };
  function hmac(subtle, key, msg) {
    return subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      .then(function (k) { return subtle.sign('HMAC', k, msg); })
      .then(function (b) { return new Uint8Array(b); });
  }
  function derive(subtle, id, label) { return hmac(subtle, enc(id), enc(PREFIX + label)); }

  function nameOf(subtle, id) { return derive(subtle, id, 'name').then(hex); }

  // Opens one sealed blob with the ID; rejects if the tag does not match (wrong ID or altered).
  function open(subtle, id, blob) {
    var nonce = unhex(blob.nonce);
    var ct = Uint8Array.from(atob(blob.ct), function (c) { return c.charCodeAt(0); });
    return Promise.all([derive(subtle, id, 'enc'), derive(subtle, id, 'mac')]).then(function (keys) {
      return hmac(subtle, keys[1], concat(enc(PREFIX + 'tag'), nonce, ct)).then(function (tag) {
        if (hex(tag) !== String(blob.tag)) throw new Error('That ID does not open any entry.');
        var blocks = [], i;
        for (i = 0; i * 32 < ct.length; i++) {
          var ctr = new Uint8Array(4);
          new DataView(ctr.buffer).setUint32(0, i);
          blocks.push(hmac(subtle, keys[0], concat(nonce, ctr)));
        }
        return Promise.all(blocks).then(function (bs) {
          var ks = concat.apply(null, bs), pt = new Uint8Array(ct.length);
          for (var j = 0; j < ct.length; j++) pt[j] = ct[j] ^ ks[j];
          return JSON.parse(new TextDecoder().decode(pt).replace(/ +$/, ''));
        });
      });
    });
  }

  function lookup(subtle, id, store) {
    id = String(id).trim().toLowerCase();
    if (!ID.test(id)) return Promise.reject(new Error('A registry ID looks like blr-u- followed by 32 characters 0-9 and a-f.'));
    return nameOf(subtle, id).then(function (name) {
      var blob = store && store.entries && Object.prototype.hasOwnProperty.call(store.entries, name) ? store.entries[name] : null;
      if (!blob) throw new Error('No entry has that ID. Check it with the organization that gave it to you.');
      return open(subtle, id, blob);
    });
  }

  var api = { lookup: lookup, open: open, nameOf: nameOf };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; return; }
  root.BaselineRegistry = api;

  // ---- the page -------------------------------------------------------------------------------
  function row(dl, label, value) {
    var dt = document.createElement('dt'); dt.textContent = label;
    var dd = document.createElement('dd');
    if (value instanceof Node) dd.appendChild(value); else dd.textContent = value;
    dl.appendChild(dt); dl.appendChild(dd);
  }
  function show(out, e) {
    var s = e.summary || {};
    var today = new Date().toISOString().slice(0, 10);
    var dl = document.createElement('dl');
    var tier = document.createElement('span');
    tier.className = 'tier';
    if (e.tier === 'attested' || e.tier === 'certified') tier.classList.add(e.tier);
    tier.textContent = String(e.tier);
    var t = document.createElement('span'); t.appendChild(tier);
    t.appendChild(document.createTextNode(' (self-run and self-reported)'));
    row(dl, 'Tier', t);
    row(dl, 'Results', s.satisfied + ' satisfied, ' + s.exceptions + ' exception(s), ' + s.deviations_accepted +
      ' deviation(s) accepted, ' + s.not_applicable + ' not applicable, ' + s.awaiting_attestation +
      ' awaiting attestation, ' + s.not_tested + ' not tested, ' + s.no_check_defined + ' no check defined, of ' +
      s.controls + ' controls');
    row(dl, 'Run', e.run_on + ', ' + e.executor_type + '; registered ' + e.registered_on);
    row(dl, 'Versions', 'protocol ' + e.protocol_version + ', crosswalk ' + e.crosswalk_version + ' (' + e.crosswalk_status + ')');
    row(dl, 'Stale after', e.stale_after + ((e.stale_after || '') < today ? ' (stale)' : ''));
    var code = document.createElement('code'); code.textContent = String(e.artifact_sha256);
    row(dl, 'Record SHA-256', code);
    out.textContent = '';
    out.appendChild(dl);
  }
  document.addEventListener('DOMContentLoaded', function () {
    var form = document.getElementById('lookup');
    if (!form) return;
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var out = document.getElementById('found');
      var input = document.getElementById('rid');
      if (!(window.crypto && crypto.subtle)) { out.textContent = 'This browser cannot open entries here.'; return; }
      out.textContent = 'Looking up…';
      fetch('/registry/unlisted.json', { cache: 'no-store' }).then(function (r) {
        if (!r.ok) throw new Error('The Registry could not be fetched (' + r.status + ').');
        return r.json();
      }).then(function (store) { return lookup(crypto.subtle, input.value, store); })
        .then(function (e) { show(out, e); })
        .catch(function (err) { out.textContent = String(err.message || err); });
    });
  });
})(this);
