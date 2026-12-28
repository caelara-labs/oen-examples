/* Caelara Shield extension: the signed ON / OFF state and the rulepack integrity check. Powered by Caelara Labs.
 * State: { on, at, sig } in storage.local, where sig is an HMAC by a per-install key that cannot be read out (non-extractable,
 * kept in IndexedDB). A record changed by anything else fails verification and reads as ON, so a page or another extension
 * cannot quietly turn Shield off. Only a real click in the popup or on the Shield notice page writes OFF.
 * Rulepack: the version is the first 16 hex of the SHA-256 of the canonical rule set, so the pack is checked offline before use. */
;(function () {
  var api = globalThis.browser || globalThis.chrome
  var enc = new TextEncoder()
  var hex = function (b) { return Array.prototype.map.call(new Uint8Array(b), function (x) { return ('0' + x.toString(16)).slice(-2) }).join('') }
  function idbKey() {
    return new Promise(function (res, rej) {
      var r = indexedDB.open('caelara-shield-ext', 1)
      r.onupgradeneeded = function () { r.result.createObjectStore('k') }
      r.onerror = function () { rej(r.error) }
      r.onsuccess = function () {
        var db = r.result, g = db.transaction('k', 'readonly').objectStore('k').get('presence')
        g.onsuccess = function () {
          if (g.result) return res(g.result)
          crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']).then(function (key) {
            var p = db.transaction('k', 'readwrite').objectStore('k').put(key, 'presence')
            p.onsuccess = function () { res(key) }; p.onerror = function () { rej(p.error) }
          }, rej)
        }
        g.onerror = function () { rej(g.error) }
      }
    })
  }
  var bytes = function (s) { return enc.encode('caelara-shield|' + (s.on ? 'on' : 'off') + '|' + s.at) }
  var get = function (k) { return new Promise(function (res) { api.storage.local.get(k, function (v) { res((v || {})[k]) }) }) }
  var put = function (o) { return new Promise(function (res) { api.storage.local.set(o, res) }) }

  var G = {
    readState: function () {
      return get('shieldState').then(function (s) {
        if (!s || typeof s.sig !== 'string') return { on: true, fresh: !s }
        return idbKey().then(function (key) {
          var sig = new Uint8Array(s.sig.match(/../g).map(function (h) { return parseInt(h, 16) }))
          return crypto.subtle.verify('HMAC', key, sig, bytes(s)).then(function (ok) { return ok ? { on: !!s.on } : { on: true, tampered: true } })
        }).catch(function () { return { on: true, tampered: true } })
      })
    },
    writeState: function (on) {
      var s = { on: !!on, at: new Date().toISOString() }
      return idbKey().then(function (key) { return crypto.subtle.sign('HMAC', key, bytes(s)) }).then(function (sig) { s.sig = hex(sig); return put({ shieldState: s }).then(function () { return s }) })
    },
    canonical: function c(v) { return Array.isArray(v) ? '[' + v.map(c).join(',') + ']' : v && typeof v === 'object' ? '{' + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ':' + c(v[k]) }).join(',') + '}' : JSON.stringify(v) },
    // Returns the pack when its version matches the SHA-256 of its own content, otherwise null (an unverified pack is never
    // applied). Current packs cover { rules, iocs, immune }; a pack without lists covers its rules only.
    verifyRulepack: function (pack) {
      if (!pack || !pack.rules || typeof pack.version !== 'string') return Promise.resolve(null)
      var content = pack.iocs || pack.immune ? { rules: pack.rules, iocs: pack.iocs || { domains: [], file_sha256: [] }, immune: pack.immune || { dna: [] } } : pack.rules
      return crypto.subtle.digest('SHA-256', enc.encode(G.canonical(content))).then(function (d) { return hex(d).slice(0, 16) === pack.version ? pack : null })
    },
  }
  globalThis.CaelaraGuard = G
})()
