/* Screened Thought Vault: saved notes after screening and redaction. Only the redacted text is ever stored, together
 * with the verdict, finding ids, source and time. Storage is injected: localStorage on caelaralabs.com/check/,
 * chrome.storage.local (or browser.storage.local in Safari) in the extension. Powered by Caelara Labs. */
;(function (root) {
  var MAX_ITEMS = 500
  var MAX_TEXT = 20000
  function id() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 8) }
  function clean(s, n) { return String(s == null ? '' : s).slice(0, n) }
  function entry(input) {
    var r = input.result || {}
    return {
      id: input.id || id(),
      at: new Date(input.at || Date.now()).toISOString(),
      text: clean(r.redacted != null ? r.redacted : '', MAX_TEXT),
      verdict: r.verdict === 'block' || r.verdict === 'review' ? r.verdict : 'allow',
      findings: (r.findings || []).map(function (f) { return String(f.id) }).slice(0, 20),
      source: clean(input.source || 'manual', 40),
      url: /^https?:\/\//.test(String(input.url || '')) ? clean(input.url, 500) : '',
      title: clean(input.title || '', 200),
      tags: (input.tags || []).map(function (t) { return clean(t, 30) }).slice(0, 10),
    }
  }
  function add(items, input) { var e = entry(input); return { item: e, items: [e].concat(items || []).slice(0, MAX_ITEMS) } }
  // Integrity seal: a SHA-256 fingerprint of the saved note (id, time, verdict, findings and the redacted text), computed
  // on this device with Web Crypto. verify() recomputes it, so a note edited outside Caelara Shield shows as changed.
  // Tamper-evident, not tamper-proof: anyone with access to this browser's storage could recompute it.
  function canonical(x) { return [x.id, x.at, x.verdict, (x.findings || []).join(','), x.text].join('\n') }
  function sha256(s) {
    var c = root.crypto && root.crypto.subtle
    if (!c) return Promise.resolve('')
    return c.digest('SHA-256', new TextEncoder().encode(s)).then(function (b) { return Array.from(new Uint8Array(b), function (x) { return (x < 16 ? '0' : '') + x.toString(16) }).join('') })
  }
  function seal(item) { return sha256(canonical(item)).then(function (h) { var o = {}; for (var k in item) o[k] = item[k]; if (h) o.sha256 = h; return o }) }
  function verify(item) { if (!item || !item.sha256) return Promise.resolve(null); return sha256(canonical(item)).then(function (h) { return h === item.sha256 }) }
  function sealAll(items) { return Promise.all((items || []).map(function (x) { return x.sha256 ? x : seal(x) })) }
  function remove(items, itemId) { return (items || []).filter(function (x) { return x.id !== itemId }) }
  function search(items, q) {
    var t = String(q || '').toLowerCase().trim()
    if (!t) return (items || []).slice()
    return (items || []).filter(function (x) { return (x.text + ' ' + x.title + ' ' + x.url + ' ' + x.tags.join(' ') + ' ' + x.verdict).toLowerCase().indexOf(t) >= 0 })
  }
  function toMarkdown(items) {
    var lines = ['# Screened Thoughts', '', 'Exported from Caelara Shield by Caelara Labs. Text is stored redacted.', '']
    ;(items || []).forEach(function (x) {
      lines.push('## ' + (x.title || x.at.slice(0, 16).replace('T', ' ')))
      lines.push('- Saved: ' + x.at + ' · Verdict: ' + x.verdict + (x.findings.length ? ' · Findings: ' + x.findings.join(', ') : ''))
      if (x.url) lines.push('- Source: ' + x.url)
      if (x.sha256) lines.push('- SHA-256: ' + x.sha256)
      lines.push('', x.text.replace(/\n/g, '\n> ').replace(/^/, '> '), '')
    })
    lines.push('Powered by Caelara Labs · https://caelaralabs.com')
    return lines.join('\n')
  }
  function toJson(items) { return JSON.stringify({ format: 'caelara-screened-thoughts', v: 1, items: items || [] }, null, 2) }
  var api = { MAX_ITEMS: MAX_ITEMS, entry: entry, add: add, remove: remove, search: search, toMarkdown: toMarkdown, toJson: toJson, seal: seal, verify: verify, sealAll: sealAll }
  root.CaelaraVault = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
