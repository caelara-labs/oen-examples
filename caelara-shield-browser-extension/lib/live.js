/* Optional live screening with a Caelara key (POST /v1/shield/prompt with redact, plus POST /v1/shield/output).
 * Only used when the person has saved a key; the local engine always runs first. Powered by Caelara Labs. */
;(function (root) {
  var HOST = 'https://shield.caelaralabs.com'
  var ORDER = { allow: 0, review: 1, block: 2 }
  function worst(a, b) { return ORDER[b] > ORDER[a] ? b : a }
  function post(fetchImpl, key, path, body) {
    return fetchImpl(HOST + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Caelara-Key': key }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, status: r.status, data: j } }, function () { return { ok: false, status: r.status } }) })
      .catch(function () { return { ok: false, status: 0 } })
  }
  function screenLive(text, key, fetchImpl) {
    var f = fetchImpl || root.fetch.bind(root)
    return Promise.all([post(f, key, '/v1/shield/prompt', { text: text, redact: true }), post(f, key, '/v1/shield/output', { output: text })]).then(function (r) {
      var p = r[0], o = r[1]
      if (!p.ok) return { ok: false, status: p.status }
      var verdict = p.data.verdict
      if (o.ok && o.data && o.data.verdict) verdict = worst(verdict, o.data.verdict)
      return { ok: true, verdict: verdict, findings: (p.data.findings || []).concat(o.ok ? o.data.findings || [] : []), redacted: typeof p.data.sanitized_text === 'string' ? p.data.sanitized_text : null, receipt: p.data.audit_receipt ? p.data.audit_receipt.hash : null, engine: 'live' }
    })
  }
  var api = { HOST: HOST, screenLive: screenLive, worst: worst }
  root.CaelaraLive = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
