/* Caelara Shield content script (Powered by Caelara Labs): removes hidden page text that tries to instruct a browsing agent.
 * Only text a person cannot see (hidden, zero-size, transparent or moved off screen) is checked, with the local engine, and
 * only an element that carries an injection finding is removed. Visible content is never changed. Runs only while Shield is on. */
;(function () {
  var api = globalThis.browser || globalThis.chrome
  if (!globalThis.CaelaraEngine) return
  var hidden = function (el) {
    var s = getComputedStyle(el)
    if (s.display === 'none' || s.visibility === 'hidden' || Number(s.opacity) === 0 || parseFloat(s.fontSize) < 2) return true
    var r = el.getBoundingClientRect()
    return (r.width < 2 && r.height < 2) || r.right < -500 || r.bottom < -500 || el.getAttribute('aria-hidden') === 'true'
  }
  function sweep() {
    var t0 = performance.now(), removed = 0
    var els = document.body ? document.body.querySelectorAll('div,span,p,section,aside,li,td,font,small') : []
    for (var i = 0; i < els.length && i < 4000; i++) {
      var el = els[i], text = (el.textContent || '').trim()
      if (text.length < 24 || text.length > 20000 || el.children.length > 8 || !hidden(el)) continue
      var r = CaelaraEngine.screenLocal(text)
      if ((r.findings || []).some(function (f) { return /injection|override|instruction/i.test(String(f.category || f.id || '')) })) { el.remove(); removed++ }
    }
    if (removed) api.runtime.sendMessage({ type: 'shield:neutralized', count: removed, ms: Math.round(performance.now() - t0) })
  }
  api.runtime.sendMessage({ type: 'shield:state' }, function (s) { if (s && s.on) sweep() })
})()
