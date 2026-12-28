/* Free-use meter for the Caelara Shield extension and caelaralabs.com/check/.
 * 3 free live calls to test, in total: no welcome pass and no daily refill (Owner Directive 2026-12-04). After 3 free
 * calls, pay as you go from $1 (no subscription). With a Caelara key the meter steps aside and the
 * key's own allowance applies on the live API. Counts are kept in this browser only: this is a convenience meter, not a
 * security control. Powered by Caelara Labs · https://caelaralabs.com */
;(function (root) {
  var WELCOME_MS = 0 // retired: no welcome pass
  var DAILY_FREE = 3 // 3 in total (the name is kept for callers); never refilled
  var UPGRADE_URL = 'https://caelaralabs.com/pass/'
  function dayOf(t) { var d = new Date(t); return d.getUTCFullYear() + '-' + (d.getUTCMonth() + 1) + '-' + d.getUTCDate() }
  function fresh(now) { return { v: 1, firstSeen: now, day: dayOf(now), usedToday: 0, total: 0 } }
  function normalize(s, now) {
    var st = s && s.v === 1 && typeof s.firstSeen === 'number' ? s : fresh(now)
    // No daily refill: usedToday is the lifetime count on this device.
    return st
  }
  function status(s, now, hasKey) {
    var st = normalize(s, now)
    if (hasKey) return { mode: 'key', canCheck: true, checksLeft: null, welcomeMsLeft: 0, state: st, upgradeUrl: UPGRADE_URL }
    var left = st.firstSeen + WELCOME_MS - now
    if (left > 0) return { mode: 'welcome', canCheck: true, checksLeft: null, welcomeMsLeft: left, state: st, upgradeUrl: UPGRADE_URL }
    var free = Math.max(0, DAILY_FREE - st.usedToday)
    return { mode: 'free', canCheck: free > 0, checksLeft: free, welcomeMsLeft: 0, state: st, upgradeUrl: UPGRADE_URL }
  }
  function consume(s, now, hasKey) {
    var st = status(s, now, hasKey)
    if (!st.canCheck) return { ok: false, status: st, state: st.state }
    st.state.usedToday += 1
    st.state.total += 1
    return { ok: true, status: status(st.state, now, hasKey), state: st.state }
  }
  function formatLeft(ms) {
    if (ms <= 0) return '0m'
    var h = Math.floor(ms / 3600000), m = Math.floor((ms % 3600000) / 60000)
    return (h ? h + 'h ' : '') + m + 'm'
  }
  var api = { WELCOME_MS: WELCOME_MS, DAILY_FREE: DAILY_FREE, UPGRADE_URL: UPGRADE_URL, status: status, consume: consume, formatLeft: formatLeft, fresh: fresh }
  root.CaelaraMeter = api
  if (typeof module !== 'undefined' && module.exports) module.exports = api
})(typeof globalThis !== 'undefined' ? globalThis : this)
