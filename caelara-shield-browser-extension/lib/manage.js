/* Caelara Shield extension: the ways out, shared by the popup and the Shield notice page. Powered by Caelara Labs.
 *   pause(ev, done)  turns Shield off. Only from a real click (ev.isTrusted); the service worker signs the new state and
 *                    accepts it only from the extension's own popup or notice page.
 *   manage(ev)       opens the browser's details page for this extension (pause, site access, Remove).
 *   remove(ev)       asks the browser to remove the extension; the browser shows its own confirm dialog first.
 * Each returns false and does nothing without a trusted click. */
;(function (root) {
  var api = root.browser || root.chrome
  var trusted = function (ev) { return !!ev && ev.isTrusted === true }
  var M = {
    detailsUrl: function () { return 'chrome://extensions/?id=' + api.runtime.id },
    pause: function (ev, done) {
      if (!trusted(ev)) return false
      if (root.CaelaraSound) root.CaelaraSound.off(ev)
      api.runtime.sendMessage({ type: 'shield:set', on: false }, function (r) { if (done) done(r) })
      return true
    },
    manage: function (ev) {
      if (!trusted(ev)) return false
      api.tabs.create({ url: M.detailsUrl() })
      return true
    },
    remove: function (ev) {
      if (!trusted(ev)) return false
      if (!api.management || !api.management.uninstallSelf) return M.manage(ev)
      // Cancelling the browser's dialog rejects the call; that is the user's choice, not an error.
      try { var p = api.management.uninstallSelf({ showConfirmDialog: true }); if (p && p.catch) p.catch(function () {}) } catch (e) {}
      return true
    },
  }
  root.CaelaraManage = M
})(globalThis)
