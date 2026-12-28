/* Caelara Shield sound and haptics. Zero dependencies: every sound is synthesized with Web Audio at the moment it plays.
   Audio starts only inside a real user gesture (event.isTrusted): the first trusted tap, click or key press creates the
   audio context, and nothing is ever heard before that. Where Web Audio or vibration is missing, the calls do nothing.
     on()     power-up: 140 ms, 95 to 160 Hz triangle and sine blend, soft envelope, then a crisp lock click; 25 ms vibration
     off()    power-down: 110 ms, 150 to 85 Hz, softer
     alert()  a brief double pulse when a threat is stopped
   Mute with localStorage 'caelara-sound' = 'off'. The same file ships in the Caelara Shield extension (lib/sound.js). */
;(function (root) {
  var ctx = null, master = null
  var AC = root.AudioContext || root.webkitAudioContext
  var muted = function () { try { return root.localStorage && root.localStorage.getItem('caelara-sound') === 'off' } catch (e) { return false } }

  function unlock(ev) {
    if (!ev || ev.isTrusted !== true || !AC) return false
    try {
      if (!ctx) {
        ctx = new AC()
        master = ctx.createGain()
        master.gain.value = 0.22
        master.connect(ctx.destination)
      }
      if (ctx.state === 'suspended' && ctx.resume) ctx.resume()
      return true
    } catch (e) { ctx = null; return false }
  }
  var ready = function () { return !!ctx && ctx.state !== 'closed' && !muted() }

  // One voice: oscillators of the given types gliding from f0 to f1, through an attack and an exponential decay.
  function glide(types, f0, f1, dur, peak, at) {
    var t = ctx.currentTime + (at || 0)
    var g = ctx.createGain()
    g.gain.setValueAtTime(0.0001, t)
    g.gain.exponentialRampToValueAtTime(peak, t + Math.min(0.012, dur / 4))
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur)
    g.connect(master)
    types.forEach(function (type, i) {
      var o = ctx.createOscillator()
      o.type = type
      o.frequency.setValueAtTime(f0 * (i ? 2 : 1), t)
      o.frequency.exponentialRampToValueAtTime(f1 * (i ? 2 : 1), t + dur)
      var v = ctx.createGain()
      v.gain.value = i ? 0.35 : 1 // the second voice is a quieter octave harmonic
      o.connect(v); v.connect(g)
      o.start(t); o.stop(t + dur + 0.02)
    })
  }
  // A short band-passed noise burst: the mechanical lock click.
  function click(at, peak) {
    var t = ctx.currentTime + (at || 0), len = Math.max(1, Math.floor(ctx.sampleRate * 0.012))
    var buf = ctx.createBuffer(1, len, ctx.sampleRate), d = buf.getChannelData(0)
    for (var i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 3)
    var src = ctx.createBufferSource(), bp = ctx.createBiquadFilter(), g = ctx.createGain()
    src.buffer = buf; bp.type = 'bandpass'; bp.frequency.value = 3200; bp.Q.value = 1.4; g.gain.value = peak
    src.connect(bp); bp.connect(g); g.connect(master)
    src.start(t)
  }
  function haptic(pattern, style) {
    try { if (root.navigator && typeof root.navigator.vibrate === 'function') root.navigator.vibrate(pattern) } catch (e) {}
    try { var tg = root.Telegram && root.Telegram.WebApp && root.Telegram.WebApp.HapticFeedback; if (tg) { if (style === 'error') tg.notificationOccurred('error'); else tg.impactOccurred(style || 'medium') } } catch (e) {}
  }

  var S = {
    unlock: unlock,
    available: function () { return !!AC },
    on: function (ev) {
      if (ev) unlock(ev)
      haptic(25, 'medium')
      if (!ready()) return false
      try { glide(['triangle', 'sine'], 95, 160, 0.14, 0.9); click(0.128, 0.6); return true } catch (e) { return false }
    },
    off: function (ev) {
      if (ev) unlock(ev)
      haptic(12, 'light')
      if (!ready()) return false
      try { glide(['sine', 'triangle'], 150, 85, 0.11, 0.55); return true } catch (e) { return false }
    },
    alert: function () {
      // Not inside a gesture: stay silent and still until a trusted gesture has unlocked audio on this page.
      if (!ready()) return false
      haptic([30, 40, 30], 'error')
      try { glide(['square', 'sine'], 1320, 1180, 0.06, 0.28); glide(['square', 'sine'], 1320, 1180, 0.06, 0.28, 0.11); return true } catch (e) { return false }
    },
  }
  // Any trusted gesture on the page unlocks audio, so a later interception can be heard. Nothing plays here.
  if (root.document && root.document.addEventListener) {
    var arm = function (ev) { if (unlock(ev)) { root.document.removeEventListener('pointerdown', arm, true); root.document.removeEventListener('keydown', arm, true) } }
    root.document.addEventListener('pointerdown', arm, true)
    root.document.addEventListener('keydown', arm, true)
  }
  root.CaelaraSound = S
})(typeof globalThis !== 'undefined' ? globalThis : this)
