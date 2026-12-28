import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import vm from 'node:vm'
import { FILES } from '../package.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const EXT = readFileSync(join(here, '..', 'lib', 'sound.js'), 'utf8')

// A recording stand-in for Web Audio: every oscillator and noise burst that starts is logged with its settings.
function fakeAudio(log) {
  const param = (name) => ({ value: 0, setValueAtTime: (v) => log.push([name, 'set', v]), exponentialRampToValueAtTime: (v) => log.push([name, 'ramp', v]) })
  const node = () => ({ connect() {} })
  return class {
    constructor() { this.state = 'running'; this.currentTime = 0; this.sampleRate = 48000; this.destination = node() }
    createGain() { return { ...node(), gain: param('gain') } }
    createOscillator() { const o = { ...node(), type: '', frequency: param('freq'), start: () => log.push(['osc', o.type]), stop() {} }; return o }
    createBuffer(_c, len) { return { getChannelData: () => new Float32Array(len) } }
    createBufferSource() { return { ...node(), buffer: null, start: () => log.push(['click']) } }
    createBiquadFilter() { return { ...node(), type: '', frequency: { value: 0 }, Q: { value: 0 } } }
    resume() { this.state = 'running' }
  }
}
function load({ audio = true, vibrate } = {}) {
  const log = [], vib = []
  const listeners = {}
  const sandbox = {
    navigator: vibrate === false ? {} : { vibrate: (p) => { vib.push(p); return true } },
    localStorage: { getItem: () => null },
    document: { addEventListener: (t, f) => { listeners[t] = f }, removeEventListener: (t) => { delete listeners[t] } },
  }
  if (audio) sandbox.AudioContext = fakeAudio(log)
  sandbox.globalThis = sandbox
  vm.runInNewContext(EXT, sandbox)
  return { S: sandbox.CaelaraSound, log, vib, listeners }
}

test('sound: the extension packages the synthesizer and loads it before the switch', () => {
  assert.ok(FILES.includes('lib/sound.js'))
  const popup = readFileSync(join(here, '..', 'popup.html'), 'utf8')
  assert.ok(popup.indexOf('lib/sound.js') > -1 && popup.indexOf('lib/sound.js') < popup.indexOf('popup-switch.js'), 'loaded before the switch')
  assert.equal(JSON.parse(readFileSync(join(here, '..', 'manifest.json'), 'utf8')).version, '1.3.8')
})

test('sound: nothing plays without a trusted gesture; on is a 95 to 160 Hz glide with a lock click, off glides 150 to 85 Hz', () => {
  const { S, log, vib, listeners } = load()
  assert.equal(S.alert(), false, 'an interception before any gesture is silent')
  assert.equal(S.on({ isTrusted: false }), false, 'a scripted event never starts audio')
  assert.equal(log.length, 0)
  assert.equal(S.on({ isTrusted: true }), true)
  const freqs = log.filter((x) => x[0] === 'freq').map((x) => x[2])
  assert.ok(freqs.includes(95) && freqs.includes(160), 'power-up glide')
  assert.ok(log.some((x) => x[0] === 'click'), 'lock click')
  assert.ok(log.filter((x) => x[0] === 'osc').map((x) => x[1]).join() === 'triangle,sine')
  assert.equal(vib[vib.length - 1], 25)
  log.length = 0
  assert.equal(S.off({ isTrusted: true }), true)
  const down = log.filter((x) => x[0] === 'freq').map((x) => x[2])
  assert.ok(down.includes(150) && down.includes(85), 'power-down glide')
  log.length = 0
  assert.equal(S.alert(), true, 'after a gesture, an interception is heard')
  assert.equal(log.filter((x) => x[0] === 'osc').length, 4, 'two pulses')
  assert.ok(listeners.pointerdown && listeners.keydown, 'the page arms on the first trusted gesture')
})

test('sound: with no Web Audio and no vibration, every call is a quiet no-op', () => {
  const { S } = load({ audio: false, vibrate: false })
  assert.equal(S.available(), false)
  assert.equal(S.on({ isTrusted: true }), false)
  assert.equal(S.off({ isTrusted: true }), false)
  assert.equal(S.alert(), false)
})
