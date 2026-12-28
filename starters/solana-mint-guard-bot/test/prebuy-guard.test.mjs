import assert from 'node:assert/strict'
import test from 'node:test'
import { preBuyGuard } from '../examples/prebuy-guard.mjs'

const MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
const stub = (audit, shield, calls = []) => async (url, init = {}) => {
  calls.push({ url: String(url), init })
  return new Response(JSON.stringify(String(url).includes('shield') ? shield : audit), { status: 200 })
}

test('pre-buy guard passes only a Shield allow with mint and freeze authority renounced', async () => {
  const calls = []
  globalThis.fetch = stub({ mint_authority: null, freeze_authority: null }, { verdict: 'allow', findings: [] }, calls)
  const r = await preBuyGuard(MINT)
  assert.equal(r.ok, true)
  assert.match(calls[0].url, /^https:\/\/crypto\.caelaralabs\.com\/v1\/solana-mint-auditor\?mint=/)
  assert.equal(calls[1].url, 'https://shield.caelaralabs.com/v1/shield/tx')
  assert.deepEqual(JSON.parse(calls[1].init.body), { token: MINT, chain: 'solana' })
  assert.ok('X-Caelara-Key' in calls[1].init.headers)
})

test('pre-buy guard skips the buy on an active mint authority or a non-allow verdict', async () => {
  globalThis.fetch = stub({ mint_authority: 'Auth1111', freeze_authority: null }, { verdict: 'allow' })
  assert.equal((await preBuyGuard(MINT)).ok, false)
  globalThis.fetch = stub({ mint_authority: null, freeze_authority: null }, { verdict: 'review', findings: [{ id: 'token:x' }] })
  const r = await preBuyGuard(MINT)
  assert.equal(r.ok, false); assert.equal(r.findings.length, 1)
})

test('the example never asks for keys, signatures or wallet access', async () => {
  const { readFileSync } = await import('node:fs')
  const src = readFileSync(new URL('../examples/prebuy-guard.mjs', import.meta.url), 'utf8')
  assert.equal(src.trim().split('\n').length, 10)
  assert.doesNotMatch(src, /privateKey|secretKey|Keypair|signTransaction|sendTransaction|seed/i)
})
