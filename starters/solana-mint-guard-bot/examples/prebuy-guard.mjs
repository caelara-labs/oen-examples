// Pre-buy guard for Pump.fun bots, sniper bots and Solana agents. Read-only heuristic screening: never touches keys, wallets or transactions.
const H = { 'X-Caelara-Key': process.env.CAELARA_KEY, 'content-type': 'application/json' } // or pay per call with x402 (Base USDC)
export async function preBuyGuard(mint) {
  const [audit, shield] = await Promise.all([
    fetch(`https://crypto.caelaralabs.com/v1/solana-mint-auditor?mint=${encodeURIComponent(mint)}`, { headers: H }).then((r) => r.json()), // $0.005
    fetch('https://shield.caelaralabs.com/v1/shield/tx', { method: 'POST', headers: H, body: JSON.stringify({ token: mint, chain: 'solana' }) }).then((r) => r.json()), // $0.050
  ])
  const ok = shield.verdict === 'allow' && !audit.mint_authority && !audit.freeze_authority
  return { ok, verdict: shield.verdict, findings: shield.findings ?? [], audit } // usage: if (!(await preBuyGuard(mint)).ok) return // skip the buy
}
