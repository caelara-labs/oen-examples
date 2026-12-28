export const SPEC = {
  "title": "Pre-Sign Safety Pass",
  "tagline": "Clear an action before anything signs it.",
  "method": "POST",
  "path": "/api/clear",
  "button": "Check before signing",
  "headline": [
    "verdict",
    "screen.verdict",
    "policy.verdict"
  ],
  "fields": [
    {
      "name": "token",
      "label": "Token contract or Solana mint",
      "type": "text",
      "placeholder": "Paste the token you are about to approve or buy",
      "required": false,
      "maxlength": 128
    },
    {
      "name": "chain",
      "label": "Chain (base, ethereum, arbitrum, optimism or solana)",
      "type": "text",
      "placeholder": "base",
      "required": false,
      "maxlength": 12
    }
  ]
}
