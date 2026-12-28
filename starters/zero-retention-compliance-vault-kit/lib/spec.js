export const SPEC = {
  "title": "Compliance Vault",
  "tagline": "Check every model answer before it leaves, and keep proof without keeping the text.",
  "method": "POST",
  "path": "/api/vault",
  "button": "Check and record",
  "headline": [
    "verdict",
    "risk_score",
    "vault.stored",
    "vault.record.merkle_root"
  ],
  "fields": [
    {
      "name": "output",
      "label": "Model answer to check",
      "type": "textarea",
      "placeholder": "Paste a model answer exactly as your app would send it",
      "required": true,
      "maxlength": 50000,
      "rows": 8
    }
  ]
}
