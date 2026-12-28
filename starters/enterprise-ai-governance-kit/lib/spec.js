export const SPEC = {
  "title": "AI Governance Gateway",
  "tagline": "Govern every AI action before it runs.",
  "method": "POST",
  "path": "/api/govern",
  "button": "Run the four checks",
  "headline": [
    "verdict"
  ],
  "fields": [
    {
      "name": "prompt",
      "label": "Inbound prompt or link",
      "type": "textarea",
      "placeholder": "The text your model or agent is about to read",
      "required": true,
      "maxlength": 20000,
      "rows": 4
    },
    {
      "name": "action_type",
      "label": "Action",
      "type": "text",
      "placeholder": "message.send",
      "required": true,
      "maxlength": 120
    },
    {
      "name": "payload",
      "label": "Action payload (only its SHA-256 is sent)",
      "type": "textarea",
      "placeholder": "What the action would send or change",
      "required": true,
      "maxlength": 100000,
      "rows": 3
    },
    {
      "name": "output",
      "label": "Model output to redact (optional)",
      "type": "textarea",
      "placeholder": "The answer before it leaves",
      "required": false,
      "maxlength": 50000,
      "rows": 4
    }
  ]
}
