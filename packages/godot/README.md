# Open Edge Network for Godot 4

Match receipts, receipt checks and `.oen` handles through an `OenSDK` autoload with typed signals.

## Install

From your project folder:

```bash
npx degit caelara-labs/oen-examples/packages/godot/addons/oen_sdk addons/oen_sdk
```

Or copy the `addons/oen_sdk` folder into your project's `addons/`. Then turn it on in **Project → Project Settings →
Plugins**. That registers the `OenSDK` autoload.

## Use it

```gdscript
func _ready() -> void:
	OenSDK.handle_resolved.connect(func(handle, registered, _found): print(handle, " ", registered))
	OenSDK.receipt_verified.connect(func(valid, _details): print("receipt valid: ", valid))
	OenSDK.call_metered.connect(func(path, status, egu_remaining, _answer): print(path, " ", status, " ", egu_remaining))

	OenSDK.resolve_handle("caelaralabs.oen")

	var record := JSON.stringify({"match": "demo-1", "winner": "blue"})
	var signed := await OenSDK.sign_match(record)
	if not signed.is_empty():
		await OenSDK.verify_receipt(signed.receipt, record)
```

Keep the exact text of `record` next to its receipt: the receipt is signed for that text.

## Keys

Sign matches on your dedicated server, with the `OEN_API_KEY` environment variable set there. A key in a game that players
download can be read by any of them. Your public builder ID goes in **Project Settings → Oen Sdk → Builder ID**. Verifying a
receipt and resolving a handle are free and need no key.
