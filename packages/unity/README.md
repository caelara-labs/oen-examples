# Open Edge Network for Unity

Sign match results, verify receipts and resolve `.oen` handles from the Inspector, without code. Unity 2021.3 or newer.

## Install

**Window → Package Manager → + → Add package from git URL**, then paste:

```text
https://github.com/caelara-labs/oen-examples.git?path=/packages/unity
```

## Set up

Open **Window → Caelara Labs → OEN Setup**. Enter your API key and, if you have one, your builder ID, then press **Test
connection**. The key stays on your computer and is never saved in the project. Your first 3 live calls work without one.

## Use it without code

Add **Caelara Labs → OEN Match Verifier** to a GameObject. Wire any button or UnityEvent to `SignMatch`, `VerifyMatch` or
`ResolveHandle`, and wire `onSigned`, `onVerified`, `onRejected`, `onHandleResolved` and `onError` to your UI.

## Use it from code

```csharp
using CaelaraLabs.Oen;

StartCoroutine(OenClient.SignMatch(record, "", (r, signed) => { if (signed != null) Save(record, signed.signed_receipt); }));
StartCoroutine(OenClient.VerifyMatch(receipt, record, (valid, r) => Debug.Log(valid)));
StartCoroutine(OenClient.Resolve("caelaralabs.oen", (r, handle) => Debug.Log(handle?.registered)));
```

## Keys

Sign matches on your dedicated server, with the `OEN_API_KEY` environment variable set there. A key in a build that players
download can be read by any of them. Verifying a receipt and resolving a handle are free and need no key.
