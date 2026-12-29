# Open Edge Network for the web

For Phaser, Three.js, Construct 3 or a plain page. One file, no dependencies, with types.

## Install

```js
import { OenClient, openWallet } from 'https://cdn.jsdelivr.net/gh/caelara-labs/oen-examples@main/packages/web/index.mjs'
```

Or copy it into your project: `npx degit caelara-labs/oen-examples/packages/web oen-web`. For a release, use the copy, or put
a commit ID in place of `main`. In Construct 3, add the file as a script in the Project bar and import it from your main script.

## Use it

```js
const oen = new OenClient({ builderId: 'pub_bldr_...' })

const handle = await oen.resolve('caelaralabs.oen')                 // free
const check = await oen.verifyMatch(receipt, record)                // free, checked on the player's device
if (check.valid) showVerifiedBadge()

walletButton.onclick = () => openWallet()                           // the player's passkey wallet page
```

`verifyMatch` checks the Ed25519 signature with WebCrypto; the receipt is not sent anywhere. A browser without Ed25519
support asks the network instead, and `check.checked` then says `online`.

`openWallet` opens a page that belongs to the player. It reports nothing back to the game, so ask the player for their handle
and use `resolve`.

## Sign on your server

A key in a page can be read by every visitor, so sign match results on your server. The same file runs in Node 20 or newer:

```js
const oen = new OenClient({ apiKey: process.env.OEN_API_KEY })
const { receipt, receiptHash } = await oen.signMatch(JSON.stringify(result))
```
