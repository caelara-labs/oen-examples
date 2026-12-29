# Open Edge Network for Unreal Engine 5

Blueprint nodes that sign match results, verify receipts and resolve `.oen` handles.

## Install

From your project folder (a C++ project, or a Blueprint project with a C++ class added so that plugins can compile):

```bash
npx degit caelara-labs/oen-examples/packages/unreal/OenSDK Plugins/OenSDK
```

Or copy the `OenSDK` folder into your project's `Plugins/`. Reopen the project and let the editor build the plugin.

## Blueprint nodes

Under **Open Edge Network**:

| Node | What it does |
|---|---|
| **Resolve Oen Handle** | Looks up a `.oen` handle. Free. |
| **Sign Match Record** | Signs the SHA-256 of a match record and returns the receipt. |
| **Verify Match Receipt** | Checks a receipt, and that it was signed for exactly this match record. Free. |
| **Meter Oen Call** | Any metered POST route, with a JSON body. |
| **Set Oen Keys** | Sets the key and builder ID on a dedicated server. |

Each answer carries `Status`, `EguRemaining`, `Json` and `Error`.

## Keys

Sign matches on your dedicated server, with the `OEN_API_KEY` environment variable set there. A key in a build that players
download can be read by any of them. The public builder ID can also go in `Config/DefaultGame.ini`:

```ini
[OenSDK]
BuilderId=pub_bldr_...
```
