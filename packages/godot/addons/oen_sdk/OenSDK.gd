extends Node
## Open Edge Network for Godot 4: match receipts, receipt checks and .oen handles.
##
## Only the SHA-256 of a match record is sent, never the record or player data. The SDK never pays by itself: a 402 answer is
## reported through [signal call_metered] with status 402, and nothing was charged.

## A handle lookup finished. [param found] is empty when the lookup failed.
signal handle_resolved(handle: String, registered: bool, found: Dictionary)
## A receipt check finished. [param valid] is true only for a valid signature over exactly the given match record.
signal receipt_verified(valid: bool, details: Dictionary)
## A metered call finished. [param egu_remaining] is -1 when the answer does not say.
signal call_metered(path: String, status: int, egu_remaining: int, answer: Dictionary)
## A match record was signed. Store [param receipt] next to the exact text of [param record].
signal match_signed(record: String, receipt: String, receipt_hash: String)

# https://edge.caelaralabs.com/v1 redirects here. Calling it directly keeps the key on one host.
const API := "https://api.caelaralabs.com"
const TIMEOUT_SECONDS := 20.0

## For a dedicated server. Empty by default: it is read from the OEN_API_KEY environment variable. Never put a key in a game
## that players download.
var api_key: String = OS.get_environment("OEN_API_KEY").strip_edges()
## Your public builder ID, from Project Settings > Oen Sdk.
var builder_id: String = str(ProjectSettings.get_setting("oen_sdk/builder_id", "")).strip_edges()


## Looks up a .oen handle. Free; no key is sent.
func resolve_handle(handle: String) -> Dictionary:
	var oen_name := handle.strip_edges().trim_prefix("@").to_lower()
	if not oen_name.ends_with(".oen"):
		oen_name += ".oen"
	var reply := await _send(HTTPClient.METHOD_GET, "/v1/names/resolve?name=" + oen_name.uri_encode(), "", false)
	var found: Dictionary = reply.answer if reply.status == 200 else {}
	handle_resolved.emit(oen_name, bool(found.get("registered", false)), found)
	return found


## Signs a match record and returns { receipt, receipt_hash }, or {} when it was not signed. Pass the previous receipt_hash to
## chain rounds, so that none can be dropped or reordered unnoticed.
func sign_match(record: String, previous_receipt_hash: String = "") -> Dictionary:
	var body := {"payload_sha256": record.sha256_text()}
	if previous_receipt_hash != "":
		body["prev_receipt_hash"] = previous_receipt_hash
	var reply := await meter_call("/v1/provenance/commit", body)
	if reply.status != 200 or not reply.answer.has("signed_receipt"):
		return {}
	var signed := {"receipt": str(reply.answer.signed_receipt), "receipt_hash": str(reply.answer.get("receipt_hash", ""))}
	match_signed.emit(record, signed.receipt, signed.receipt_hash)
	return signed


## Checks a receipt with the network. Free; no key is sent. With a record, the receipt must be for exactly that text.
func verify_receipt(receipt: String, record: String = "") -> bool:
	var reply := await _send(HTTPClient.METHOD_POST, "/v1/execution/verify", JSON.stringify({"receipt": receipt.strip_edges()}), false)
	var valid: bool = reply.status == 200 and reply.answer.get("valid") == true
	if valid and record != "":
		var claims: Variant = reply.answer.get("claims")
		valid = claims is Dictionary and claims.get("payload_sha256") == record.sha256_text()
	receipt_verified.emit(valid, reply.answer)
	return valid


## Any metered POST route. Returns { status, answer, egu_remaining }.
func meter_call(path: String, body: Dictionary = {}) -> Dictionary:
	var reply := await _send(HTTPClient.METHOD_POST, path, JSON.stringify(body), true)
	call_metered.emit(path, reply.status, reply.egu_remaining, reply.answer)
	return reply


func _send(method: HTTPClient.Method, path: String, body: String, metered: bool) -> Dictionary:
	var reply := {"status": 0, "answer": {}, "egu_remaining": -1}
	if not path.begins_with("/v1/"):
		push_error("OenSDK: the path must start with /v1/.")
		return reply
	var headers := PackedStringArray(["Accept: application/json"])
	if method == HTTPClient.METHOD_POST:
		headers.append("Content-Type: application/json")
	if metered and api_key != "":
		headers.append("X-Caelara-Key: " + api_key)
	if metered and builder_id != "":
		headers.append("X-Builder-Id: " + builder_id)
	var http := HTTPRequest.new()
	http.timeout = TIMEOUT_SECONDS
	http.max_redirects = 0
	add_child(http)
	if http.request(API + path, headers, method, body) == OK:
		var done: Array = await http.request_completed
		reply.status = int(done[1])
		for line: String in done[2]:
			if line.to_lower().begins_with("x-edge-gas-remaining:"):
				reply.egu_remaining = int(line.get_slice(":", 1).strip_edges())
		var parsed: Variant = JSON.parse_string((done[3] as PackedByteArray).get_string_from_utf8())
		if parsed is Dictionary:
			reply.answer = parsed
	http.queue_free()
	return reply
