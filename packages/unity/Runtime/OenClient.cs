using System;
using System.Collections;
using System.Security.Cryptography;
using System.Text;
using UnityEngine;
using UnityEngine.Networking;

namespace CaelaraLabs.Oen
{
    [Serializable] public class OenWallet { public string network; public string address; public string proven_by; }
    [Serializable] public class OenWeb { public string address; }
    [Serializable] public class OenReputation { public int score; public float confidence; }
    [Serializable] public class OenHandle
    {
        public string name; public bool registered; public bool available; public string state; public string display_name; public string about;
        public OenWallet[] wallets; public OenWeb web; public OenReputation reputation;
    }
    [Serializable] public class OenSignedMatch { public string receipt_hash; public string signed_receipt; }
    [Serializable] public class OenClaims { public string kind; public string payload_sha256; public long iat; }
    [Serializable] public class OenVerification { public bool valid; public string message; public OenClaims claims; }
    [Serializable] internal class OenError { public string error; public string message; }

    /// <summary>The answer to one call. When the free calls are used or the key is empty, PaymentRequired is true and nothing was charged.</summary>
    public sealed class OenResponse
    {
        public bool Ok; public long Status; public string Json = ""; public string Error = "";
        public string EguBurned = ""; public string EguRemaining = "";
        public bool PaymentRequired { get { return Status == 402; } }
        public T Read<T>() where T : class { try { return JsonUtility.FromJson<T>(Json); } catch (ArgumentException) { return null; } }
    }

    /// <summary>
    /// Open Edge Network calls as coroutines: StartCoroutine(OenClient.Resolve("alice.oen", r => ...)).
    /// The SDK never pays or signs a payment by itself.
    /// </summary>
    public static class OenClient
    {
        // https://edge.caelaralabs.com/v1 redirects here. Calling it directly keeps the key on one host.
        public const string Api = "https://api.caelaralabs.com";
        public const string EditorKeyPref = "CaelaraLabs.Oen.ApiKey";
        static string apiKey;

        /// <summary>
        /// Set this on a dedicated server, or set the OEN_API_KEY environment variable there. In the Editor it comes from
        /// Window > Caelara Labs > OEN Setup. Never put a key in a build that players download.
        /// </summary>
        public static string ApiKey
        {
            get
            {
                if (!string.IsNullOrEmpty(apiKey)) return apiKey;
#if UNITY_EDITOR
                var saved = UnityEditor.EditorPrefs.GetString(EditorKeyPref, "");
                if (saved.Length > 0) return saved;
#endif
                return (Environment.GetEnvironmentVariable("OEN_API_KEY") ?? "").Trim();
            }
            set { apiKey = value == null ? "" : value.Trim(); }
        }

        /// <summary>SHA-256 of the text as UTF-8, in lowercase hex.</summary>
        public static string Sha256(string text)
        {
            using (var sha = SHA256.Create())
            {
                var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text ?? ""));
                var hex = new StringBuilder(64);
                foreach (var b in hash) hex.Append(b.ToString("x2"));
                return hex.ToString();
            }
        }

        /// <summary>Looks up a .oen handle. Free; no key is sent.</summary>
        public static IEnumerator Resolve(string handle, Action<OenResponse, OenHandle> done)
        {
            var name = (handle ?? "").Trim().TrimStart('@').ToLowerInvariant();
            if (!name.EndsWith(".oen", StringComparison.Ordinal)) name += ".oen";
            OenResponse r = null;
            yield return Send("GET", "/v1/names/resolve?name=" + UnityWebRequest.EscapeURL(name), null, false, x => r = x);
            done(r, r.Ok ? r.Read<OenHandle>() : null);
        }

        /// <summary>
        /// Signs a match record. Only its SHA-256 is sent. Keep the exact text: it is needed to check the receipt later.
        /// Pass the previous receipt_hash to chain rounds, so that none can be dropped or reordered unnoticed.
        /// </summary>
        public static IEnumerator SignMatch(string matchRecord, string previousReceiptHash, Action<OenResponse, OenSignedMatch> done)
        {
            var prev = string.IsNullOrEmpty(previousReceiptHash) ? "" : ",\"prev_receipt_hash\":" + Quote(previousReceiptHash);
            OenResponse r = null;
            yield return Send("POST", "/v1/provenance/commit", "{\"payload_sha256\":\"" + Sha256(matchRecord) + "\"" + prev + "}", true, x => r = x);
            done(r, r.Ok ? r.Read<OenSignedMatch>() : null);
        }

        /// <summary>
        /// Checks a receipt with the network. Free; no key is sent. True only when the signature is valid and, if a match record
        /// is given, the receipt was signed for exactly that text.
        /// </summary>
        public static IEnumerator VerifyMatch(string signedReceipt, string matchRecord, Action<bool, OenResponse> done)
        {
            OenResponse r = null;
            yield return Send("POST", "/v1/execution/verify", "{\"receipt\":" + Quote((signedReceipt ?? "").Trim()) + "}", false, x => r = x);
            var v = r.Ok ? r.Read<OenVerification>() : null;
            var valid = v != null && v.valid;
            if (valid && !string.IsNullOrEmpty(matchRecord)) valid = v.claims != null && v.claims.payload_sha256 == Sha256(matchRecord);
            done(valid, r);
        }

        /// <summary>Any metered POST route, with a JSON body.</summary>
        public static IEnumerator Call(string path, string jsonBody, Action<OenResponse> done)
        {
            return Send("POST", path, string.IsNullOrEmpty(jsonBody) ? "{}" : jsonBody, true, done);
        }

        static IEnumerator Send(string method, string path, string body, bool metered, Action<OenResponse> done)
        {
            var result = new OenResponse();
            if (path == null || !path.StartsWith("/v1/", StringComparison.Ordinal)) { result.Error = "The path must start with /v1/."; done(result); yield break; }
            using (var req = Build(method, path, body, metered))
            {
                yield return req.SendWebRequest();
                Fill(result, req);
            }
            done(result);
        }

        /// <summary>For editor tools, which cannot run coroutines. Dispose the request when it has completed.</summary>
        public static UnityWebRequest Build(string method, string path, string body, bool metered)
        {
            var req = new UnityWebRequest(Api + path, method) { downloadHandler = new DownloadHandlerBuffer(), timeout = 20, redirectLimit = 0 };
            if (body != null) { req.uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes(body)); req.SetRequestHeader("Content-Type", "application/json"); }
            req.SetRequestHeader("Accept", "application/json");
            if (!metered) return req;
            var key = ApiKey; var builder = OenSettings.BuilderId;
            if (key.Length > 0) req.SetRequestHeader("X-Caelara-Key", key);
            if (builder.Length > 0) req.SetRequestHeader("X-Builder-Id", builder);
            return req;
        }

        public static void Fill(OenResponse result, UnityWebRequest req)
        {
            result.Status = req.responseCode;
            result.Json = req.downloadHandler == null ? "" : req.downloadHandler.text ?? "";
            result.Ok = req.responseCode == 200;
            result.EguBurned = req.GetResponseHeader("X-Edge-Gas-Burned") ?? "";
            result.EguRemaining = req.GetResponseHeader("X-Edge-Gas-Remaining") ?? "";
            if (result.Ok) return;
            if (result.Status == 402) { result.Error = "The 3 free live calls are used, or the key is empty. $1 buys 5,000 EGU once: https://caelaralabs.com/pass/"; return; }
            var e = result.Read<OenError>();
            result.Error = e != null && !string.IsNullOrEmpty(e.message) ? e.message : result.Status == 0 ? "No answer: " + req.error : "HTTP " + result.Status;
        }

        static string Quote(string s)
        {
            var q = new StringBuilder("\"");
            foreach (var c in s)
            {
                if (c == '"' || c == '\\') q.Append('\\').Append(c);
                else if (c < ' ') q.Append("\\u").Append(((int)c).ToString("x4"));
                else q.Append(c);
            }
            return q.Append('"').ToString();
        }
    }
}
