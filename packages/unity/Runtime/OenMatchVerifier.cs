using System;
using UnityEngine;
using UnityEngine.Events;

namespace CaelaraLabs.Oen
{
    [Serializable] public class OenTextEvent : UnityEvent<string> { }

    /// <summary>
    /// Match receipts and handle lookup without code. Add it to a GameObject, wire a button or any UnityEvent to SignMatch,
    /// VerifyMatch or ResolveHandle, and wire the events below to your UI.
    /// </summary>
    [AddComponentMenu("Caelara Labs/OEN Match Verifier")]
    public sealed class OenMatchVerifier : MonoBehaviour
    {
        [Header("Match")]
        [Tooltip("The result to sign, as any text or JSON. Only its SHA-256 is sent. Leave player names and other personal data out.")]
        [TextArea(3, 10)] public string matchRecord = "{\"match\":\"demo-1\",\"winner\":\"blue\",\"score\":[3,1]}";
        [Tooltip("Filled in by Sign Match. Store it next to the match record.")]
        [TextArea(2, 6)] public string signedReceipt = "";
        [Tooltip("Link each receipt to the one before it, so that a round cannot be dropped or reordered unnoticed.")]
        public bool chainRounds = true;

        [Header("Handle")]
        public string handle = "caelaralabs.oen";

        [Header("Events")]
        public OenTextEvent onSigned = new OenTextEvent();
        public UnityEvent onVerified = new UnityEvent();
        public OenTextEvent onRejected = new OenTextEvent();
        public OenTextEvent onHandleResolved = new OenTextEvent();
        public OenTextEvent onError = new OenTextEvent();

        string lastReceiptHash = "";

        public void SetMatchRecord(string record) { matchRecord = record; }
        public void SetHandle(string value) { handle = value; }

        [ContextMenu("Sign Match (Play mode)")]
        public void SignMatch()
        {
            if (!Ready()) return;
            StartCoroutine(OenClient.SignMatch(matchRecord, chainRounds ? lastReceiptHash : "", (r, signed) =>
            {
                if (signed == null || string.IsNullOrEmpty(signed.signed_receipt)) { onError.Invoke(r.Error); return; }
                signedReceipt = signed.signed_receipt;
                lastReceiptHash = signed.receipt_hash;
                onSigned.Invoke(signedReceipt);
            }));
        }

        [ContextMenu("Verify Match (Play mode)")]
        public void VerifyMatch()
        {
            if (!Ready()) return;
            StartCoroutine(OenClient.VerifyMatch(signedReceipt, matchRecord, (valid, r) =>
            {
                if (valid) onVerified.Invoke();
                else if (r.Ok) onRejected.Invoke("The receipt was not signed for this match record.");
                else onError.Invoke(r.Error);
            }));
        }

        [ContextMenu("Resolve Handle (Play mode)")]
        public void ResolveHandle()
        {
            if (!Ready()) return;
            StartCoroutine(OenClient.Resolve(handle, (r, found) =>
            {
                if (found == null) onError.Invoke(r.Error);
                else onHandleResolved.Invoke(found.registered ? (string.IsNullOrEmpty(found.display_name) ? found.name : found.display_name) : found.name + " is not registered");
            }));
        }

        bool Ready()
        {
            if (Application.isPlaying && isActiveAndEnabled) return true;
            Debug.LogWarning("OEN Match Verifier works in Play mode, on an active object.", this);
            return false;
        }
    }
}
