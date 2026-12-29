using UnityEngine;

namespace CaelaraLabs.Oen
{
    /// <summary>Public settings that ship with the game: only the builder ID. The API key is never stored in an asset.</summary>
    public sealed class OenSettings : ScriptableObject
    {
        public const string ResourceName = "OenSettings";
        [Tooltip("Your public builder ID (pub_bldr_...). An enabled builder account is credited a 10% EGU rebate on paid calls made with other accounts' keys.")]
        public string builderId = "";

        public static string BuilderId
        {
            get { var s = Resources.Load<OenSettings>(ResourceName); return s == null ? "" : s.builderId.Trim(); }
        }
    }
}
