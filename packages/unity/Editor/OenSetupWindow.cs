using System.IO;
using UnityEditor;
using UnityEngine;

namespace CaelaraLabs.Oen.Editor
{
    /// <summary>Window > Caelara Labs > OEN Setup: the key for this computer, the public builder ID, and a connection test.</summary>
    public sealed class OenSetupWindow : EditorWindow
    {
        const string AssetPath = "Assets/Resources/" + OenSettings.ResourceName + ".asset";
        string apiKey = "", builderId = "", message = "";
        MessageType messageType = MessageType.None;
        bool testing;

        [MenuItem("Window/Caelara Labs/OEN Setup")]
        public static void Open() { GetWindow<OenSetupWindow>("OEN Setup").minSize = new Vector2(380, 260); }

        void OnEnable()
        {
            apiKey = EditorPrefs.GetString(OenClient.EditorKeyPref, "");
            builderId = OenSettings.BuilderId;
        }

        void OnGUI()
        {
            EditorGUILayout.LabelField("Open Edge Network", EditorStyles.boldLabel);
            EditorGUILayout.Space();
            apiKey = EditorGUILayout.PasswordField(new GUIContent("API key", "Kept on this computer only, never in the project. Optional for your first 3 live calls."), apiKey);
            builderId = EditorGUILayout.TextField(new GUIContent("Builder ID", "Public, optional. Saved in " + AssetPath + "."), builderId);
            EditorGUILayout.HelpBox("The key works in the Editor. On a dedicated server, set the OEN_API_KEY environment variable. Never put a key in a build that players download.", MessageType.Info);
            using (new EditorGUILayout.HorizontalScope())
            {
                if (GUILayout.Button("Save")) Save();
                using (new EditorGUI.DisabledScope(testing)) if (GUILayout.Button(testing ? "Testing..." : "Test connection")) { if (Save()) Test(); }
                if (GUILayout.Button("Get a key")) Application.OpenURL("https://caelaralabs.com/pass/");
            }
            if (message.Length > 0) EditorGUILayout.HelpBox(message, messageType);
        }

        bool Save()
        {
            apiKey = apiKey.Trim(); builderId = builderId.Trim();
            if (builderId.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(builderId, "^pub_bldr_[0-9a-f]{24}$")) { Show("The builder ID looks like pub_bldr_ and 24 more characters.", MessageType.Error); return false; }
            if (apiKey.Length > 0) EditorPrefs.SetString(OenClient.EditorKeyPref, apiKey); else EditorPrefs.DeleteKey(OenClient.EditorKeyPref);
            var settings = AssetDatabase.LoadAssetAtPath<OenSettings>(AssetPath);
            if (settings == null && builderId.Length > 0)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(AssetPath));
                settings = CreateInstance<OenSettings>();
                AssetDatabase.CreateAsset(settings, AssetPath);
            }
            if (settings != null && settings.builderId != builderId) { settings.builderId = builderId; EditorUtility.SetDirty(settings); AssetDatabase.SaveAssets(); }
            Show("Saved.", MessageType.Info);
            return true;
        }

        // Free either way: the balance of the key, or a handle lookup when there is no key.
        void Test()
        {
            var withKey = apiKey.Length > 0;
            testing = true;
            var req = OenClient.Build("GET", withKey ? "/v1/keys/balance" : "/v1/names/resolve?name=caelaralabs.oen", null, withKey);
            req.SendWebRequest().completed += _ =>
            {
                var r = new OenResponse();
                OenClient.Fill(r, req);
                req.Dispose();
                testing = false;
                if (r.Ok) Show(withKey ? "Connected. The key works." : "Connected. No key is set: your first 3 live calls are free.", MessageType.Info);
                else Show("Not connected. " + r.Error, MessageType.Error);
                Repaint();
            };
        }

        void Show(string text, MessageType type) { message = text; messageType = type; }
    }
}
