using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace SCCTFirstTry
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (args.Length >= 2 && args[0] == "--fix-firewall")
            {
                try
                {
                    string gameDir = args[1];
                    string enhancerExe = Path.Combine(gameDir, Constants.EnhancerFileName);
                    string gameExe = Path.Combine(gameDir, "System", "splintercell3.exe");
                    string selfExe = Application.ExecutablePath;
                    bool ok1 = FirewallHelper.AddAllowRules(gameExe, "SCCT FirstTry - Game");
                    bool ok2 = FirewallHelper.AddAllowRules(enhancerExe, "SCCT FirstTry - Enhancer");
                    bool ok3 = FirewallHelper.AddAllowRules(selfExe, "SCCT FirstTry - Parity");
                    Environment.Exit((ok1 && ok2 && ok3) ? 0 : 1);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Erreur pare-feu : " + ex.Message, "SCCT First Try", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    Environment.Exit(1);
                }
                return;
            }

            if (args.Length >= 1 && args[0] == "--check")
            {
                string g = (args.Length >= 2) ? args[1] : GameChecker.AutoDetectGameDir();
                var snap = GameChecker.CollectSnapshot(g, true);
                Console.WriteLine(snap.ToSummaryText());
                Environment.Exit(snap.AllLocalOk ? 0 : 2);
                return;
            }

            Application.Run(new MainForm());
        }
    }

    static class Constants
    {
        public const string ClientVersion = "2.1.1";
        public const string EnhancerVersion = "1.3.0";
        public const string EnhancerFileName = "scct_coop_enhancer-1.3.0.exe";
        public const string EnhancerDownloadUrl = "https://github.com/sholtrop/scct_enhanced_coop/releases/download/1.3.0/scct_coop_enhancer-1.3.0.exe";
        public const long EnhancerExpectedSize = 8872960L;
        public const string EnhancerExpectedSha256 = "33b2a6357a69d569b8bc3889b86cd6497670a50131bb219113d8dfdadfe0c091";
        public const int ParityPort = 9106;
        public const int DiscoveryPort = 9100;
        public const int GamePort = 9103;

        // Offsets SCCT Enhanced Coop v1.3.0 (PE32, ImageBase = 0x10900000)
        public const uint PeImageBase = 0x10900000;
        public const uint OnlineCaveEnabledVa = 0x110B6740 + 0x20;
        public const uint OnlineCaveIpVa = 0x110B6740 + 0x43;
        public const uint OnlineCavePortVa = 0x110B6740 + 0x4E;
        public const uint JoinGamePortVa = 0x10B57ED6;
        public const uint LanPeerVa = 0x113303A0;

        // Offsets CoopNetSync (60 Hz tickrate, EnhancedSCCT) — sans toucher au fichier .exe sur disque
        public const uint CoopSettersVa = 0x1095F1A7;          // PUSH 32 (floor 50ms) ... PUSH 23 (35 Hz) at +0x0E
        public const int CoopMaxTickRateOffset = 0x0E;
        public const byte StockTickRateByte = 0x23;            // 35 Hz
        public const byte TargetTickRateByte = 0x3C;           // 60 Hz
        public const uint GetNetDeltaTimeVa = 0x1095CED0;      // 33 bytes + 13x 0xCC padding = 46 bytes

        // Offsets diagnostic live (scct_enhanced_coop research/lockstep-sync-and-desyncs.md + trace.rs)
        public const uint TraceCmpVa = 0x10DF86BA;             // 0xE9 when enhancer trace/resync hook is attached
        public const uint FrameCounterVa = 0x111C8B38;
        public const uint SessionPtrVa = 0x111F559C;
        public const uint SyncEnginePtrVa = 0x111F55A4;
        public const uint WarmupFlagVa = 0x111F55E0;
        public const uint UserChecksum0Va = 0x111F5F14;
        public const uint UserChecksum1Va = 0x111F5F18;

        public static readonly byte[] CoopSettersOrig = {
            0x6A, 0x32, 0xE8, 0xB2, 0x30, 0x49, 0x00, 0x8B, 0x0D, 0xA4, 0x55, 0x1F, 0x11,
            0x6A, 0x23, 0xE8, 0x25, 0x31, 0x49, 0x00, 0x8B, 0x0D, 0xA4, 0x55, 0x1F, 0x11, 0x6A, 0x1E
        };

        public static readonly byte[] GetNetDeltaOrig = {
            0x51, 0xE8, 0x5A, 0x5E, 0x49, 0x00, 0x8B, 0x40, 0x7C, 0x85, 0xC0, 0x89, 0x04, 0x24,
            0xDB, 0x04, 0x24, 0x7D, 0x06, 0xD8, 0x05, 0x10, 0xE3, 0x0B, 0x11, 0xD8, 0x3D, 0x40,
            0xA2, 0x0B, 0x11, 0x59, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xCC, 0xCC, 0xCC, 0xCC
        };

        // PeriodDelta (45 bytes): returns floor(1000 / negotiated_rate) / 1000.0f so 60 Hz runs at 1.00x speed
        public static readonly byte[] GetNetDeltaPeriodTemplate = {
            0x51,                                       // PUSH ECX
            0xE8, 0x00, 0x00, 0x00, 0x00,               // CALL session getter (disp copied from original +2)
            0x8B, 0x80, 0x80, 0x00, 0x00, 0x00,         // MOV EAX, [EAX+0x80] (negotiated tickrate)
            0x8B, 0xC8,                                 // MOV ECX, EAX
            0xB8, 0xE8, 0x03, 0x00, 0x00,               // MOV EAX, 1000
            0x33, 0xD2,                                 // XOR EDX, EDX
            0x85, 0xC9,                                 // TEST ECX, ECX
            0x74, 0x02,                                 // JZ +2
            0xF7, 0xF1,                                 // DIV ECX
            0x89, 0x04, 0x24,                           // MOV [ESP], EAX
            0xDB, 0x04, 0x24,                           // FILD dword ptr [ESP]
            0xC7, 0x04, 0x24, 0xE8, 0x03, 0x00, 0x00,   // MOV dword ptr [ESP], 1000
            0xDA, 0x34, 0x24,                           // FIDIV dword ptr [ESP]
            0x59,                                       // POP ECX
            0xC3                                        // RET
        };

        public static readonly string[] EnhancedPrimaryItems = { "dinput8.dll", "plugins", "Enhanced" };
        public static readonly string[] EnhancedAudioItems = { "dsound.dll", "dsoal-aldrv.dll", "alsoft.ini" };

        // Preset Ultra-Stable Co-op pour Remaster 2.1.0 (reduit VRAM 180-270 Mo -> ~30-50 Mo, 0 conflit dialogues/lockstep)
        public static readonly IniRule[] SafeRemasterPreset = new[]
        {
            // [Localization] - evite double sous-titres + crash Displace (#5)
            new IniRule("Localization", "DisplayDialogs", "0"),
            new IniRule("Localization", "DialogShowEchelonComms", "0"),
            new IniRule("Localization", "DialogShowInterrogations", "0"),
            new IniRule("Localization", "DialogShowVideos", "0"),
            new IniRule("Localization", "DialogShowBarks", "0"),
            new IniRule("Localization", "DisplayOnlyNativeDialogs", "0"),
            new IniRule("Localization", "AllowInGameSubtitlesOnMinimalHud", "0"),
            // [Effects] - coupe DoF/SMAA (50-80 Mo + bug AMD RESZ) et reflexions (offsets en dur)
            new IniRule("Effects", "DepthOfFieldStrength", "0.0"),
            new IniRule("Effects", "ApplyDoFToAiming", "0"),
            new IniRule("Effects", "ApplyDoFToCameras", "0"),
            new IniRule("Effects", "ApplyDoFToFirstPersonMode", "0"),
            new IniRule("Effects", "ReflectionQuality", "0"),
            // [Weapons] - valeurs vanilla pour zero desynchro lockstep
            new IniRule("Weapons", "PistolAccuracyBase", "0.8"),
            new IniRule("Weapons", "RifleAccuracyBase", "0.5"),
            new IniRule("Weapons", "PistolMoveSpeedPenaltyMult", "1"),
            new IniRule("Weapons", "RifleMoveSpeedPenaltyMult", "1"),
            new IniRule("Weapons", "PistolReticleSettleMult", "1"),
            new IniRule("Weapons", "RifleReticleSettleMult", "1"),
            // [Fixes]
            new IniRule("Fixes", "HighFpsForcedTickrate", "0"),
            new IniRule("Fixes", "FixBathhouseVentEnemySpotted", "0"),
            // [Gameplay]
            new IniRule("Gameplay", "EnableCustomLoadouts", "0"),
            new IniRule("Gameplay", "EnableOpsatStatistics", "0"),
            new IniRule("Gameplay", "EnableOpsatCentering", "0"),
            new IniRule("Gameplay", "EnableReactiveShoulderLight", "0"),
            new IniRule("Gameplay", "EnableCustomDifficulties", "0"),
            new IniRule("Gameplay", "EnableScreenshotMode", "0"),
            // [Pyramid] - taille stock 256 (evite x4 VRAM)
            new IniRule("Pyramid", "Size", "256"),
            new IniRule("Pyramid", "ReduceThermalBlooming", "0"),
            // [Bloom] - bloom moderne sans shimmer, version legere RGBA8 W/4
            new IniRule("Bloom", "KarisAverage", "0"),
            new IniRule("Bloom", "OutputDivisor", "4"),
            new IniRule("Bloom", "UseFP16", "0")
        };
    }

    class IniRule
    {
        public string Section;
        public string Key;
        public string Value;
        public IniRule(string s, string k, string v) { Section = s; Key = k; Value = v; }
    }

    class AdapterChoice
    {
        public string Name;
        public string Ip;
        public bool IsVpn;
        public int Priority;

        public override string ToString()
        {
            return Ip + " — " + Name + (IsVpn ? " [VPN/LAN]" : "");
        }
    }

    class LocalSnapshot
    {
        public string ClientVersion = Constants.ClientVersion;
        public string GameDir = "";
        public bool GameFound = false;
        public string ModVersion = "";
        public bool EnhancerPresent = false;
        public bool EnhancerHashOk = false;
        public long EnhancerSize = 0;
        public bool EnhancedActive = false;
        public bool AudioLeftoversActive = false;
        public int CoopMapCount = 0;
        public string MapsHash = "";
        public string ExeBakHash = "";
        public string EchelonHash = "";
        public string EngineHash = "";
        public bool ExeLaaEnabled = false;
        public bool RemasterInstalled = false;
        public bool RemasterDisabled = false;
        public string RemasterHash = "";
        public string RemasterIniHash = "";
        public List<string> RemasterRiskyKeys = new List<string>();
        public string Language = "";
        public bool SteamRunning = false;
        public bool GameRunning = false;
        public bool FirewallGameOk = false;
        public bool FirewallEnhancerOk = false;
        public bool FirewallSelfOk = false;
        public bool OnlineCaveDirty = false;
        public string OnlineCaveIp = "";
        public bool Tick60Enabled = true;
        public bool LiveHooked = false;
        public bool LiveCaveEnabled = false;
        public int LiveTickHz = 0;
        public bool LiveDeltaPatched = false;
        public string HostName = Environment.MachineName;

        public bool AllLocalOk
        {
            get
            {
                return GameFound
                    && ModVersion == Constants.EnhancerVersion
                    && EnhancerPresent
                    && EnhancerHashOk
                    && !EnhancedActive
                    && CoopMapCount >= 11
                    && SteamRunning
                    && FirewallGameOk
                    && FirewallEnhancerOk
                    && FirewallSelfOk
                    && (!RemasterInstalled || RemasterRiskyKeys.Count == 0);
            }
        }

        public string Serialize()
        {
            var sb = new StringBuilder();
            sb.Append("client_ver=").Append(Esc(ClientVersion)).Append('\n');
            sb.Append("host=").Append(Esc(HostName)).Append('\n');
            sb.Append("game_found=").Append(GameFound ? "1" : "0").Append('\n');
            sb.Append("mod_ver=").Append(Esc(ModVersion)).Append('\n');
            sb.Append("enhancer_ok=").Append((EnhancerPresent && EnhancerHashOk) ? "1" : "0").Append('\n');
            sb.Append("enhanced_active=").Append(EnhancedActive ? "1" : "0").Append('\n');
            sb.Append("audio_leftovers=").Append(AudioLeftoversActive ? "1" : "0").Append('\n');
            sb.Append("coop_maps=").Append(CoopMapCount).Append('\n');
            sb.Append("maps_hash=").Append(Esc(MapsHash)).Append('\n');
            sb.Append("exe_bak_hash=").Append(Esc(ExeBakHash)).Append('\n');
            sb.Append("echelon_hash=").Append(Esc(EchelonHash)).Append('\n');
            sb.Append("engine_hash=").Append(Esc(EngineHash)).Append('\n');
            sb.Append("laa=").Append(ExeLaaEnabled ? "1" : "0").Append('\n');
            sb.Append("remaster_on=").Append(RemasterInstalled ? "1" : "0").Append('\n');
            sb.Append("remaster_hash=").Append(Esc(RemasterHash)).Append('\n');
            sb.Append("remaster_ini_hash=").Append(Esc(RemasterIniHash)).Append('\n');
            sb.Append("remaster_risky=").Append(RemasterRiskyKeys.Count).Append('\n');
            sb.Append("lang=").Append(Esc(Language)).Append('\n');
            sb.Append("steam=").Append(SteamRunning ? "1" : "0").Append('\n');
            sb.Append("fw_game=").Append(FirewallGameOk ? "1" : "0").Append('\n');
            sb.Append("fw_enh=").Append(FirewallEnhancerOk ? "1" : "0").Append('\n');
            sb.Append("fw_self=").Append(FirewallSelfOk ? "1" : "0").Append('\n');
            sb.Append("tick60=").Append(Tick60Enabled ? "1" : "0").Append('\n');
            if (GameRunning)
            {
                sb.Append("live_hook=").Append(LiveHooked ? "1" : "0").Append('\n');
                sb.Append("live_cave=").Append(LiveCaveEnabled ? "1" : "0").Append('\n');
                sb.Append("live_tick=").Append(LiveTickHz).Append('\n');
                sb.Append("live_delta=").Append(LiveDeltaPatched ? "1" : "0").Append('\n');
            }
            return sb.ToString();
        }

        public static Dictionary<string, string> ParseMap(string payload)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in payload.Split('\n'))
            {
                string line = raw.Trim();
                int idx = line.IndexOf('=');
                if (idx > 0) d[line.Substring(0, idx)] = line.Substring(idx + 1);
            }
            return d;
        }

        static string Esc(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\r", "").Replace("\n", " ").Replace("=", "_");
        }

        public string ToSummaryText()
        {
            var sb = new StringBuilder();
            sb.AppendLine("ClientVersion=" + ClientVersion);
            sb.AppendLine("GameDir=" + GameDir);
            sb.AppendLine("GameFound=" + GameFound);
            sb.AppendLine("ModVersion=" + ModVersion);
            sb.AppendLine("EnhancerPresent=" + EnhancerPresent + " HashOk=" + EnhancerHashOk + " (" + EnhancerSize + " bytes)");
            sb.AppendLine("EnhancedSCCTActive=" + EnhancedActive);
            sb.AppendLine("AudioLeftoversActive=" + AudioLeftoversActive);
            sb.AppendLine("CoopMapCount=" + CoopMapCount + " MapsHash=" + MapsHash);
            sb.AppendLine("ExeBakHash=" + ExeBakHash);
            sb.AppendLine("EchelonHash=" + EchelonHash);
            sb.AppendLine("EngineHash=" + EngineHash);
            sb.AppendLine("ExeLaaEnabled=" + ExeLaaEnabled);
            sb.AppendLine("RemasterInstalled=" + RemasterInstalled + " Disabled=" + RemasterDisabled + " AVIFIL32=" + RemasterHash + " INI=" + RemasterIniHash + " RiskyKeys=" + RemasterRiskyKeys.Count);
            if (RemasterRiskyKeys.Count > 0) sb.AppendLine("RemasterRiskyList=" + string.Join(",", RemasterRiskyKeys));
            sb.AppendLine("Language=" + Language);
            sb.AppendLine("SteamRunning=" + SteamRunning);
            sb.AppendLine("GameRunning=" + GameRunning);
            sb.AppendLine("FirewallGameOk=" + FirewallGameOk);
            sb.AppendLine("FirewallEnhancerOk=" + FirewallEnhancerOk);
            sb.AppendLine("FirewallSelfOk=" + FirewallSelfOk);
            sb.AppendLine("OnlineCaveDirty=" + OnlineCaveDirty + " IP=" + OnlineCaveIp);
            return sb.ToString();
        }
    }

    static class PeHelper
    {
        public static bool IsLargeAddressAware(string exePath)
        {
            if (!File.Exists(exePath)) return false;
            try
            {
                using (var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length < 0x100) return false;
                    byte[] dos = new byte[0x40];
                    if (fs.Read(dos, 0, 0x40) != 0x40) return false;
                    if (dos[0] != (byte)'M' || dos[1] != (byte)'Z') return false;
                    int peOff = BitConverter.ToInt32(dos, 0x3C);
                    if (peOff < 0 || peOff + 0x18 > fs.Length) return false;
                    fs.Position = peOff;
                    byte[] hdr = new byte[0x18];
                    if (fs.Read(hdr, 0, 0x18) != 0x18) return false;
                    if (hdr[0] != (byte)'P' || hdr[1] != (byte)'E') return false;
                    ushort chars = BitConverter.ToUInt16(hdr, 0x16);
                    return (chars & 0x0020) != 0;
                }
            }
            catch { return false; }
        }

        public static bool SetLargeAddressAware(string exePath, bool enable, out string msg)
        {
            msg = "";
            if (!File.Exists(exePath)) { msg = "Fichier introuvable : " + exePath; return false; }
            try
            {
                byte[] bytes = File.ReadAllBytes(exePath);
                if (bytes.Length < 0x100 || bytes[0] != (byte)'M' || bytes[1] != (byte)'Z')
                { msg = "En-tete DOS invalide."; return false; }
                int peOff = BitConverter.ToInt32(bytes, 0x3C);
                if (peOff < 0 || peOff + 0x18 > bytes.Length || bytes[peOff] != (byte)'P' || bytes[peOff + 1] != (byte)'E')
                { msg = "En-tete PE invalide."; return false; }

                ushort chars = BitConverter.ToUInt16(bytes, peOff + 0x16);
                ushort target = enable ? (ushort)(chars | 0x0020) : (ushort)(chars & ~0x0020);
                if (target == chars)
                {
                    msg = enable ? "LAA deja actif (4 Go)." : "LAA deja desactive (2 Go).";
                    return true;
                }

                string preBak = exePath + ".prelaa.bak";
                if (enable && !File.Exists(preBak)) File.Copy(exePath, preBak, false);

                byte[] cb = BitConverter.GetBytes(target);
                bytes[peOff + 0x16] = cb[0];
                bytes[peOff + 0x17] = cb[1];
                File.WriteAllBytes(exePath, bytes);
                msg = (enable ? "LAA ACTIVE (2 Go -> 4 Go)" : "LAA desactive (2 Go)") + " : 0x" + chars.ToString("X4") + " -> 0x" + target.ToString("X4");
                return true;
            }
            catch (Exception ex)
            {
                msg = "Erreur LAA : " + ex.Message;
                return false;
            }
        }
    }

    static class RemasterIniHelper
    {
        public static List<string> FindRiskyKeys(string iniPath)
        {
            var risky = new List<string>();
            if (!File.Exists(iniPath)) return risky;
            try
            {
                var cur = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                string section = "";
                foreach (var raw in File.ReadAllLines(iniPath))
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#")) continue;
                    if (line.StartsWith("[") && line.EndsWith("]"))
                    {
                        section = line.Substring(1, line.Length - 2).Trim();
                        continue;
                    }
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim();
                    string v = line.Substring(eq + 1).Trim();
                    int cmt = v.IndexOf(';');
                    if (cmt >= 0) v = v.Substring(0, cmt).Trim();
                    cur[section + "." + k] = v;
                }

                foreach (var rule in Constants.SafeRemasterPreset)
                {
                    string val;
                    if (!cur.TryGetValue(rule.Section + "." + rule.Key, out val)) continue;
                    if (!val.Equals(rule.Value, StringComparison.OrdinalIgnoreCase))
                    {
                        risky.Add(rule.Key + "=" + val);
                    }
                }
            }
            catch { }
            return risky;
        }

        public static int ApplySafePreset(string iniPath)
        {
            if (!File.Exists(iniPath)) return 0;
            string bak = iniPath + ".bak";
            if (!File.Exists(bak)) File.Copy(iniPath, bak, false);

            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rule in Constants.SafeRemasterPreset) map[rule.Section + "." + rule.Key] = rule.Value;

            string[] lines = File.ReadAllLines(iniPath, Encoding.UTF8);
            string section = "";
            int changed = 0;
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith(";") || trimmed.StartsWith("#")) continue;
                if (trimmed.StartsWith("[") && trimmed.EndsWith("]"))
                {
                    section = trimmed.Substring(1, trimmed.Length - 2).Trim();
                    continue;
                }
                int eq = lines[i].IndexOf('=');
                if (eq <= 0) continue;
                string key = lines[i].Substring(0, eq).Trim();
                string want;
                if (map.TryGetValue(section + "." + key, out want))
                {
                    string rhs = lines[i].Substring(eq + 1);
                    int cmt = rhs.IndexOf(';');
                    string curVal = (cmt >= 0 ? rhs.Substring(0, cmt) : rhs).Trim();
                    string tailComment = cmt >= 0 ? (" " + rhs.Substring(cmt).Trim()) : "";
                    if (!curVal.Equals(want, StringComparison.OrdinalIgnoreCase))
                    {
                        lines[i] = key + "=" + want + tailComment;
                        changed++;
                    }
                }
            }
            if (changed > 0) File.WriteAllLines(iniPath, lines, Encoding.UTF8);
            return changed;
        }
    }

    static class FirewallHelper
    {
        public static bool IsAdmin()
        {
            try
            {
                var id = WindowsIdentity.GetCurrent();
                var pr = new WindowsPrincipal(id);
                return pr.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        public static bool HasInboundAllowRule(string exePath, string protocol)
        {
            if (string.IsNullOrEmpty(exePath)) return false;
            object policyObj = null;
            object rulesObj = null;
            try
            {
                string norm = Path.GetFullPath(exePath).ToLowerInvariant();
                int wantProto = protocol.Equals("TCP", StringComparison.OrdinalIgnoreCase) ? 6
                    : protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase) ? 17 : 256;

                Type t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (t == null) return false;
                policyObj = Activator.CreateInstance(t);
                dynamic policy = policyObj;
                int activeProfiles = policy.CurrentProfileTypes; // bitmask Domain=1, Private=2, Public=4
                rulesObj = policy.Rules;
                dynamic rules = rulesObj;

                foreach (object rObj in rules)
                {
                    try
                    {
                        dynamic rule = rObj;
                        if (!rule.Enabled) continue;
                        if (rule.Direction != 1) continue; // IN
                        if (rule.Action != 1) continue;    // ALLOW
                        int prof = rule.Profiles;          // 0x7FFFFFFF = all
                        if (activeProfiles != 0 && (prof & activeProfiles) == 0) continue;
                        string app = rule.ApplicationName as string;
                        if (string.IsNullOrEmpty(app)) continue;
                        string expanded;
                        try { expanded = Path.GetFullPath(Environment.ExpandEnvironmentVariables(app)).ToLowerInvariant(); }
                        catch { continue; }
                        if (!expanded.Equals(norm)) continue;
                        int proto = rule.Protocol; // 256=Any, 6=TCP, 17=UDP
                        if (proto == 256 || proto == wantProto) return true;
                    }
                    catch { }
                    finally
                    {
                        if (rObj != null && Marshal.IsComObject(rObj))
                        {
                            try { Marshal.ReleaseComObject(rObj); } catch { }
                        }
                    }
                }
                return false;
            }
            catch { return false; }
            finally
            {
                if (rulesObj != null && Marshal.IsComObject(rulesObj))
                {
                    try { Marshal.ReleaseComObject(rulesObj); } catch { }
                }
                if (policyObj != null && Marshal.IsComObject(policyObj))
                {
                    try { Marshal.ReleaseComObject(policyObj); } catch { }
                }
            }
        }

        public static bool AddAllowRules(string exePath, string ruleName)
        {
            if (!File.Exists(exePath)) return false;
            RunNetsh("advfirewall firewall delete rule name=\"" + ruleName + " (TCP)\"");
            RunNetsh("advfirewall firewall delete rule name=\"" + ruleName + " (UDP)\"");
            int rc1 = RunNetsh("advfirewall firewall add rule name=\"" + ruleName + " (TCP)\" dir=in action=allow program=\"" + exePath + "\" enable=yes protocol=TCP profile=any");
            int rc2 = RunNetsh("advfirewall firewall add rule name=\"" + ruleName + " (UDP)\" dir=in action=allow program=\"" + exePath + "\" enable=yes protocol=UDP profile=any");
            return rc1 == 0 && rc2 == 0;
        }

        static int RunNetsh(string args)
        {
            var psi = new ProcessStartInfo("netsh.exe", args)
            {
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                if (p == null) return -1;
                if (!p.WaitForExit(10000))
                {
                    try { p.Kill(); } catch { }
                    return -2;
                }
                return p.ExitCode;
            }
        }
    }

    static class GameChecker
    {
        public static bool IsProcessRunning(string name)
        {
            var procs = Process.GetProcessesByName(name);
            bool running = procs.Length > 0;
            foreach (var p in procs) { try { p.Dispose(); } catch { } }
            return running;
        }

        public static string AutoDetectGameDir()
        {
            string here = AppDomain.CurrentDomain.BaseDirectory;
            if (IsValidGameDir(here)) return here.TrimEnd('\\');

            string[] rels = {
                @"SteamLibrary\steamapps\common\Splintercell Chaos Theory",
                @"Program Files (x86)\Steam\steamapps\common\Splintercell Chaos Theory",
                @"Program Files\Steam\steamapps\common\Splintercell Chaos Theory",
                @"Games\Splinter Cell Chaos Theory",
                @"GOG Games\Splinter Cell Chaos Theory",
                @"Program Files (x86)\Ubisoft\Tom Clancy's Splinter Cell Chaos Theory"
            };

            foreach (var d in DriveInfo.GetDrives().Where(dr => dr.IsReady))
            {
                foreach (var r in rels)
                {
                    string candidate = Path.Combine(d.RootDirectory.FullName, r);
                    if (IsValidGameDir(candidate)) return candidate;
                }
            }

            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam"))
                {
                    if (key != null)
                    {
                        string steamPath = key.GetValue("SteamPath") as string;
                        if (!string.IsNullOrEmpty(steamPath))
                        {
                            string vdf = Path.Combine(steamPath.Replace('/', '\\'), "steamapps", "libraryfolders.vdf");
                            if (File.Exists(vdf))
                            {
                                string txt = File.ReadAllText(vdf);
                                foreach (Match m in Regex.Matches(txt, "\"path\"\\s+\"([^\"]+)\""))
                                {
                                    string lib = m.Groups[1].Value.Replace("\\\\", "\\");
                                    string c = Path.Combine(lib, "steamapps", "common", "Splintercell Chaos Theory");
                                    if (IsValidGameDir(c)) return c;
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            return "";
        }

        public static bool IsValidGameDir(string dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            try
            {
                return File.Exists(Path.Combine(dir, "System", "splintercell3.exe"))
                    || File.Exists(Path.Combine(dir, "System", "splintercell3.exe.bak"));
            }
            catch { return false; }
        }

        public static LocalSnapshot CollectSnapshot(string gameDir, bool checkFirewall)
        {
            var s = new LocalSnapshot();
            s.GameDir = gameDir ?? "";
            s.GameFound = IsValidGameDir(s.GameDir);
            s.SteamRunning = IsProcessRunning("steam");
            s.GameRunning = IsProcessRunning("splintercell3");
            if (s.GameRunning)
            {
                var gprocs = Process.GetProcessesByName("splintercell3");
                if (gprocs.Length > 0)
                {
                    var ls = MemoryPatcher.ReadLiveStats(gprocs[0].Id);
                    if (ls.Valid)
                    {
                        s.LiveHooked = ls.Hooked;
                        s.LiveCaveEnabled = ls.CaveEnabled;
                        s.LiveTickHz = ls.TickHz;
                        s.LiveDeltaPatched = ls.DeltaPatched;
                    }
                    foreach (var gp in gprocs) { try { gp.Dispose(); } catch { } }
                }
            }

            if (!s.GameFound) return s;

            string sys = Path.Combine(s.GameDir, "System");
            string verFile = Path.Combine(sys, "scct_coop_version.txt");
            if (File.Exists(verFile)) s.ModVersion = File.ReadAllText(verFile).Trim();

            string enhExe = Path.Combine(s.GameDir, Constants.EnhancerFileName);
            if (File.Exists(enhExe))
            {
                s.EnhancerSize = new FileInfo(enhExe).Length;
                s.EnhancerPresent = (s.EnhancerSize == Constants.EnhancerExpectedSize);
                string fullHash = FullSha256File(enhExe);
                s.EnhancerHashOk = fullHash.Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase);
            }

            s.EnhancedActive = Constants.EnhancedPrimaryItems.Any(i =>
                File.Exists(Path.Combine(sys, i)) || Directory.Exists(Path.Combine(sys, i)));

            s.AudioLeftoversActive = Constants.EnhancedAudioItems.Any(i =>
                File.Exists(Path.Combine(sys, i)));

            string mapsDir = Path.Combine(s.GameDir, "Data", "Maps");
            if (Directory.Exists(mapsDir))
            {
                var maps = Directory.GetFiles(mapsDir, "*_COOP.scl")
                    .OrderBy(p => Path.GetFileName(p).ToLowerInvariant())
                    .ToList();
                s.CoopMapCount = maps.Count;
                var sb = new StringBuilder();
                foreach (var m in maps)
                {
                    sb.Append(Path.GetFileName(m).ToLowerInvariant()).Append(':').Append(ShortSha256File(m)).Append(';');
                }
                s.MapsHash = ShortSha256String(sb.ToString());
            }

            string gameExe = Path.Combine(sys, "splintercell3.exe");
            string preLaaBak = Path.Combine(sys, "splintercell3.exe.bak.prelaa.bak");
            string origBak = File.Exists(preLaaBak) ? preLaaBak : Path.Combine(sys, "splintercell3.exe.bak");
            s.ExeBakHash = ShortSha256File(origBak);
            s.EchelonHash = ShortSha256File(Path.Combine(sys, "Echelon.u"));
            s.EngineHash = ShortSha256File(Path.Combine(sys, "Engine.u"));
            s.ExeLaaEnabled = PeHelper.IsLargeAddressAware(gameExe);

            string remasterDll = Path.Combine(sys, "AVIFIL32.dll");
            string remasterDis = Path.Combine(sys, "AVIFIL32.dll.disabled");
            string remasterIni = Path.Combine(sys, "Remaster.ini");
            s.RemasterInstalled = File.Exists(remasterDll);
            s.RemasterDisabled = !s.RemasterInstalled && File.Exists(remasterDis);
            s.RemasterHash = ShortSha256File(remasterDll);
            s.RemasterIniHash = ShortSha256File(remasterIni);
            if (s.RemasterInstalled && File.Exists(remasterIni))
            {
                s.RemasterRiskyKeys = RemasterIniHelper.FindRiskyKeys(remasterIni);
            }

            string iniPath = Path.Combine(sys, "SplinterCell3.ini");
            if (File.Exists(iniPath))
            {
                foreach (var line in File.ReadAllLines(iniPath))
                {
                    if (line.StartsWith("Language=", StringComparison.OrdinalIgnoreCase))
                    {
                        string val = line.Substring(9).Trim();
                        if (!val.Equals("None", StringComparison.OrdinalIgnoreCase))
                        {
                            s.Language = val;
                            break;
                        }
                    }
                }
            }

            if (File.Exists(gameExe))
            {
                try
                {
                    using (var fs = new FileStream(gameExe, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    {
                        int caveOff = 0x7B6740;
                        if (fs.Length > caveOff + 0x50)
                        {
                            fs.Position = caveOff + 0x20;
                            int enabled = fs.ReadByte();
                            fs.Position = caveOff + 0x43;
                            byte[] ipb = new byte[4];
                            fs.Read(ipb, 0, 4);
                            if (enabled == 1)
                            {
                                s.OnlineCaveDirty = true;
                                s.OnlineCaveIp = new IPAddress(ipb).ToString();
                            }
                        }
                    }
                }
                catch { }
            }

            if (checkFirewall)
            {
                s.FirewallGameOk = FirewallHelper.HasInboundAllowRule(gameExe, "UDP")
                    && FirewallHelper.HasInboundAllowRule(gameExe, "TCP");
                s.FirewallEnhancerOk = s.EnhancerPresent
                    && FirewallHelper.HasInboundAllowRule(enhExe, "UDP");
                s.FirewallSelfOk = FirewallHelper.HasInboundAllowRule(Application.ExecutablePath, "UDP");
            }
            else
            {
                s.FirewallGameOk = true;
                s.FirewallEnhancerOk = true;
                s.FirewallSelfOk = true;
            }

            return s;
        }

        public static string FullSha256File(string path)
        {
            if (!File.Exists(path)) return "";
            try
            {
                using (var sha = SHA256.Create())
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    byte[] h = sha.ComputeHash(fs);
                    return BitConverter.ToString(h).Replace("-", "").ToLowerInvariant();
                }
            }
            catch { return ""; }
        }

        public static string ShortSha256File(string path)
        {
            string f = FullSha256File(path);
            return f.Length >= 12 ? f.Substring(0, 12) : f;
        }

        public static string ShortSha256String(string txt)
        {
            using (var sha = SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(txt));
                return BitConverter.ToString(h).Replace("-", "").Substring(0, 12).ToLowerInvariant();
            }
        }

        public static List<AdapterChoice> ListNetworkAdapters()
        {
            var list = new List<AdapterChoice>();
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                    string label = (ni.Name + " " + ni.Description).ToLowerInvariant();
                    bool isVpn = label.Contains("wireguard") || label.Contains("wintun")
                        || label.Contains("radmin") || label.Contains("zerotier")
                        || label.Contains("tailscale") || label.Contains("hamachi")
                        || label.Contains("tap-windows");

                    int prio = 50;
                    if (label.Contains("wireguard") || label.Contains("wintun")) prio = 1;
                    else if (label.Contains("radmin")) prio = 2;
                    else if (label.Contains("zerotier")) prio = 3;
                    else if (label.Contains("tailscale")) prio = 4;
                    else if (label.Contains("hamachi")) prio = 5;
                    else if (label.Contains("ethernet")) prio = 20;
                    else if (label.Contains("wi-fi") || label.Contains("wifi")) prio = 25;

                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = ua.Address.ToString();
                        if (ip.StartsWith("127.") || ip.StartsWith("169.254.")) continue;

                        if (ip.StartsWith("10.8.0.") && prio > 1) { isVpn = true; prio = 1; }

                        list.Add(new AdapterChoice
                        {
                            Name = ni.Name,
                            Ip = ip,
                            IsVpn = isVpn,
                            Priority = prio
                        });
                    }
                }
            }
            catch { }

            return list.OrderBy(a => a.Priority).ThenBy(a => a.Ip).ToList();
        }
    }

    class LiveStatsSnapshot
    {
        public bool Valid;
        public int Pid;
        public bool Hooked;
        public bool CaveEnabled;
        public string CaveIp = "";
        public string LanPeerIp = "";
        public int TickHz;
        public bool DeltaPatched;
        public uint FrameCounter;
        public uint WarmupFlag;
        public uint SessionPtr;
        public uint SessionState38;
        public uint SyncEnginePtr;
        public uint Step;
        public uint Status;
        public uint Rate7C;
        public uint NegotiatedRate80;
        public uint MaxRate84;
        public uint UserChk0;
        public uint UserChk1;

        public string StateSignature()
        {
            return Hooked + "|" + CaveEnabled + "|" + CaveIp + "|" + TickHz + "|" + DeltaPatched
                + "|" + WarmupFlag + "|" + (SessionPtr != 0) + "|" + SessionState38
                + "|" + (SyncEnginePtr != 0) + "|" + Status + "|" + NegotiatedRate80 + "|" + MaxRate84;
        }

        public string ToShortLine(double fps)
        {
            return "PID=" + Pid
                + " hook=" + (Hooked ? "OK" : "NO")
                + " cave=" + (CaveEnabled ? ("1(" + CaveIp + ")") : "0")
                + " tick=" + TickHz + "Hz"
                + " delta=" + (DeltaPatched ? "PD" : "OR")
                + " fps~" + fps.ToString("0.0")
                + " wf=" + WarmupFlag
                + " s38=" + (SessionPtr != 0 ? SessionState38.ToString() : "-")
                + " se=" + (SyncEnginePtr != 0 ? ("step=" + Step + "/st=" + Status + "/r=" + NegotiatedRate80 + "/" + MaxRate84) : "0")
                + " chk=" + UserChk0.ToString("X") + "/" + UserChk1.ToString("X");
        }
    }

    static class MemoryPatcher
    {
        const uint PROCESS_VM_OPERATION = 0x0008;
        const uint PROCESS_VM_READ = 0x0010;
        const uint PROCESS_VM_WRITE = 0x0020;
        const uint PROCESS_QUERY_INFORMATION = 0x0400;
        const uint PAGE_EXECUTE_READWRITE = 0x40;

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool VirtualProtectEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesRead);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FlushInstructionCache(IntPtr hProcess, IntPtr lpBaseAddress, UIntPtr dwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr hObject);

        public static bool InjectDirectPeer(int pid, IPAddress peerIp, out string error)
        {
            error = "";
            IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero)
            {
                error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")";
                return false;
            }

            try
            {
                long baseLong;
                using (var p = Process.GetProcessById(pid))
                {
                    if (p.MainModule == null)
                    {
                        error = "MainModule inaccessible (abandon injection par securite).";
                        return false;
                    }
                    baseLong = p.MainModule.BaseAddress.ToInt64();
                }

                // Verifier en-tete MZ en memoire
                byte[] mz = new byte[2];
                if (!ReadExact(hProc, (uint)baseLong, mz) || mz[0] != (byte)'M' || mz[1] != (byte)'Z')
                {
                    error = "Signature MZ absente a 0x" + baseLong.ToString("X");
                    return false;
                }

                long deltaLong = baseLong - Constants.PeImageBase;
                uint enabledVa = (uint)(Constants.OnlineCaveEnabledVa + deltaLong);
                uint ipVa = (uint)(Constants.OnlineCaveIpVa + deltaLong);
                uint portVa = (uint)(Constants.OnlineCavePortVa + deltaLong);
                uint gamePortVa = (uint)(Constants.JoinGamePortVa + deltaLong);
                uint lanPeerVa = (uint)(Constants.LanPeerVa + deltaLong);

                byte[] ipBytes = peerIp.GetAddressBytes();
                byte[] discoBe = new byte[] { (byte)(Constants.DiscoveryPort >> 8), (byte)(Constants.DiscoveryPort & 0xFF) };
                byte[] gameLe = BitConverter.GetBytes((uint)Constants.GamePort);

                // Ecrire IP et ports AVANT enabled=1 (jamais d'etat active avec vieille IP)
                if (!WriteExec(hProc, ipVa, ipBytes)) { error = "ecriture peer ip"; return false; }
                if (!WriteExec(hProc, portVa, discoBe)) { error = "ecriture disco port"; return false; }
                if (!WriteExec(hProc, gamePortVa, gameLe)) { error = "ecriture game port"; return false; }
                WriteData(hProc, lanPeerVa, ipBytes);
                if (!WriteExec(hProc, enabledVa, new byte[] { 1 })) { error = "ecriture enabled"; return false; }

                // Relecture de verification
                byte[] chkEn = new byte[1];
                byte[] chkIp = new byte[4];
                if (!ReadExact(hProc, enabledVa, chkEn) || chkEn[0] != 1)
                { error = "relecture enabled != 1"; return false; }
                if (!ReadExact(hProc, ipVa, chkIp) || !chkIp.SequenceEqual(ipBytes))
                { error = "relecture peer ip incoherente"; return false; }

                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        public static byte[] BuildPeriodDelta(byte[] origDelta)
        {
            var outBuf = (byte[])Constants.GetNetDeltaPeriodTemplate.Clone();
            Buffer.BlockCopy(origDelta, 2, outBuf, 2, 4);
            return outBuf;
        }

        public static bool MatchesSetters(byte[] cur, out bool already60)
        {
            already60 = false;
            if (cur == null || cur.Length != Constants.CoopSettersOrig.Length) return false;
            for (int i = 0; i < cur.Length; i++)
            {
                if (i == Constants.CoopMaxTickRateOffset)
                {
                    if (cur[i] == Constants.TargetTickRateByte) { already60 = true; continue; }
                    if (cur[i] != Constants.StockTickRateByte) return false;
                    continue;
                }
                if (cur[i] != Constants.CoopSettersOrig[i]) return false;
            }
            return true;
        }

        public static bool PatchCoopTickRate60(int pid, out string error)
        {
            error = "";
            IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero)
            {
                error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")";
                return false;
            }

            try
            {
                long baseLong;
                using (var p = Process.GetProcessById(pid))
                {
                    if (p.MainModule == null)
                    {
                        error = "MainModule inaccessible.";
                        return false;
                    }
                    baseLong = p.MainModule.BaseAddress.ToInt64();
                }

                byte[] mz = new byte[2];
                if (!ReadExact(hProc, (uint)baseLong, mz) || mz[0] != (byte)'M' || mz[1] != (byte)'Z')
                {
                    error = "Signature MZ absente.";
                    return false;
                }

                long deltaLong = baseLong - Constants.PeImageBase;
                uint settersVa = (uint)(Constants.CoopSettersVa + deltaLong);
                uint tickImmVa = (uint)(settersVa + Constants.CoopMaxTickRateOffset);
                uint deltaVa = (uint)(Constants.GetNetDeltaTimeVa + deltaLong);

                byte[] curSetters = new byte[Constants.CoopSettersOrig.Length];
                if (!ReadExact(hProc, settersVa, curSetters))
                { error = "lecture Setters echouee"; return false; }
                bool settersAlready60;
                if (!MatchesSetters(curSetters, out settersAlready60))
                { error = "signature Setters inattendue (0x1095F1A7)"; return false; }

                byte[] curDelta = new byte[Constants.GetNetDeltaOrig.Length];
                if (!ReadExact(hProc, deltaVa, curDelta))
                { error = "lecture GetNetDeltaTime echouee"; return false; }

                byte[] periodDelta = BuildPeriodDelta(Constants.GetNetDeltaOrig);
                bool deltaAlreadyPatched = curDelta.Take(periodDelta.Length).SequenceEqual(periodDelta);
                bool deltaIsOrig = curDelta.SequenceEqual(Constants.GetNetDeltaOrig);
                if (!deltaAlreadyPatched && !deltaIsOrig)
                { error = "signature GetNetDeltaTime inattendue (0x1095CED0)"; return false; }

                // Ecrire PeriodDelta AVANT de relever le plafond 35 -> 60 Hz
                if (!deltaAlreadyPatched)
                {
                    if (!WriteExec(hProc, deltaVa, periodDelta))
                    { error = "ecriture PeriodDelta echouee"; return false; }
                }
                if (!settersAlready60)
                {
                    if (!WriteExec(hProc, tickImmVa, new byte[] { Constants.TargetTickRateByte }))
                    { error = "ecriture TickRate=60 echouee"; return false; }
                }

                // Relecture de verification
                byte[] chkImm = new byte[1];
                byte[] chkDelta = new byte[periodDelta.Length];
                if (!ReadExact(hProc, tickImmVa, chkImm) || chkImm[0] != Constants.TargetTickRateByte)
                { error = "relecture TickRate != 60"; return false; }
                if (!ReadExact(hProc, deltaVa, chkDelta) || !chkDelta.SequenceEqual(periodDelta))
                { error = "relecture PeriodDelta incoherente"; return false; }

                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        public static LiveStatsSnapshot ReadLiveStats(int pid)
        {
            var s = new LiveStatsSnapshot { Pid = pid };
            IntPtr hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return s;
            try
            {
                long baseLong;
                using (var p = Process.GetProcessById(pid))
                {
                    if (p.MainModule == null) return s;
                    baseLong = p.MainModule.BaseAddress.ToInt64();
                }
                byte[] mz = new byte[2];
                if (!ReadExact(hProc, (uint)baseLong, mz) || mz[0] != (byte)'M' || mz[1] != (byte)'Z') return s;
                long d = baseLong - Constants.PeImageBase;

                byte[] cmp = new byte[1];
                if (ReadExact(hProc, (uint)(Constants.TraceCmpVa + d), cmp)) s.Hooked = (cmp[0] == 0xE9);

                byte[] en = new byte[1];
                if (ReadExact(hProc, (uint)(Constants.OnlineCaveEnabledVa + d), en)) s.CaveEnabled = (en[0] == 1);

                byte[] cip = new byte[4];
                if (ReadExact(hProc, (uint)(Constants.OnlineCaveIpVa + d), cip)) s.CaveIp = new IPAddress(cip).ToString();

                byte[] lip = new byte[4];
                if (ReadExact(hProc, (uint)(Constants.LanPeerVa + d), lip)) s.LanPeerIp = new IPAddress(lip).ToString();

                byte[] tk = new byte[1];
                if (ReadExact(hProc, (uint)(Constants.CoopSettersVa + Constants.CoopMaxTickRateOffset + d), tk)) s.TickHz = tk[0];

                byte[] pd = BuildPeriodDelta(Constants.GetNetDeltaOrig);
                byte[] dl = new byte[pd.Length];
                if (ReadExact(hProc, (uint)(Constants.GetNetDeltaTimeVa + d), dl))
                    s.DeltaPatched = dl.SequenceEqual(pd);

                s.FrameCounter = ReadU32(hProc, (uint)(Constants.FrameCounterVa + d));
                s.WarmupFlag = ReadU32(hProc, (uint)(Constants.WarmupFlagVa + d));
                s.UserChk0 = ReadU32(hProc, (uint)(Constants.UserChecksum0Va + d));
                s.UserChk1 = ReadU32(hProc, (uint)(Constants.UserChecksum1Va + d));
                s.SessionPtr = ReadU32(hProc, (uint)(Constants.SessionPtrVa + d));
                if (s.SessionPtr != 0) s.SessionState38 = ReadU32(hProc, s.SessionPtr + 0x38);
                s.SyncEnginePtr = ReadU32(hProc, (uint)(Constants.SyncEnginePtrVa + d));
                if (s.SyncEnginePtr != 0)
                {
                    s.Step = ReadU32(hProc, s.SyncEnginePtr + 0x5C);
                    s.Status = ReadU32(hProc, s.SyncEnginePtr + 0x68);
                    s.Rate7C = ReadU32(hProc, s.SyncEnginePtr + 0x7C);
                    s.NegotiatedRate80 = ReadU32(hProc, s.SyncEnginePtr + 0x80);
                    s.MaxRate84 = ReadU32(hProc, s.SyncEnginePtr + 0x84);
                }
                s.Valid = true;
            }
            catch { }
            finally { CloseHandle(hProc); }
            return s;
        }

        static uint ReadU32(IntPtr hProc, uint va)
        {
            byte[] buf = new byte[4];
            if (!ReadExact(hProc, va, buf)) return 0;
            return BitConverter.ToUInt32(buf, 0);
        }

        static bool ReadExact(IntPtr hProc, uint va, byte[] buf)
        {
            UIntPtr read;
            return ReadProcessMemory(hProc, new IntPtr(va), buf, new UIntPtr((uint)buf.Length), out read)
                && read.ToUInt32() == (uint)buf.Length;
        }

        static bool WriteExec(IntPtr hProc, uint va, byte[] data)
        {
            uint oldProt;
            IntPtr addr = new IntPtr(va);
            UIntPtr size = new UIntPtr((uint)data.Length);
            if (!VirtualProtectEx(hProc, addr, size, PAGE_EXECUTE_READWRITE, out oldProt)) return false;
            UIntPtr written;
            bool ok = WriteProcessMemory(hProc, addr, data, size, out written) && written.ToUInt32() == (uint)data.Length;
            uint tmp;
            VirtualProtectEx(hProc, addr, size, oldProt, out tmp);
            FlushInstructionCache(hProc, addr, size);
            return ok;
        }

        static bool WriteData(IntPtr hProc, uint va, byte[] data)
        {
            UIntPtr written;
            return WriteProcessMemory(hProc, new IntPtr(va), data, new UIntPtr((uint)data.Length), out written)
                && written.ToUInt32() == (uint)data.Length;
        }
    }

    public class MainForm : Form
    {
        TextBox txtGameDir;
        TextBox txtFriendIp;
        TextBox txtFriendCode;
        ComboBox cmbAdapter;
        CheckBox chkCleanAudio;
        CheckBox chkInjectUnicast;
        CheckBox chkTick60;
        CheckBox chkLiveLog;
        Button btnBrowse;
        Button btnCheckFix;
        Button btnStartSteam;
        Button btnToggleRemaster;
        Button btnRemasterPreset;
        Button btnToggleLaa;
        Button btnRestore;
        Button btnTestPeer;
        Button btnLaunchLan;
        Button btnAttachLive;
        Button btnHostCode;
        Button btnJoinCode;
        ListView lvChecks;
        RichTextBox rtbLog;
        Label lblStatus;

        LocalSnapshot currentSnap = new LocalSnapshot();
        UdpClient parityServer;
        volatile bool serverRunning = true;
        volatile bool isBusy = false;
        volatile bool tick60Desired = true;
        volatile bool liveLogActive = true;
        Process runningEnhancerProc;

        readonly Color BgDark = Color.FromArgb(18, 22, 24);
        readonly Color PanelDark = Color.FromArgb(26, 32, 35);
        readonly Color AccentGreen = Color.FromArgb(64, 210, 120);
        readonly Color TextLight = Color.FromArgb(230, 236, 238);
        readonly Color TextMuted = Color.FromArgb(150, 165, 170);
        readonly Color BadRed = Color.FromArgb(235, 95, 95);
        readonly Color WarnAmber = Color.FromArgb(240, 185, 70);

        public MainForm()
        {
            Text = "SCCT Chaos Theory — Client Co-op First Try v" + Constants.ClientVersion;
            Size = new Size(960, 870);
            MinimumSize = new Size(940, 850);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgDark;
            ForeColor = TextLight;
            Font = new Font("Segoe UI", 9.5f);

            BuildUi();

            Load += async (s, e) =>
            {
                string detected = GameChecker.AutoDetectGameDir();
                txtGameDir.Text = detected;
                RefreshAdapters();
                StartParityListener();
                StartLiveStatsMonitor();
                Log("Client SCCT First Try v" + Constants.ClientVersion + " pret.");
                if (!string.IsNullOrEmpty(detected))
                    Log("Jeu detecte : " + detected);
                else
                    Log("Dossier du jeu introuvable automatiquement : clique sur Parcourir.");
                await RunLocalCheckAsync(false);
            };

            FormClosing += (s, e) =>
            {
                serverRunning = false;
                liveLogActive = false;
                try { if (parityServer != null) parityServer.Close(); } catch { }
                DetachEnhancerProcess();
            };
        }

        void BuildUi()
        {
            var header = new Panel { Dock = DockStyle.Top, Height = 58, BackColor = PanelDark, Padding = new Padding(16, 10, 16, 8) };
            var lblTitle = new Label
            {
                Text = "SPLINTER CELL: CHAOS THEORY — CO-OP FIRST TRY v" + Constants.ClientVersion,
                Font = new Font("Segoe UI", 13f, FontStyle.Bold),
                ForeColor = AccentGreen,
                AutoSize = true,
                Location = new Point(16, 8)
            };
            lblStatus = new Label
            {
                Text = "Initialisation...",
                Font = new Font("Segoe UI", 9f),
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(17, 34)
            };
            header.Controls.Add(lblTitle);
            header.Controls.Add(lblStatus);
            // En WinForms, DockStyle.Fill doit etre ajoute AVANT DockStyle.Top pour commencer sous le header
            var body = new Panel { Dock = DockStyle.Fill };
            Controls.Add(body);
            Controls.Add(header);

            var lblDir = new Label { Text = "Dossier du jeu :", Location = new Point(14, 14), AutoSize = true, ForeColor = TextMuted };
            txtGameDir = new TextBox { Location = new Point(120, 11), Width = 700, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            btnBrowse = MakeButton("Parcourir...", 830, 10, 100, 25, Color.FromArgb(45, 55, 60));
            btnBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnBrowse.Click += async (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog())
                {
                    fbd.Description = "Selectionne le dossier Splintercell Chaos Theory";
                    if (fbd.ShowDialog() == DialogResult.OK)
                    {
                        txtGameDir.Text = fbd.SelectedPath;
                        await RunLocalCheckAsync(false);
                    }
                }
            };
            body.Controls.AddRange(new Control[] { lblDir, txtGameDir, btnBrowse });

            lvChecks = new ListView
            {
                Location = new Point(14, 46),
                Width = 916,
                Height = 250,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                BackColor = PanelDark,
                ForeColor = TextLight,
                BorderStyle = BorderStyle.FixedSingle,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            lvChecks.Columns.Add("Verification", 265);
            lvChecks.Columns.Add("Statut", 105);
            lvChecks.Columns.Add("Detail", 522);
            lvChecks.UseCompatibleStateImageBehavior = false;
            body.Controls.Add(lvChecks);

            // Ligne 1 de boutons
            btnCheckFix = MakeButton("Tout verifier / Reparer", 14, 304, 195, 34, AccentGreen, Color.FromArgb(12, 20, 14));
            btnCheckFix.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            btnCheckFix.Click += async (s, e) => await RunLocalCheckAsync(true);

            btnStartSteam = MakeButton("Lancer Steam", 218, 304, 118, 34, Color.FromArgb(45, 70, 95));
            btnStartSteam.Click += (s, e) =>
            {
                try { Process.Start("steam://open/main"); Log("Lancement de Steam..."); }
                catch (Exception ex) { Log("Erreur Steam : " + ex.Message); }
            };

            chkCleanAudio = new CheckBox
            {
                Text = "Desactiver aussi dsound/alsoft (audio d'origine)",
                Location = new Point(346, 311),
                AutoSize = true,
                ForeColor = TextMuted,
                Checked = true
            };

            btnRestore = MakeButton("Restaurer EnhancedSCCT", 748, 304, 182, 34, Color.FromArgb(85, 50, 50));
            btnRestore.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnRestore.Click += async (s, e) => await RestoreAsync();

            // Ligne 2 de boutons (Remaster & LAA 1-clic)
            btnToggleRemaster = MakeButton("Remaster ON/OFF", 14, 344, 180, 30, Color.FromArgb(52, 66, 72));
            btnToggleRemaster.Click += async (s, e) => await ToggleRemasterAsync();

            btnRemasterPreset = MakeButton("Preset Remaster Ultra-Stable Co-op", 204, 344, 260, 30, Color.FromArgb(45, 92, 74));
            btnRemasterPreset.Click += async (s, e) => await ApplyRemasterPresetAsync();

            btnToggleLaa = MakeButton("Basculer LAA 4 Go", 474, 344, 165, 30, Color.FromArgb(62, 68, 92));
            btnToggleLaa.Click += async (s, e) => await ToggleLaaAsync();

            var lblTipLaa = new Label
            {
                Text = "LAA 4 Go + Preset Stable = reduit les crashs memoire",
                Location = new Point(648, 351),
                AutoSize = true,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.5f)
            };

            body.Controls.AddRange(new Control[] {
                btnCheckFix, btnStartSteam, chkCleanAudio, btnRestore,
                btnToggleRemaster, btnRemasterPreset, btnToggleLaa, lblTipLaa
            });

            // Panneau Reseau / Parite
            var grpNet = new GroupBox
            {
                Text = " Reseau && Verification de parite avec ton ami (UDP 9106 / 9100 / 9103) ",
                Location = new Point(14, 384),
                Width = 916,
                Height = 172,
                ForeColor = AccentGreen,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            body.Controls.Add(grpNet);

            var lblAd = new Label { Text = "Carte reseau (bind) :", Location = new Point(14, 28), AutoSize = true, ForeColor = TextLight };
            cmbAdapter = new ComboBox { Location = new Point(148, 24), Width = 470, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = PanelDark, ForeColor = TextLight };
            var btnRefreshNet = MakeButton("Actualiser", 628, 23, 95, 26, Color.FromArgb(45, 55, 60));
            btnRefreshNet.Click += (s, e) => RefreshAdapters();

            var lblFriend = new Label { Text = "IP VPN/LAN de l'ami :", Location = new Point(14, 62), AutoSize = true, ForeColor = TextLight };
            txtFriendIp = new TextBox { Location = new Point(148, 59), Width = 170, Text = "10.8.0.3", BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            btnTestPeer = MakeButton("Tester mon ami (parite)", 328, 57, 185, 27, Color.FromArgb(45, 95, 80));
            btnTestPeer.Click += async (s, e) => await TestPeerAsync();

            chkInjectUnicast = new CheckBox
            {
                Text = "Forcer decouverte unicast vers IP ami (indispensable sur VPN)",
                Location = new Point(14, 92),
                AutoSize = true,
                Checked = true,
                ForeColor = TextLight
            };

            chkTick60 = new CheckBox
            {
                Text = "Debrider Coop 60 FPS (TickRate 60 Hz — les 2 joueurs doivent l'activer !)",
                Location = new Point(14, 115),
                AutoSize = true,
                Checked = true,
                ForeColor = AccentGreen
            };
            chkTick60.CheckedChanged += (s, e) =>
            {
                tick60Desired = chkTick60.Checked;
                currentSnap.Tick60Enabled = tick60Desired;
            };

            btnLaunchLan = MakeButton("LANCER LE COOP (LAN / VPN)", 560, 54, 340, 38, AccentGreen, Color.FromArgb(12, 20, 14));
            btnLaunchLan.Font = new Font("Segoe UI", 10.2f, FontStyle.Bold);
            btnLaunchLan.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnLaunchLan.Click += async (s, e) => await LaunchLanAsync();

            btnAttachLive = MakeButton("Attacher jeu ouvert (Steam)", 560, 96, 215, 28, Color.FromArgb(52, 82, 98));
            btnAttachLive.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnAttachLive.Click += async (s, e) => await AttachLiveAsync();

            chkLiveLog = new CheckBox
            {
                Text = "Log stats live",
                Location = new Point(784, 100),
                AutoSize = true,
                Checked = true,
                ForeColor = TextLight
            };
            chkLiveLog.CheckedChanged += (s, e) => { liveLogActive = chkLiveLog.Checked; };

            var lblFallback = new Label { Text = "Secours Code ami :", Location = new Point(14, 143), AutoSize = true, ForeColor = TextMuted };
            btnHostCode = MakeButton("Host (Code ami)", 148, 139, 130, 25, Color.FromArgb(50, 62, 70));
            btnHostCode.Click += (s, e) => LaunchOnlineMode(true);
            txtFriendCode = new TextBox { Location = new Point(290, 141), Width = 90, CharacterCasing = CharacterCasing.Upper, MaxLength = 5, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            btnJoinCode = MakeButton("Join Code", 388, 139, 100, 25, Color.FromArgb(50, 62, 70));
            btnJoinCode.Click += (s, e) => LaunchOnlineMode(false);

            var lblTip = new Label { Text = "Coop vanilla=35 FPS | 60 Hz=62.5 FPS (vitesse 1x) | evitez quicksave", Location = new Point(526, 142), AutoSize = true, ForeColor = WarnAmber, Font = new Font("Segoe UI", 8.3f, FontStyle.Bold) };

            grpNet.Controls.AddRange(new Control[] {
                lblAd, cmbAdapter, btnRefreshNet,
                lblFriend, txtFriendIp, btnTestPeer,
                chkInjectUnicast, chkTick60, btnLaunchLan, btnAttachLive, chkLiveLog,
                lblFallback, btnHostCode, txtFriendCode, btnJoinCode, lblTip
            });

            rtbLog = new RichTextBox
            {
                Location = new Point(14, 566),
                Width = 916,
                Height = 148,
                ReadOnly = true,
                BackColor = Color.FromArgb(12, 15, 17),
                ForeColor = Color.FromArgb(190, 215, 200),
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.8f),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };
            body.Controls.Add(rtbLog);
        }

        Button MakeButton(string text, int x, int y, int w, int h, Color bg, Color? fg = null)
        {
            var b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(w, h),
                FlatStyle = FlatStyle.Flat,
                BackColor = bg,
                ForeColor = fg ?? TextLight,
                Cursor = Cursors.Hand
            };
            b.FlatAppearance.BorderSize = 0;
            return b;
        }

        bool CanTouchUi()
        {
            return !IsDisposed && !Disposing && IsHandleCreated;
        }

        void SafeUi(Action act)
        {
            if (!CanTouchUi()) return;
            try
            {
                if (InvokeRequired) BeginInvoke(act);
                else act();
            }
            catch { }
        }

        void SetBusy(bool busy)
        {
            isBusy = busy;
            SafeUi(() =>
            {
                bool en = !busy;
                btnCheckFix.Enabled = en;
                btnRestore.Enabled = en;
                btnToggleRemaster.Enabled = en;
                btnRemasterPreset.Enabled = en;
                btnToggleLaa.Enabled = en;
                btnTestPeer.Enabled = en;
                btnLaunchLan.Enabled = en;
                btnAttachLive.Enabled = en;
                btnHostCode.Enabled = en;
                btnJoinCode.Enabled = en;
            });
        }

        void Log(string msg)
        {
            SafeUi(() =>
            {
                if (rtbLog == null || rtbLog.IsDisposed) return;
                string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg + Environment.NewLine;
                rtbLog.AppendText(line);
                rtbLog.SelectionStart = rtbLog.TextLength;
                rtbLog.ScrollToCaret();
            });
        }

        void SetStatus(string msg, Color col)
        {
            SafeUi(() =>
            {
                if (lblStatus == null || lblStatus.IsDisposed) return;
                lblStatus.Text = msg;
                lblStatus.ForeColor = col;
            });
        }

        void AddCheckRow(string label, string status, string detail, Color col)
        {
            SafeUi(() =>
            {
                if (lvChecks == null || lvChecks.IsDisposed) return;
                var item = new ListViewItem(label);
                item.SubItems.Add(status);
                item.SubItems.Add(detail);
                item.ForeColor = col;
                lvChecks.Items.Add(item);
            });
        }

        void RefreshAdapters()
        {
            var prev = cmbAdapter.SelectedItem as AdapterChoice;
            string prevIp = prev != null ? prev.Ip : "";
            var adapters = GameChecker.ListNetworkAdapters();
            cmbAdapter.Items.Clear();
            int selIdx = 0;
            for (int i = 0; i < adapters.Count; i++)
            {
                cmbAdapter.Items.Add(adapters[i]);
                if (!string.IsNullOrEmpty(prevIp) && adapters[i].Ip == prevIp) selIdx = i;
            }
            if (cmbAdapter.Items.Count > 0)
            {
                cmbAdapter.SelectedIndex = selIdx;
                var top = adapters[selIdx];
                Log("Carte reseau selectionnee : " + top.ToString());
                if (string.IsNullOrEmpty(prevIp))
                {
                    if (top.Ip == "10.8.0.2") txtFriendIp.Text = "10.8.0.3";
                    else if (top.Ip == "10.8.0.3") txtFriendIp.Text = "10.8.0.2";
                }
            }
        }

        void StartLiveStatsMonitor()
        {
            Task.Run(() =>
            {
                int lastPid = 0;
                uint lastFc = 0;
                DateTime lastFcTime = DateTime.UtcNow;
                string lastSig = "";
                int tickCount = 0;
                while (serverRunning)
                {
                    Thread.Sleep(1000);
                    if (!liveLogActive) continue;
                    var procs = Process.GetProcessesByName("splintercell3");
                    if (procs.Length == 0)
                    {
                        if (lastPid != 0)
                        {
                            AppendLiveLog("Jeu ferme (ancien PID=" + lastPid + ").");
                            lastPid = 0; lastSig = ""; lastFc = 0;
                        }
                        continue;
                    }
                    int pid = procs[0].Id;
                    foreach (var p in procs) { try { p.Dispose(); } catch { } }
                    var st = MemoryPatcher.ReadLiveStats(pid);
                    if (!st.Valid) continue;

                    DateTime now = DateTime.UtcNow;
                    double dt = (now - lastFcTime).TotalSeconds;
                    double fps = (pid == lastPid && dt > 0.2 && st.FrameCounter >= lastFc)
                        ? ((st.FrameCounter - lastFc) / dt) : 0.0;
                    lastFc = st.FrameCounter;
                    lastFcTime = now;
                    lastPid = pid;

                    string sig = st.StateSignature();
                    tickCount++;
                    if (sig != lastSig || (st.SyncEnginePtr != 0 && (tickCount % 3 == 0)) || (tickCount % 10 == 0))
                    {
                        string prefix = (sig != lastSig) ? "[LIVE CHG] " : "[LIVE] ";
                        AppendLiveLog(prefix + st.ToShortLine(fps));
                        lastSig = sig;
                    }
                }
            });
        }

        void AppendLiveLog(string line)
        {
            Log(line);
            try
            {
                string gameDir = currentSnap != null ? currentSnap.GameDir : "";
                if (!string.IsNullOrEmpty(gameDir))
                {
                    string path = Path.Combine(gameDir, "System", "scct_live_stats.log");
                    File.AppendAllText(path, "[" + DateTime.Now.ToString("HH:mm:ss.fff") + "] " + line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }

        void StartParityListener()
        {
            try
            {
                parityServer = new UdpClient(Constants.ParityPort);
                Task.Run(() =>
                {
                    var ep = new IPEndPoint(IPAddress.Any, 0);
                    while (serverRunning)
                    {
                        try
                        {
                            byte[] buf = parityServer.Receive(ref ep);
                            string req = Encoding.UTF8.GetString(buf);
                            if (req.StartsWith("SCCT_PARITY_PING"))
                            {
                                string resp = "SCCT_PARITY_PONG\n" + currentSnap.Serialize();
                                byte[] rb = Encoding.UTF8.GetBytes(resp);
                                parityServer.Send(rb, rb.Length, ep);
                                Log("Requete de parite recue de " + ep.Address);
                            }
                        }
                        catch { if (!serverRunning) break; }
                    }
                });
                Log("Ecoute de parite demarree sur UDP " + Constants.ParityPort);
            }
            catch (Exception ex)
            {
                Log("Avertissement port de parite UDP " + Constants.ParityPort + " : " + ex.Message);
            }
        }

        async Task RunLocalCheckAsync(bool repair)
        {
            if (isBusy) return;
            SetBusy(true);

            string gameDir = txtGameDir.Text.Trim();
            bool cleanAudio = chkCleanAudio.Checked;
            SafeUi(() => lvChecks.Items.Clear());

            try
            {
                await Task.Run(() =>
                {
                    if (!GameChecker.IsValidGameDir(gameDir))
                    {
                        gameDir = GameChecker.AutoDetectGameDir();
                        if (!string.IsNullOrEmpty(gameDir))
                            SafeUi(() => txtGameDir.Text = gameDir);
                    }

                    if (!GameChecker.IsValidGameDir(gameDir))
                    {
                        AddCheckRow("Jeu Splinter Cell: Chaos Theory", "ERREUR", "Dossier introuvable. Clique sur Parcourir.", BadRed);
                        SetStatus("Dossier du jeu manquant.", BadRed);
                        return;
                    }

                    string sys = Path.Combine(gameDir, "System");
                    string backupSys = Path.Combine(gameDir, "_EnhancedSCCT_backup", "System");
                    string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);

                    if (repair)
                    {
                        if (GameChecker.IsProcessRunning("splintercell3"))
                        {
                            Log("Ferme splintercell3.exe avant de reparer !");
                            SetStatus("Ferme le jeu avant de reparer.", BadRed);
                            return;
                        }

                        // 1. Telechargement atomique (.tmp) + SHA-256 epingle
                        bool needDownload = !File.Exists(enhExe)
                            || new FileInfo(enhExe).Length != Constants.EnhancerExpectedSize
                            || !GameChecker.FullSha256File(enhExe).Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase);

                        if (needDownload)
                        {
                            string tmp = enhExe + ".tmp";
                            Log("Telechargement de " + Constants.EnhancerFileName + " depuis GitHub...");
                            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                            using (var wc = new WebClient())
                            {
                                wc.Headers["User-Agent"] = "SCCTFirstTry";
                                wc.DownloadFile(Constants.EnhancerDownloadUrl, tmp);
                            }
                            string dlHash = GameChecker.FullSha256File(tmp);
                            if (!dlHash.Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase))
                            {
                                try { File.Delete(tmp); } catch { }
                                throw new Exception("SHA-256 invalide pour scct_coop_enhancer-1.3.0.exe : " + dlHash);
                            }
                            if (File.Exists(enhExe)) File.Delete(enhExe);
                            File.Move(tmp, enhExe);
                            Log("Telechargement verifie (SHA-256 OK).");
                        }

                        // 2. Sauvegarde / desactivation EnhancedSCCT (+ audio leftovers)
                        Directory.CreateDirectory(backupSys);
                        foreach (var name in Constants.EnhancedPrimaryItems) MoveToBackup(sys, backupSys, name);
                        if (cleanAudio)
                        {
                            foreach (var name in Constants.EnhancedAudioItems) MoveToBackup(sys, backupSys, name);
                        }

                        // 3. Patch v1.3.0 si besoin
                        var pre = GameChecker.CollectSnapshot(gameDir, false);
                        if (pre.ModVersion != Constants.EnhancerVersion || pre.CoopMapCount < 11)
                        {
                            Log("Application du patch scct_coop_enhancer v" + Constants.EnhancerVersion + "...");
                            int rc = RunProcessCapture(enhExe, "--cli --game-dir \"" + gameDir + "\"", gameDir, 120000);
                            Log("Patch termine (code " + rc + ").");
                        }

                        // 4. Preset Remaster Ultra-Stable Co-op si Remaster actif et cles risquees
                        string remasterIni = Path.Combine(sys, "Remaster.ini");
                        if (File.Exists(Path.Combine(sys, "AVIFIL32.dll")) && File.Exists(remasterIni))
                        {
                            var risky = RemasterIniHelper.FindRiskyKeys(remasterIni);
                            if (risky.Count > 0)
                            {
                                int ch = RemasterIniHelper.ApplySafePreset(remasterIni);
                                Log("Preset Remaster Ultra-Stable Co-op applique (" + ch + " cle(s) corrigee(s)).");
                            }
                        }

                        // 5. Regles pare-feu Windows
                        var fwSnap = GameChecker.CollectSnapshot(gameDir, true);
                        if (!fwSnap.FirewallGameOk || !fwSnap.FirewallEnhancerOk || !fwSnap.FirewallSelfOk)
                        {
                            Log("Ajout des regles pare-feu Windows...");
                            if (FirewallHelper.IsAdmin())
                            {
                                bool ok1 = FirewallHelper.AddAllowRules(Path.Combine(sys, "splintercell3.exe"), "SCCT FirstTry - Game");
                                bool ok2 = FirewallHelper.AddAllowRules(enhExe, "SCCT FirstTry - Enhancer");
                                bool ok3 = FirewallHelper.AddAllowRules(Application.ExecutablePath, "SCCT FirstTry - Parity");
                                Log((ok1 && ok2 && ok3) ? "Regles pare-feu ajoutees." : "Echec partiel des regles pare-feu.");
                            }
                            else
                            {
                                try
                                {
                                    var psi = new ProcessStartInfo(Application.ExecutablePath, "--fix-firewall \"" + gameDir + "\"")
                                    {
                                        Verb = "runas",
                                        UseShellExecute = true
                                    };
                                    using (var p = Process.Start(psi))
                                    {
                                        if (p != null && p.WaitForExit(30000) && p.ExitCode == 0)
                                            Log("Regles pare-feu appliquees via UAC.");
                                        else
                                            Log("UAC refuse, expire ou echoue.");
                                    }
                                }
                                catch (Exception ex)
                                {
                                    Log("Elevation pare-feu refusee : " + ex.Message);
                                }
                            }
                        }
                    }

                    var snap = GameChecker.CollectSnapshot(gameDir, true);
                    snap.Tick60Enabled = tick60Desired;
                    currentSnap = snap;

                    AddCheckRow("Dossier du jeu", snap.GameFound ? "OK" : "ERREUR", snap.GameDir, snap.GameFound ? AccentGreen : BadRed);
                    AddCheckRow("Lanceur " + Constants.EnhancerFileName,
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "OK" : "ERREUR",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "Officiel v1.3.0 (SHA-256 OK)" : "Absent ou hash invalide — clique 'Tout verifier / Reparer'",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? AccentGreen : BadRed);
                    AddCheckRow("Version du patch coop",
                        snap.ModVersion == Constants.EnhancerVersion ? "OK" : "ERREUR",
                        string.IsNullOrEmpty(snap.ModVersion) ? "Non installe" : "v" + snap.ModVersion + " (attendu v" + Constants.EnhancerVersion + ")",
                        snap.ModVersion == Constants.EnhancerVersion ? AccentGreen : BadRed);
                    AddCheckRow("Cartes solo -> coop",
                        snap.CoopMapCount >= 11 ? "OK" : "MANQUANT",
                        snap.CoopMapCount + " fichiers *_COOP.scl (SHA256 " + snap.MapsHash + ")",
                        snap.CoopMapCount >= 11 ? AccentGreen : BadRed);
                    AddCheckRow("Conflit EnhancedSCCT",
                        !snap.EnhancedActive ? "OK" : "CONFLIT",
                        !snap.EnhancedActive ? "Desactive (_EnhancedSCCT_backup)" : "ACTIF ! Incompatible avec v1.3.0",
                        !snap.EnhancedActive ? AccentGreen : BadRed);
                    AddCheckRow("Restes audio (dsound/alsoft)",
                        !snap.AudioLeftoversActive ? "PROPRE" : "INFO",
                        !snap.AudioLeftoversActive ? "Audio DARE d'origine" : "Presents — coche la case et clique Reparer",
                        !snap.AudioLeftoversActive ? AccentGreen : WarnAmber);
                    AddCheckRow("Remaster (AVIFIL32.dll)",
                        snap.RemasterInstalled ? (snap.RemasterRiskyKeys.Count == 0 ? "STABLE" : "RISQUE") : (snap.RemasterDisabled ? "DESACTIVE" : "ABSENT"),
                        snap.RemasterInstalled
                            ? (snap.RemasterRiskyKeys.Count == 0
                                ? "Preset Ultra-Stable OK (INI=" + snap.RemasterIniHash + ")"
                                : snap.RemasterRiskyKeys.Count + " cle(s) risquee(s) : " + string.Join(", ", snap.RemasterRiskyKeys.Take(4).ToArray()))
                            : (snap.RemasterDisabled ? "AVIFIL32.dll.disabled (clique Remaster ON/OFF)" : "Non installe (visuel vanilla)"),
                        snap.RemasterInstalled ? (snap.RemasterRiskyKeys.Count == 0 ? AccentGreen : BadRed) : TextMuted);
                    AddCheckRow("Memoire LAA (4 Go)",
                        snap.ExeLaaEnabled ? "4 GO OK" : "2 GO",
                        snap.ExeLaaEnabled ? "Flag LAA 0x0020 actif (limite 4 Go)" : "Non actif — clique 'Basculer LAA 4 Go' (evite OOM)",
                        snap.ExeLaaEnabled ? AccentGreen : WarnAmber);
                    AddCheckRow("Pare-feu (jeu / enhancer / client)",
                        (snap.FirewallGameOk && snap.FirewallEnhancerOk && snap.FirewallSelfOk) ? "OK" : "A REPARER",
                        "jeu=" + (snap.FirewallGameOk ? "OK" : "KO") + " | enhancer=" + (snap.FirewallEnhancerOk ? "OK" : "KO") + " | client9106=" + (snap.FirewallSelfOk ? "OK" : "KO"),
                        (snap.FirewallGameOk && snap.FirewallEnhancerOk && snap.FirewallSelfOk) ? AccentGreen : BadRed);
                    AddCheckRow("Steam lance",
                        snap.SteamRunning ? "OK" : "ATTENTION",
                        snap.SteamRunning ? "Steam est ouvert" : "Ouvre Steam AVANT de lancer le jeu (evite exit 53)",
                        snap.SteamRunning ? AccentGreen : WarnAmber);
                    if (snap.OnlineCaveDirty)
                    {
                        AddCheckRow("Ancienne IP en ligne dans .exe", "INFO", "IP residuelle " + snap.OnlineCaveIp + " (nettoyee au lancement LAN)", WarnAmber);
                    }

                    if (snap.AllLocalOk)
                    {
                        SetStatus("PRET en local — teste la parite avec ton ami puis lance !", AccentGreen);
                        Log("Verification locale : TOUT EST OK.");
                    }
                    else
                    {
                        SetStatus("Des elements doivent etre corriges — clique 'Tout verifier / Reparer'.", WarnAmber);
                    }
                });
            }
            catch (Exception ex)
            {
                Log("Erreur verification : " + ex.Message);
                SetStatus("Erreur : " + ex.Message, BadRed);
            }
            finally
            {
                SetBusy(false);
            }
        }

        async Task ToggleRemasterAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            if (!GameChecker.IsValidGameDir(gameDir)) return;
            if (GameChecker.IsProcessRunning("splintercell3")) { Log("Ferme le jeu d'abord."); return; }
            string sys = Path.Combine(gameDir, "System");
            string onPath = Path.Combine(sys, "AVIFIL32.dll");
            string offPath = Path.Combine(sys, "AVIFIL32.dll.disabled");
            try
            {
                if (File.Exists(onPath))
                {
                    if (File.Exists(offPath)) File.Delete(offPath);
                    File.Move(onPath, offPath);
                    Log("Remaster DESACTIVE (AVIFIL32.dll -> .disabled).");
                }
                else if (File.Exists(offPath))
                {
                    File.Move(offPath, onPath);
                    Log("Remaster REACTIVE (AVIFIL32.dll).");
                }
                else
                {
                    Log("AVIFIL32.dll introuvable dans System\\.");
                }
            }
            catch (Exception ex) { Log("Erreur bascule Remaster : " + ex.Message); }
            await RunLocalCheckAsync(false);
        }

        async Task ApplyRemasterPresetAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            string iniPath = Path.Combine(gameDir, "System", "Remaster.ini");
            if (!File.Exists(iniPath)) { Log("Remaster.ini introuvable dans System\\."); return; }
            try
            {
                int ch = RemasterIniHelper.ApplySafePreset(iniPath);
                Log("Preset Remaster Ultra-Stable Co-op applique (" + ch + " cle(s) mise(s) a jour).");
            }
            catch (Exception ex) { Log("Erreur preset Remaster : " + ex.Message); }
            await RunLocalCheckAsync(false);
        }

        async Task ToggleLaaAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            if (!GameChecker.IsValidGameDir(gameDir)) return;
            if (GameChecker.IsProcessRunning("splintercell3")) { Log("Ferme le jeu d'abord."); return; }
            string sys = Path.Combine(gameDir, "System");
            string exePath = Path.Combine(sys, "splintercell3.exe");
            string bakPath = Path.Combine(sys, "splintercell3.exe.bak");
            bool enable = !PeHelper.IsLargeAddressAware(exePath);
            string msg;
            PeHelper.SetLargeAddressAware(exePath, enable, out msg);
            Log(msg);
            if (File.Exists(bakPath))
            {
                string msgBak;
                if (PeHelper.SetLargeAddressAware(bakPath, enable, out msgBak))
                    Log("(.bak) " + msgBak + " — conserve au lancement --lan.");
            }
            await RunLocalCheckAsync(false);
        }

        void MoveToBackup(string sys, string backupSys, string name)
        {
            try
            {
                string src = Path.Combine(sys, name);
                string dst = Path.Combine(backupSys, name);
                if (File.Exists(src))
                {
                    if (File.Exists(dst)) File.Delete(dst);
                    File.Move(src, dst);
                    Log("Sauvegarde & desactive : " + name);
                }
                else if (Directory.Exists(src))
                {
                    if (Directory.Exists(dst)) Directory.Delete(dst, true);
                    Directory.Move(src, dst);
                    Log("Sauvegarde & desactive : " + name + "\\");
                }
            }
            catch (Exception ex)
            {
                Log("Impossible de deplacer " + name + " : " + ex.Message);
            }
        }

        async Task TestPeerAsync()
        {
            if (isBusy) return;
            string ipStr = txtFriendIp.Text.Trim();
            IPAddress ip;
            if (!IPAddress.TryParse(ipStr, out ip))
            {
                Log("IP invalide : " + ipStr);
                return;
            }

            SetBusy(true);
            string gameDir = txtGameDir.Text.Trim();
            Log("Test de parite vers " + ipStr + " (UDP " + Constants.ParityPort + ")...");

            try
            {
                await Task.Run(() =>
                {
                    // Rafraichir le snapshot local avant comparaison
                    currentSnap = GameChecker.CollectSnapshot(gameDir, true);
                    currentSnap.Tick60Enabled = tick60Desired;

                    try
                    {
                        using (var pinger = new Ping())
                        {
                            var pr = pinger.Send(ip, 2000);
                            if (pr.Status == IPStatus.Success)
                                Log("  [PING] ICMP OK en " + pr.RoundtripTime + " ms");
                            else
                                Log("  [PING] Pas de reponse ICMP (" + pr.Status + ").");
                        }
                    }
                    catch { }

                    try
                    {
                        using (var cli = new UdpClient())
                        {
                            cli.Client.ReceiveTimeout = 3000;
                            var ep = new IPEndPoint(ip, Constants.ParityPort);
                            byte[] req = Encoding.UTF8.GetBytes("SCCT_PARITY_PING");
                            var sw = Stopwatch.StartNew();
                            cli.Send(req, req.Length, ep);
                            var rem = new IPEndPoint(IPAddress.Any, 0);
                            byte[] resp = cli.Receive(ref rem);
                            sw.Stop();

                            string text = Encoding.UTF8.GetString(resp);
                            if (!text.StartsWith("SCCT_PARITY_PONG"))
                            {
                                Log("  [PARITE] Reponse inattendue.");
                                return;
                            }

                            var r = LocalSnapshot.ParseMap(text);
                            var l = currentSnap;
                            var diffs = new List<string>();

                            if (Get(r, "mod_ver") != l.ModVersion) diffs.Add("Version mod differente (toi=v" + l.ModVersion + " / ami=v" + Get(r, "mod_ver") + ")");
                            if (Get(r, "enhanced_active") == "1") diffs.Add("L'ami a encore EnhancedSCCT ACTIF !");
                            if (Get(r, "enhancer_ok") != "1") diffs.Add("scct_coop_enhancer-1.3.0.exe absent/hash invalide chez l'ami");
                            if (Get(r, "maps_hash") != l.MapsHash) diffs.Add("Cartes *_COOP.scl differentes");
                            if (Get(r, "exe_bak_hash") != l.ExeBakHash) diffs.Add("Version de base du jeu differente (exe.bak)");
                            if (Get(r, "echelon_hash") != l.EchelonHash) diffs.Add("Echelon.u different !");
                            if (Get(r, "engine_hash") != l.EngineHash) diffs.Add("Engine.u different !");
                            if (Get(r, "laa") != (l.ExeLaaEnabled ? "1" : "0")) diffs.Add("Flag LAA 4 Go different (toi=" + (l.ExeLaaEnabled ? "ON" : "OFF") + ", ami=" + (Get(r, "laa") == "1" ? "ON" : "OFF") + ")");
                            string remoteTick = Get(r, "tick60");
                            string localTick = l.Tick60Enabled ? "1" : "0";
                            if (remoteTick != localTick)
                            {
                                string rLabel = string.IsNullOrEmpty(remoteTick) ? "OFF/v2.0.x" : (remoteTick == "1" ? "60Hz" : "35Hz");
                                diffs.Add("TickRate Coop different (toi=" + (l.Tick60Enabled ? "60Hz" : "35Hz") + ", ami=" + rLabel + ")");
                            }
                            string rHook = Get(r, "live_hook");
                            if (l.GameRunning && !string.IsNullOrEmpty(rHook))
                            {
                                string lHook = l.LiveHooked ? "1" : "0";
                                if (lHook != rHook)
                                    diffs.Add("Hook enhancer live different (toi=" + (l.LiveHooked ? "OK" : "NON") + ", ami=" + (rHook == "1" ? "OK" : "NON") + ")");
                                int rTick = 0; int.TryParse(Get(r, "live_tick"), out rTick);
                                if (l.LiveTickHz != 0 && rTick != 0 && l.LiveTickHz != rTick)
                                    diffs.Add("TickHz LIVE different (toi=" + l.LiveTickHz + "Hz, ami=" + rTick + "Hz)");
                                string rDelta = Get(r, "live_delta");
                                if (!string.IsNullOrEmpty(rDelta) && rDelta != (l.LiveDeltaPatched ? "1" : "0"))
                                    diffs.Add("PeriodDelta LIVE different (toi=" + (l.LiveDeltaPatched ? "PD" : "OR") + ", ami=" + (rDelta == "1" ? "PD" : "OR") + ")");
                                if (l.LiveTickHz == 0 || !l.LiveHooked)
                                    Log("  [INFO] Ton jeu local semble non patche (SteamStub?) — clique 'Attacher + Patcher jeu ouvert'.");
                            }
                            if (Get(r, "steam") != "1") diffs.Add("Steam n'est pas ouvert chez l'ami");
                            if (Get(r, "fw_game") != "1") diffs.Add("Pare-feu jeu non configure chez l'ami");
                            if (Get(r, "fw_enh") != "1") diffs.Add("Pare-feu enhancer non configure chez l'ami");

                            if (Get(r, "remaster_on") != (l.RemasterInstalled ? "1" : "0"))
                                Log("  [INFO] Remaster AVIFIL32.dll actif d'un seul cote.");
                            else if (l.RemasterInstalled && Get(r, "remaster_ini_hash") != l.RemasterIniHash)
                                Log("  [INFO] Remaster.ini different entre vous deux.");
                            if (Get(r, "remaster_risky") != "" && Get(r, "remaster_risky") != "0")
                                diffs.Add("L'ami a " + Get(r, "remaster_risky") + " cle(s) risquee(s) dans Remaster.ini !");

                            if (Get(r, "audio_leftovers") != (l.AudioLeftoversActive ? "1" : "0"))
                                Log("  [INFO] Restes dsound/alsoft differents.");
                            if (Get(r, "lang") != l.Language)
                                Log("  [INFO] Langue differente (toi=" + l.Language + ", ami=" + Get(r, "lang") + ").");

                            if (diffs.Count == 0)
                            {
                                Log("  [PARITE OK] " + Get(r, "host") + " repond en " + sw.ElapsedMilliseconds + " ms — 100% IDENTIQUE !");
                                SetStatus("PARITE 100% OK avec " + Get(r, "host") + " (" + sw.ElapsedMilliseconds + " ms) !", AccentGreen);
                            }
                            else
                            {
                                Log("  [ECARTS DETECTES] avec " + Get(r, "host") + " :");
                                foreach (var d in diffs) Log("    - " + d);
                                SetStatus("PARITE KO : " + diffs.Count + " ecart(s) detecte(s).", BadRed);
                            }
                        }
                    }
                    catch (SocketException)
                    {
                        Log("  [PARITE] Aucune reponse sur UDP " + Constants.ParityPort + ". Verifie que ton ami a ouvert SCCTFirstTry.exe et que le VPN/LAN est actif.");
                        SetStatus("Ami injoignable sur UDP " + Constants.ParityPort + ".", WarnAmber);
                    }
                    catch (Exception ex)
                    {
                        Log("  [PARITE] Erreur : " + ex.Message);
                    }
                });
            }
            finally
            {
                SetBusy(false);
            }
        }

        string Get(Dictionary<string, string> d, string k)
        {
            string v;
            return d.TryGetValue(k, out v) ? v : "";
        }

        bool IsEnhancerRunning()
        {
            try { return runningEnhancerProc != null && !runningEnhancerProc.HasExited; }
            catch { return false; }
        }

        async Task LaunchLanAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe)) { Log("Clique d'abord sur 'Tout verifier / Reparer'."); return; }
            if (GameChecker.IsProcessRunning("splintercell3") || IsEnhancerRunning())
            { Log("Le jeu ou l'enhancer tourne deja !"); return; }

            var sel = cmbAdapter.SelectedItem as AdapterChoice;
            string bindIp = sel != null ? sel.Ip : "";
            string friendIpStr = txtFriendIp.Text.Trim();
            bool injectUnicast = chkInjectUnicast.Checked;
            bool tick60 = chkTick60.Checked;

            string args = "--lan --resync --game-dir \"" + gameDir + "\"";
            if (!string.IsNullOrEmpty(bindIp)) args += " --bind-ip " + bindIp;

            SetBusy(true);
            try
            {
                Log("Lancement : " + Constants.EnhancerFileName + " " + args);
                SetStatus("Lancement du jeu en cours...", AccentGreen);
                StartEnhancerBackground(enhExe, args, gameDir);

                if (injectUnicast || tick60)
                {
                    IPAddress friendIp = null;
                    bool hasFriendIp = injectUnicast && IPAddress.TryParse(friendIpStr, out friendIp);
                    await Task.Run(() =>
                    {
                        ApplyToStableGameProcess(enhExe, gameDir, bindIp, hasFriendIp ? friendIp : null, tick60);
                    });
                }
            }
            finally
            {
                SetBusy(false);
            }
        }

        async Task AttachLiveAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe)) { Log("Clique d'abord sur 'Tout verifier / Reparer'."); return; }
            if (!GameChecker.IsProcessRunning("splintercell3"))
            { Log("Aucun splintercell3.exe ouvert."); return; }

            var sel = cmbAdapter.SelectedItem as AdapterChoice;
            string bindIp = sel != null ? sel.Ip : "";
            string friendIpStr = txtFriendIp.Text.Trim();
            bool injectUnicast = chkInjectUnicast.Checked;
            bool tick60 = chkTick60.Checked;
            IPAddress friendIp = null;
            bool hasFriendIp = injectUnicast && IPAddress.TryParse(friendIpStr, out friendIp);

            SetBusy(true);
            try
            {
                await Task.Run(() =>
                {
                    ApplyToStableGameProcess(enhExe, gameDir, bindIp, hasFriendIp ? friendIp : null, tick60);
                });
            }
            finally
            {
                SetBusy(false);
            }
        }

        void ApplyToStableGameProcess(string enhExe, string gameDir, string bindIp, IPAddress friendIp, bool tick60)
        {
            int stablePid = 0;
            int stableTicks = 0;
            for (int i = 0; i < 60; i++)
            {
                var procs = Process.GetProcessesByName("splintercell3");
                if (procs.Length > 0)
                {
                    int pid = procs[0].Id;
                    foreach (var pr in procs) { try { pr.Dispose(); } catch { } }
                    if (pid == stablePid) stableTicks++;
                    else { stablePid = pid; stableTicks = 1; }
                    // Attendre ~3s que le vrai PID (apres relaunch SteamStub .bind) soit stable
                    if (stableTicks >= 6) break;
                }
                else
                {
                    stablePid = 0; stableTicks = 0;
                }
                Thread.Sleep(500);
            }

            if (stablePid == 0)
            {
                Log("Timeout attente de splintercell3.exe stable.");
                return;
            }

            var pre = MemoryPatcher.ReadLiveStats(stablePid);
            if (!pre.Hooked || !IsEnhancerRunning())
            {
                string attachArgs = "--lan --attach --pid " + stablePid + " --resync --game-dir \"" + gameDir + "\"";
                if (!string.IsNullOrEmpty(bindIp)) attachArgs += " --bind-ip " + bindIp;
                Log("Hook enhancer absent sur PID " + stablePid + " (relaunch SteamStub?) -> attachement : " + attachArgs);
                StartEnhancerBackground(enhExe, attachArgs, gameDir);
                Thread.Sleep(2200);
            }

            bool unicastOk = (friendIp == null);
            bool tickOk = !tick60;
            string lastUniErr = "";
            string lastTickErr = "";
            for (int attempt = 0; attempt < 5; attempt++)
            {
                Thread.Sleep(attempt == 0 ? 500 : 700);
                if (friendIp != null)
                    unicastOk = MemoryPatcher.InjectDirectPeer(stablePid, friendIp, out lastUniErr);
                if (tick60)
                    tickOk = MemoryPatcher.PatchCoopTickRate60(stablePid, out lastTickErr);
                if (unicastOk && tickOk && attempt >= 1) break;
            }

            Thread.Sleep(1500);
            var post = MemoryPatcher.ReadLiveStats(stablePid);
            if (friendIp != null && !unicastOk)
                Log("Injection unicast echouee : " + lastUniErr);
            if (tick60 && !tickOk)
                Log("Patch TickRate 60 Hz echoue : " + lastTickErr);

            AppendLiveLog("[VERIF POST-PATCH] " + post.ToShortLine(0));
            if (post.Hooked && (friendIp == null || post.CaveEnabled) && (!tick60 || (post.TickHz == 60 && post.DeltaPatched)))
                SetStatus("PRET LIVE (PID " + stablePid + ", hook OK" + (tick60 ? ", 60 Hz" : ", 35 Hz") + ") — Coop -> Enhanced Coop !", AccentGreen);
            else
                SetStatus("Verification incomplete sur PID " + stablePid + " (voir log).", WarnAmber);
        }

        void LaunchOnlineMode(bool isHost)
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe)) { Log("Clique d'abord sur 'Tout verifier / Reparer'."); return; }
            if (GameChecker.IsProcessRunning("splintercell3") || IsEnhancerRunning())
            { Log("Le jeu ou l'enhancer tourne deja !"); return; }

            string args;
            if (isHost) args = "--host --resync --game-dir \"" + gameDir + "\"";
            else
            {
                string code = txtFriendCode.Text.Trim().ToUpperInvariant();
                if (code.Length != 5) { Log("Entre un code ami de 5 lettres."); return; }
                args = "--join " + code + " --resync --game-dir \"" + gameDir + "\"";
            }
            Log("Mode secours Code ami : " + args);
            StartEnhancerBackground(enhExe, args, gameDir);
        }

        void DetachEnhancerProcess()
        {
            try
            {
                if (runningEnhancerProc != null)
                {
                    runningEnhancerProc.OutputDataReceived -= OnEnhancerOut;
                    runningEnhancerProc.ErrorDataReceived -= OnEnhancerErr;
                    runningEnhancerProc.Exited -= OnEnhancerExit;
                    runningEnhancerProc.Dispose();
                    runningEnhancerProc = null;
                }
            }
            catch { }
        }

        void OnEnhancerOut(object s, DataReceivedEventArgs e) { if (!string.IsNullOrEmpty(e.Data)) Log("[ENH] " + e.Data); }
        void OnEnhancerErr(object s, DataReceivedEventArgs e) { if (!string.IsNullOrEmpty(e.Data)) Log("[ERR] " + e.Data); }
        void OnEnhancerExit(object s, EventArgs e) { Log("Session enhancer terminee."); }

        void StartEnhancerBackground(string enhExe, string args, string workDir)
        {
            DetachEnhancerProcess();
            try
            {
                var psi = new ProcessStartInfo(enhExe, args)
                {
                    WorkingDirectory = workDir,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                runningEnhancerProc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                runningEnhancerProc.OutputDataReceived += OnEnhancerOut;
                runningEnhancerProc.ErrorDataReceived += OnEnhancerErr;
                runningEnhancerProc.Exited += OnEnhancerExit;
                runningEnhancerProc.Start();
                runningEnhancerProc.BeginOutputReadLine();
                runningEnhancerProc.BeginErrorReadLine();
            }
            catch (Exception ex)
            {
                Log("Erreur lancement enhancer : " + ex.Message);
            }
        }

        async Task RestoreAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            if (!GameChecker.IsValidGameDir(gameDir)) return;
            if (GameChecker.IsProcessRunning("splintercell3") || IsEnhancerRunning())
            { Log("Ferme le jeu et l'enhancer avant de restaurer !"); return; }

            var confirm = MessageBox.Show(
                "Cela va desinstaller scct_enhanced_coop v1.3.0 (--restore) et restaurer les fichiers de _EnhancedSCCT_backup\\System.\nContinuer ?",
                "Restaurer EnhancedSCCT / Vanilla",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes) return;

            SetBusy(true);
            try
            {
                await Task.Run(() =>
                {
                    string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
                    if (File.Exists(enhExe))
                    {
                        Log("Execution de --restore...");
                        int rc = RunProcessCapture(enhExe, "--restore --game-dir \"" + gameDir + "\"", gameDir, 120000);
                        Log("--restore termine (code " + rc + ").");
                    }

                    string sys = Path.Combine(gameDir, "System");
                    string backupSys = Path.Combine(gameDir, "_EnhancedSCCT_backup", "System");
                    if (Directory.Exists(backupSys))
                    {
                        foreach (var name in Constants.EnhancedPrimaryItems.Concat(Constants.EnhancedAudioItems))
                        {
                            try
                            {
                                string src = Path.Combine(backupSys, name);
                                string dst = Path.Combine(sys, name);
                                if (File.Exists(src))
                                {
                                    if (File.Exists(dst)) File.Delete(dst);
                                    File.Move(src, dst);
                                    Log("Restaure : " + name);
                                }
                                else if (Directory.Exists(src))
                                {
                                    if (Directory.Exists(dst)) Directory.Delete(dst, true);
                                    Directory.Move(src, dst);
                                    Log("Restaure : " + name + "\\");
                                }
                            }
                            catch (Exception ex) { Log("Echec restauration " + name + " : " + ex.Message); }
                        }
                    }
                });
            }
            finally
            {
                SetBusy(false);
            }
            await RunLocalCheckAsync(false);
        }

        int RunProcessCapture(string exe, string args, string workDir, int timeoutMs)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                WorkingDirectory = workDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                if (p == null) return -1;
                p.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) Log(e.Data); };
                p.ErrorDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) Log("[ERR] " + e.Data); };
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    Log("Timeout (" + (timeoutMs / 1000) + "s) sur " + Path.GetFileName(exe));
                    return -2;
                }
                return p.ExitCode;
            }
        }
    }
}
