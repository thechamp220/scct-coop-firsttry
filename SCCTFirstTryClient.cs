using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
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
        public const string ClientVersion = "3.1.0";
        public const string EnhancerVersion = "1.3.0";
        public const string EnhancerFileName = "scct_coop_enhancer-1.3.0.exe";
        public const string EnhancerDownloadUrl = "https://github.com/sholtrop/scct_enhanced_coop/releases/download/1.3.0/scct_coop_enhancer-1.3.0.exe";
        public const long EnhancerExpectedSize = 8872960L;
        public const string EnhancerExpectedSha256 = "33b2a6357a69d569b8bc3889b86cd6497670a50131bb219113d8dfdadfe0c091";
        public const string ConfigFileName = "SCCTFirstTry.cfg";

        public const string WidescreenFixDownloadUrl = "https://github.com/ThirteenAG/WidescreenFixesPack/releases/download/scct/SplinterCellChaosTheory.WidescreenFix.zip";
        public const string WsfExpectedZipSha256 = "fffc1ac025eef78155a5b0d6912c1d25cb4a34f8104fafc5fcf1476ca619a1b5";
        public const string WsfDllRelPath = "msvfw32.dll";
        public const string WsfAsiRelPath = @"scripts\SplinterCellChaosTheory.WidescreenFix.asi";
        public const string WsfIniRelPath = @"scripts\SplinterCellChaosTheory.WidescreenFix.ini";

        public const int ParityPort = 9106;
        public const int DiscoveryPort = 9100;
        public const int GamePort = 9103;
        public const int ResyncPort = 9104;

        // Offsets SCCT Enhanced Coop v1.3.0 (PE32, ImageBase = 0x10900000)
        public const uint PeImageBase = 0x10900000;
        public const uint OnlineCaveEnabledVa = 0x110B6740 + 0x20;
        public const uint OnlineCaveIpVa = 0x110B6740 + 0x43;
        public const uint OnlineCavePortVa = 0x110B6740 + 0x4E;
        public const uint JoinGamePortVa = 0x10B57ED6;
        public const uint LanPeerVa = 0x113303A0;
        public const uint LocalBindIpVa = 0x113303A4;

        // NetVersion site (stock = 8B 0D <ptr_to_wstr_ptr> -> "1.05.157"; EnhancedSCCT = B9 <imm32> 90)
        public const uint NetVersionVa = 0x1096426D;
        public const string ExpectedStockNetVersion = "1.05.157";

        // Hooks runtime critiques installes par scct_coop_enhancer-1.3.0.exe
        public const uint TraceCmpVa = 0x10DF86BA;   // 0xE9 = trace/resync hook actif
        public const uint SoundWaitVa = 0x10B91785;  // 0xE9 = coop_sound_wait actif
        public const uint SpeechWaitVa = 0x10B98746; // 0xE9 = coop_speech_wait actif

        // Offsets diagnostic live
        public const uint FrameCounterVa = 0x111C8B38;
        public const uint SessionPtrVa = 0x111F559C;
        public const uint SyncEnginePtrVa = 0x111F55A4;
        public const uint WarmupFlagVa = 0x111F55E0;
        public const uint UserChecksum0Va = 0x111F5F14;
        public const uint UserChecksum1Va = 0x111F5F18;

        // Offsets optionnels Coop 60 Hz (CoopNetSync d'EnhancedSCCT — en memoire uniquement)
        public const uint CoopSettersVa = 0x1095F1A7;
        public const int CoopMaxTickRateOffset = 0x0E;
        public const byte StockTickRateByte = 0x23;  // 35 Hz
        public const byte TargetTickRateByte = 0x3C; // 60 Hz
        public const uint GetNetDeltaTimeVa = 0x1095CED0;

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

        // PeriodDelta (45 octets) : renvoie floor(1000 / negotiated_rate) / 1000.0f (vitesse 1.00x a 60 Hz)
        public static readonly byte[] GetNetDeltaPeriodTemplate = {
            0x51,
            0xE8, 0x00, 0x00, 0x00, 0x00,
            0x8B, 0x80, 0x80, 0x00, 0x00, 0x00,
            0x8B, 0xC8,
            0xB8, 0xE8, 0x03, 0x00, 0x00,
            0x33, 0xD2,
            0x85, 0xC9,
            0x74, 0x02,
            0xF7, 0xF1,
            0x89, 0x04, 0x24,
            0xDB, 0x04, 0x24,
            0xC7, 0x04, 0x24, 0xE8, 0x03, 0x00, 0x00,
            0xDA, 0x34, 0x24,
            0x59,
            0xC3
        };

        public static readonly HashSet<string> ProtectedSystemRelPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            WsfDllRelPath,
            WsfAsiRelPath,
            WsfIniRelPath
        };

        public static readonly string[] EnhancedPrimaryItems = {
            "dinput8.dll",
            "plugins",
            "Enhanced",
            "EnhancedSCCT.asi",
            "EnhancedSCCT.ini",
            "EnhancedSCCT.log",
            "msacm32.dll",
            "Xidi.32.dll",
            "Xidi.ini"
        };

        public static readonly string[] WsfQuarantineItems = {
            "msacm32.dll",
            "Xidi.32.dll",
            "Xidi.ini"
        };

        public static readonly string[] EnhancedAudioItems = {
            "dsound.dll",
            "dsoal-aldrv.dll",
            "alsoft.ini"
        };

        public static readonly string[] RemasterItems = {
            "AVIFIL32.dll",
            "AVIFIL32.dll.disabled",
            "Remaster.ini",
            "Remaster.ini.bak",
            "Remaster.log",
            "Localization"
        };

        public static readonly string[] RemasterActiveMarkers = {
            "AVIFIL32.dll",
            "Remaster.ini",
            "Localization"
        };
    }

    class ClientConfig
    {
        public string GameDir = "";
        public string AdapterIp = "";
        public string FriendIp = "";
        public bool InjectUnicast = true;
        public bool Tick60 = false; // 35 Hz vanilla par defaut (stabilite first try)

        public static string ConfigPath()
        {
            return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, Constants.ConfigFileName);
        }

        public static ClientConfig Load()
        {
            var cfg = new ClientConfig();
            try
            {
                string p = ConfigPath();
                if (!File.Exists(p)) return cfg;
                foreach (var raw in File.ReadAllLines(p, Encoding.UTF8))
                {
                    string line = raw.Trim();
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim();
                    string v = line.Substring(eq + 1).Trim();
                    if (k.Equals("GameDir", StringComparison.OrdinalIgnoreCase)) cfg.GameDir = v;
                    else if (k.Equals("AdapterIp", StringComparison.OrdinalIgnoreCase)) cfg.AdapterIp = v;
                    else if (k.Equals("FriendIp", StringComparison.OrdinalIgnoreCase)) cfg.FriendIp = v;
                    else if (k.Equals("InjectUnicast", StringComparison.OrdinalIgnoreCase)) cfg.InjectUnicast = (v != "0");
                    else if (k.Equals("Tick60", StringComparison.OrdinalIgnoreCase)) cfg.Tick60 = (v == "1");
                }
            }
            catch { }
            return cfg;
        }

        public void Save()
        {
            try
            {
                var sb = new StringBuilder();
                sb.AppendLine("GameDir=" + (GameDir ?? ""));
                sb.AppendLine("AdapterIp=" + (AdapterIp ?? ""));
                sb.AppendLine("FriendIp=" + (FriendIp ?? ""));
                sb.AppendLine("InjectUnicast=" + (InjectUnicast ? "1" : "0"));
                sb.AppendLine("Tick60=" + (Tick60 ? "1" : "0"));
                File.WriteAllText(ConfigPath(), sb.ToString(), Encoding.UTF8);
            }
            catch { }
        }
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

    class LiveStatsSnapshot
    {
        public bool Valid;
        public int Pid;
        public bool TraceHooked;
        public bool SoundWaitHooked;
        public bool SpeechWaitHooked;
        public bool AllHooksOk { get { return TraceHooked && SoundWaitHooked && SpeechWaitHooked; } }
        public int HooksCount { get { return (TraceHooked ? 1 : 0) + (SoundWaitHooked ? 1 : 0) + (SpeechWaitHooked ? 1 : 0); } }
        public string BindIp = "0.0.0.0";
        public bool CaveEnabled;
        public string CaveIp = "0.0.0.0";
        public string LanPeerIp = "0.0.0.0";
        public int TickHz;
        public bool DeltaPatched;
        public bool ModulesScanned;
        public bool NetVerReadOk;
        public bool NetVerOk;
        public bool NetVerPatchedByEnhanced;
        public string NetVerStr = "";
        public bool LiveEnhancedLoaded;
        public bool LiveRemasterLoaded;
        public bool LiveWsfLoaded;
        public uint FrameCounter;
        public uint WarmupFlag;
        public uint SessionPtr;
        public uint SessionState38;
        public uint SyncEnginePtr;
        public uint Step;
        public uint Status;
        public uint NegotiatedRate80;
        public uint MaxRate84;
        public uint UserChk0;
        public uint UserChk1;
        public string Error = "";

        public string StateSignature()
        {
            return Valid + "|" + HooksCount + "|" + BindIp + "|" + CaveEnabled + "|" + CaveIp
                + "|" + TickHz + "|" + DeltaPatched
                + "|" + NetVerReadOk + "|" + NetVerOk + "|" + NetVerPatchedByEnhanced + "|" + NetVerStr
                + "|" + LiveEnhancedLoaded + "|" + LiveRemasterLoaded + "|" + LiveWsfLoaded
                + "|" + WarmupFlag
                + "|" + (SessionPtr != 0) + "|" + SessionState38
                + "|" + (SyncEnginePtr != 0) + "|" + Status + "|" + NegotiatedRate80 + "|" + MaxRate84;
        }

        public string ToShortLine(double fps)
        {
            string nvTag = !NetVerReadOk ? "?" : (NetVerPatchedByEnhanced ? ("ENH(" + NetVerStr + ")") : (NetVerOk ? ("OK(" + NetVerStr + ")") : ("KO(" + NetVerStr + ")")));
            return "PID=" + Pid
                + " hooks=" + HooksCount + "/3"
                + " nv=" + nvTag
                + " enh=" + (LiveEnhancedLoaded ? "1" : "0")
                + " rem=" + (LiveRemasterLoaded ? "1" : "0")
                + " wsf=" + (LiveWsfLoaded ? "1" : "0")
                + " bind=" + BindIp
                + " cave=" + (CaveEnabled ? ("1(" + CaveIp + ")") : "0")
                + " tick=" + TickHz + "Hz/" + (DeltaPatched ? "PD" : "OR")
                + " fps~" + fps.ToString("0.0")
                + " wf=" + WarmupFlag
                + " s38=" + (SessionPtr != 0 ? SessionState38.ToString() : "-")
                + " se=" + (SyncEnginePtr != 0 ? ("step=" + Step + "/st=" + Status + "/r=" + NegotiatedRate80 + "/" + MaxRate84) : "0")
                + " chk=" + UserChk0.ToString("X") + "/" + UserChk1.ToString("X");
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
        public bool EnhancedScanIncomplete = false;
        public string ConflictDetails = "";
        public bool AudioLeftoversActive = false;
        public bool RemasterActive = false;
        public bool WidescreenFixInstalled = false;
        public bool WidescreenFixBorderless = false;
        public string WidescreenFixHash = "";
        public int CoopMapCount = 0;
        public string MapsHash = "";
        public string ExeHash = "";
        public string ExeBakHash = "";
        public string EchelonHash = "";
        public string EngineHash = "";
        public bool ExeLaaEnabled = false;
        public string AudioLanguage = "";
        public bool SteamRunning = false;
        public bool GameRunning = false;
        public bool FirewallGameOk = false;
        public bool FirewallEnhancerOk = false;
        public bool FirewallSelfOk = false;
        public bool Tick60Desired = false;

        // Etat live (rafraichi dynamiquement sur chaque ping de parite)
        public int LiveGameProcCount = 0;
        public bool LiveValid = false;
        public int LiveHooksCount = 0;
        public bool LiveAllHooksOk = false;
        public string LiveBindIp = "";
        public bool LiveCaveEnabled = false;
        public int LiveTickHz = 0;
        public bool LiveDeltaPatched = false;
        public bool LiveModulesScanned = false;
        public bool LiveNetVerReadOk = false;
        public bool LiveNetVerOk = false;
        public bool LiveNetVerPatchedByEnhanced = false;
        public string LiveNetVerStr = "";
        public bool LiveEnhancedLoaded = false;
        public bool LiveRemasterLoaded = false;
        public bool LiveWsfLoaded = false;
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
                    && !EnhancedScanIncomplete
                    && !AudioLeftoversActive
                    && !RemasterActive
                    && !ExeLaaEnabled
                    && !string.IsNullOrEmpty(ExeHash)
                    && !string.IsNullOrEmpty(ExeBakHash)
                    && CoopMapCount >= 11
                    && SteamRunning
                    && FirewallGameOk
                    && FirewallEnhancerOk
                    && FirewallSelfOk;
            }
        }

        public LocalSnapshot WithTick60Desired(bool desired)
        {
            var c = (LocalSnapshot)MemberwiseClone();
            c.Tick60Desired = desired;
            return c;
        }

        public LocalSnapshot CloneWithFreshLive(bool tick60Desired)
        {
            var c = (LocalSnapshot)MemberwiseClone();
            c.Tick60Desired = tick60Desired;
            c.SteamRunning = GameChecker.IsProcessRunning("steam");
            GameChecker.RefreshDiskState(c);

            c.GameRunning = false;
            c.LiveGameProcCount = 0;
            c.LiveValid = false;
            c.LiveHooksCount = 0;
            c.LiveAllHooksOk = false;
            c.LiveBindIp = "";
            c.LiveCaveEnabled = false;
            c.LiveTickHz = 0;
            c.LiveDeltaPatched = false;
            c.LiveModulesScanned = false;
            c.LiveNetVerReadOk = false;
            c.LiveNetVerOk = false;
            c.LiveNetVerPatchedByEnhanced = false;
            c.LiveNetVerStr = "";
            c.LiveEnhancedLoaded = false;
            c.LiveRemasterLoaded = false;
            c.LiveWsfLoaded = false;

            var procs = Process.GetProcessesByName("splintercell3");
            try
            {
                c.LiveGameProcCount = procs.Length;
                if (procs.Length > 0)
                {
                    c.GameRunning = true;
                    var ls = MemoryPatcher.ReadLiveStats(procs[0].Id, c.GameDir);
                    c.LiveValid = ls.Valid;
                    c.LiveModulesScanned = ls.ModulesScanned;
                    c.LiveNetVerReadOk = ls.NetVerReadOk;
                    c.LiveNetVerOk = ls.NetVerOk;
                    c.LiveNetVerPatchedByEnhanced = ls.NetVerPatchedByEnhanced;
                    c.LiveNetVerStr = ls.NetVerStr ?? "";
                    c.LiveEnhancedLoaded = ls.LiveEnhancedLoaded;
                    c.LiveRemasterLoaded = ls.LiveRemasterLoaded;
                    c.LiveWsfLoaded = ls.LiveWsfLoaded;
                    if (ls.Valid)
                    {
                        c.LiveHooksCount = ls.HooksCount;
                        c.LiveAllHooksOk = ls.AllHooksOk;
                        c.LiveBindIp = ls.BindIp;
                        c.LiveCaveEnabled = ls.CaveEnabled;
                        c.LiveTickHz = ls.TickHz;
                        c.LiveDeltaPatched = ls.DeltaPatched;
                    }
                }
            }
            finally
            {
                foreach (var p in procs) { try { p.Dispose(); } catch { } }
            }
            return c;
        }

        public string Serialize()
        {
            var sb = new StringBuilder();
            sb.Append("client_ver=").Append(Esc(ClientVersion)).Append('\n');
            sb.Append("host=").Append(Esc(HostName)).Append('\n');
            sb.Append("game_found=").Append(GameFound ? "1" : "0").Append('\n');
            sb.Append("mod_ver=").Append(Esc(ModVersion)).Append('\n');
            sb.Append("enhancer_ok=").Append((EnhancerPresent && EnhancerHashOk) ? "1" : "0").Append('\n');
            sb.Append("enhanced_active=").Append((EnhancedActive || EnhancedScanIncomplete) ? "1" : "0").Append('\n');
            sb.Append("enhanced_incomplete=").Append(EnhancedScanIncomplete ? "1" : "0").Append('\n');
            sb.Append("audio_leftovers=").Append(AudioLeftoversActive ? "1" : "0").Append('\n');
            sb.Append("remaster_on=").Append(RemasterActive ? "1" : "0").Append('\n');
            sb.Append("wsf_ok=").Append(WidescreenFixInstalled ? "1" : "0").Append('\n');
            sb.Append("wsf_borderless=").Append(WidescreenFixBorderless ? "1" : "0").Append('\n');
            sb.Append("wsf_hash=").Append(Esc(WidescreenFixHash)).Append('\n');
            sb.Append("coop_maps=").Append(CoopMapCount).Append('\n');
            sb.Append("maps_hash=").Append(Esc(MapsHash)).Append('\n');
            sb.Append("exe_hash=").Append(Esc(ExeHash)).Append('\n');
            sb.Append("exe_bak_hash=").Append(Esc(ExeBakHash)).Append('\n');
            sb.Append("echelon_hash=").Append(Esc(EchelonHash)).Append('\n');
            sb.Append("engine_hash=").Append(Esc(EngineHash)).Append('\n');
            sb.Append("laa=").Append(ExeLaaEnabled ? "1" : "0").Append('\n');
            sb.Append("audio_lang=").Append(Esc(AudioLanguage)).Append('\n');
            sb.Append("steam=").Append(SteamRunning ? "1" : "0").Append('\n');
            sb.Append("fw_game=").Append(FirewallGameOk ? "1" : "0").Append('\n');
            sb.Append("fw_enh=").Append(FirewallEnhancerOk ? "1" : "0").Append('\n');
            sb.Append("fw_self=").Append(FirewallSelfOk ? "1" : "0").Append('\n');
            sb.Append("tick60=").Append(Tick60Desired ? "1" : "0").Append('\n');
            sb.Append("game_running=").Append(GameRunning ? "1" : "0").Append('\n');
            if (GameRunning)
            {
                sb.Append("live_procs=").Append(LiveGameProcCount).Append('\n');
                sb.Append("live_valid=").Append(LiveValid ? "1" : "0").Append('\n');
                sb.Append("live_hooks=").Append(LiveHooksCount).Append('\n');
                sb.Append("live_hook=").Append(LiveAllHooksOk ? "1" : "0").Append('\n');
                sb.Append("live_bind=").Append(Esc(LiveBindIp)).Append('\n');
                sb.Append("live_cave=").Append(LiveCaveEnabled ? "1" : "0").Append('\n');
                sb.Append("live_tick=").Append(LiveTickHz).Append('\n');
                sb.Append("live_delta=").Append(LiveDeltaPatched ? "1" : "0").Append('\n');
                sb.Append("live_mods_ok=").Append(LiveModulesScanned ? "1" : "0").Append('\n');
                sb.Append("live_netver_read=").Append(LiveNetVerReadOk ? "1" : "0").Append('\n');
                sb.Append("live_netver_ok=").Append(LiveNetVerOk ? "1" : "0").Append('\n');
                sb.Append("live_netver_enh=").Append(LiveNetVerPatchedByEnhanced ? "1" : "0").Append('\n');
                sb.Append("live_netver=").Append(Esc(LiveNetVerStr)).Append('\n');
                sb.Append("live_enhanced=").Append(LiveEnhancedLoaded ? "1" : "0").Append('\n');
                sb.Append("live_remaster=").Append(LiveRemasterLoaded ? "1" : "0").Append('\n');
                sb.Append("live_wsf=").Append(LiveWsfLoaded ? "1" : "0").Append('\n');
            }
            return sb.ToString();
        }

        public static Dictionary<string, string> ParseMap(string payload)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(payload)) return d;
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
            sb.AppendLine("EnhancedSCCTActive=" + EnhancedActive + " ScanIncomplete=" + EnhancedScanIncomplete);
            if (!string.IsNullOrEmpty(ConflictDetails)) sb.AppendLine("ConflictDetails=" + ConflictDetails);
            sb.AppendLine("AudioLeftoversActive=" + AudioLeftoversActive);
            sb.AppendLine("RemasterActive=" + RemasterActive);
            sb.AppendLine("WidescreenFixInstalled=" + WidescreenFixInstalled + " Borderless=" + WidescreenFixBorderless + " Hash=" + WidescreenFixHash);
            sb.AppendLine("CoopMapCount=" + CoopMapCount + " MapsHash=" + MapsHash);
            sb.AppendLine("ExeHash=" + ExeHash);
            sb.AppendLine("ExeBakHash=" + ExeBakHash);
            sb.AppendLine("EchelonHash=" + EchelonHash);
            sb.AppendLine("EngineHash=" + EngineHash);
            sb.AppendLine("ExeLaaEnabled=" + ExeLaaEnabled);
            sb.AppendLine("AudioLanguage=" + AudioLanguage);
            sb.AppendLine("SteamRunning=" + SteamRunning);
            sb.AppendLine("GameRunning=" + GameRunning + " ProcCount=" + LiveGameProcCount);
            if (GameRunning)
            {
                sb.AppendLine("LiveValid=" + LiveValid + " Hooks=" + LiveHooksCount + "/3 Bind=" + LiveBindIp + " Tick=" + LiveTickHz + "Hz");
                sb.AppendLine("LiveNetVerRead=" + LiveNetVerReadOk + " NetVerOk=" + LiveNetVerOk + " NetVer=" + LiveNetVerStr + " EnhancedLoaded=" + LiveEnhancedLoaded + " RemasterLoaded=" + LiveRemasterLoaded + " WsfLoaded=" + LiveWsfLoaded);
            }
            sb.AppendLine("FirewallGameOk=" + FirewallGameOk);
            sb.AppendLine("FirewallEnhancerOk=" + FirewallEnhancerOk);
            sb.AppendLine("FirewallSelfOk=" + FirewallSelfOk);
            sb.AppendLine("AllLocalOk=" + AllLocalOk);
            return sb.ToString();
        }
    }

    static class PeHelper
    {
        public static bool HasMzHeaderFile(string path)
        {
            if (!File.Exists(path)) return false;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length < 2) return false;
                    byte[] mz = new byte[2];
                    return fs.Read(mz, 0, 2) == 2 && mz[0] == (byte)'M' && mz[1] == (byte)'Z';
                }
            }
            catch { return false; }
        }

        public static bool IsLargeAddressAware(string exePath)
        {
            if (!File.Exists(exePath)) return false;
            try
            {
                using (var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    if (fs.Length < 0x100) return false;
                    byte[] dos = new byte[0x40];
                    if (fs.Read(dos, 0, 0x40) != 0x40 || dos[0] != (byte)'M' || dos[1] != (byte)'Z') return false;
                    int peOff = BitConverter.ToInt32(dos, 0x3C);
                    if (peOff < 0 || peOff + 0x18 > fs.Length) return false;
                    fs.Position = peOff;
                    byte[] hdr = new byte[0x18];
                    if (fs.Read(hdr, 0, 0x18) != 0x18 || hdr[0] != (byte)'P' || hdr[1] != (byte)'E') return false;
                    ushort chars = BitConverter.ToUInt16(hdr, 0x16);
                    return (chars & 0x0020) != 0;
                }
            }
            catch { return false; }
        }

        public static bool ClearLargeAddressAware(string exePath, out string msg)
        {
            msg = "";
            if (!File.Exists(exePath)) { msg = "Introuvable : " + exePath; return false; }
            try
            {
                byte[] bytes = File.ReadAllBytes(exePath);
                if (bytes.Length < 0x100 || bytes[0] != (byte)'M' || bytes[1] != (byte)'Z')
                { msg = "En-tete DOS invalide."; return false; }
                int peOff = BitConverter.ToInt32(bytes, 0x3C);
                if (peOff < 0 || peOff + 0x18 > bytes.Length || bytes[peOff] != (byte)'P' || bytes[peOff + 1] != (byte)'E')
                { msg = "En-tete PE invalide."; return false; }

                ushort chars = BitConverter.ToUInt16(bytes, peOff + 0x16);
                ushort target = (ushort)(chars & ~0x0020);
                if (target == chars) { msg = "Deja stock (0x" + chars.ToString("X4") + ")."; return true; }

                byte[] cb = BitConverter.GetBytes(target);
                bytes[peOff + 0x16] = cb[0];
                bytes[peOff + 0x17] = cb[1];
                string tmp = exePath + ".laa_tmp";
                try
                {
                    File.WriteAllBytes(tmp, bytes);
                    GameChecker.SafeReplaceFile(tmp, exePath);
                }
                catch
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                    throw;
                }
                msg = "LAA retire (stock) : 0x" + chars.ToString("X4") + " -> 0x" + target.ToString("X4");
                return true;
            }
            catch (Exception ex) { msg = "Erreur PE : " + ex.Message; return false; }
        }
    }

    static class FirewallHelper
    {
        public static bool IsAdmin()
        {
            try
            {
                var pr = new WindowsPrincipal(WindowsIdentity.GetCurrent());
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
                int activeProfiles = policy.CurrentProfileTypes;
                rulesObj = policy.Rules;
                dynamic rules = rulesObj;

                foreach (object rObj in rules)
                {
                    try
                    {
                        dynamic rule = rObj;
                        if (!rule.Enabled || rule.Direction != 1 || rule.Action != 1) continue;
                        int prof = rule.Profiles;
                        if (activeProfiles != 0 && (prof & activeProfiles) == 0) continue;
                        string app = rule.ApplicationName as string;
                        if (string.IsNullOrEmpty(app)) continue;
                        string expanded;
                        try { expanded = Path.GetFullPath(Environment.ExpandEnvironmentVariables(app)).ToLowerInvariant(); }
                        catch { continue; }
                        if (!expanded.Equals(norm)) continue;
                        int proto = rule.Protocol;
                        if (proto == 256 || proto == wantProto) return true;
                    }
                    catch { }
                    finally
                    {
                        if (rObj != null && Marshal.IsComObject(rObj))
                            try { Marshal.ReleaseComObject(rObj); } catch { }
                    }
                }
                return false;
            }
            catch { return false; }
            finally
            {
                if (rulesObj != null && Marshal.IsComObject(rulesObj))
                    try { Marshal.ReleaseComObject(rulesObj); } catch { }
                if (policyObj != null && Marshal.IsComObject(policyObj))
                    try { Marshal.ReleaseComObject(policyObj); } catch { }
            }
        }

        public static bool AddAllowRules(string exePath, string ruleName)
        {
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return false;
            string tcpName = ruleName + " (TCP)";
            string udpName = ruleName + " (UDP)";
            RunNetsh("advfirewall firewall delete rule name=\"" + tcpName + "\"");
            RunNetsh("advfirewall firewall delete rule name=\"" + udpName + "\"");
            int rc1 = RunNetsh("advfirewall firewall add rule name=\"" + tcpName + "\" dir=in action=allow program=\"" + exePath + "\" enable=yes protocol=TCP profile=any");
            int rc2 = RunNetsh("advfirewall firewall add rule name=\"" + udpName + "\" dir=in action=allow program=\"" + exePath + "\" enable=yes protocol=UDP profile=any");
            return rc1 == 0 && rc2 == 0;
        }

        static int RunNetsh(string args)
        {
            var psi = new ProcessStartInfo("netsh.exe", args) { UseShellExecute = false, CreateNoWindow = true };
            using (var p = Process.Start(psi))
            {
                if (p == null) return -1;
                if (!p.WaitForExit(10000)) { try { p.Kill(); } catch { } return -2; }
                return p.ExitCode;
            }
        }
    }

    static class WidescreenFixHelper
    {
        static readonly KeyValuePair<string, KeyValuePair<string, string>>[] BorderlessRules = {
            Rule("MAIN", "ResX", "0"),
            Rule("MAIN", "ResY", "0"),
            Rule("MAIN", "SkipIntro", "1"),
            Rule("WINDOWEDMODE", "ForceWindowedMode", "1"),
            Rule("WINDOWEDMODE", "UsePrimaryMonitor", "1"),
            Rule("WINDOWEDMODE", "CenterWindow", "1"),
            Rule("WINDOWEDMODE", "ForceWindowStyle", "1"),
            Rule("WINDOWEDMODE", "DoNotNotifyOnTaskSwitch", "1"),
            Rule("MISC", "FPSLimit", "60"),
            Rule("BONUS", "LightSyncRGB", "0")
        };

        static KeyValuePair<string, KeyValuePair<string, string>> Rule(string section, string key, string val)
        {
            return new KeyValuePair<string, KeyValuePair<string, string>>(
                section, new KeyValuePair<string, string>(key, val));
        }

        static string MapAllowedZipEntry(string entryFullName)
        {
            if (string.IsNullOrEmpty(entryFullName)) return null;
            string norm = entryFullName.Replace('/', '\\').TrimStart();
            if (norm.EndsWith("\\")) return null; // dossier
            if (norm.StartsWith("\\") || norm.Contains("..") || norm.Contains(":")) return null; // anti zip-slip

            if (norm.StartsWith(@"System\", StringComparison.OrdinalIgnoreCase))
                norm = norm.Substring(7);

            if (norm.Equals(Constants.WsfDllRelPath, StringComparison.OrdinalIgnoreCase)) return Constants.WsfDllRelPath;
            if (norm.Equals(Constants.WsfAsiRelPath, StringComparison.OrdinalIgnoreCase)) return Constants.WsfAsiRelPath;
            if (norm.Equals(Constants.WsfIniRelPath, StringComparison.OrdinalIgnoreCase)) return Constants.WsfIniRelPath;
            return null;
        }

        public static bool PatchBorderlessIni(string rawContent, out string patched, out string error)
        {
            patched = "";
            error = "";
            if (string.IsNullOrEmpty(rawContent)) { error = "INI vide."; return false; }

            string eol = rawContent.Contains("\r\n") ? "\r\n" : "\n";
            string[] lines = rawContent.Replace("\r\n", "\n").Split('\n');
            string currentSection = "";
            var foundKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.StartsWith("[") && trimmed.EndsWith("]"))
                {
                    currentSection = trimmed.Substring(1, trimmed.Length - 2).Trim();
                    continue;
                }
                if (trimmed.StartsWith(";") || trimmed.StartsWith("//") || trimmed.Length == 0) continue;

                int eq = lines[i].IndexOf('=');
                if (eq <= 0) continue;
                string key = lines[i].Substring(0, eq).Trim();

                foreach (var rule in BorderlessRules)
                {
                    if (currentSection.Equals(rule.Key, StringComparison.OrdinalIgnoreCase)
                        && key.Equals(rule.Value.Key, StringComparison.OrdinalIgnoreCase))
                    {
                        string afterEq = lines[i].Substring(eq + 1);
                        string comment = "";
                        int cIdx = afterEq.IndexOf("//", StringComparison.Ordinal);
                        int sIdx = afterEq.IndexOf(';');
                        int cut = -1;
                        if (cIdx >= 0 && sIdx >= 0) cut = Math.Min(cIdx, sIdx);
                        else if (cIdx >= 0) cut = cIdx;
                        else if (sIdx >= 0) cut = sIdx;
                        if (cut >= 0) comment = " " + afterEq.Substring(cut).TrimStart();

                        lines[i] = rule.Value.Key + " = " + rule.Value.Value + (comment.Length > 0 ? ("  " + comment.TrimStart()) : "");
                        foundKeys.Add(rule.Key + "." + rule.Value.Key);
                        break;
                    }
                }
            }

            foreach (var rule in BorderlessRules)
            {
                string id = rule.Key + "." + rule.Value.Key;
                if (!foundKeys.Contains(id))
                {
                    error = "Cle manquante dans WidescreenFix.ini : [" + rule.Key + "] " + rule.Value.Key;
                    return false;
                }
            }

            patched = string.Join(eol, lines);
            return true;
        }

        public static bool IsBorderlessIniConfigured(string iniPath)
        {
            if (!File.Exists(iniPath)) return false;
            try
            {
                string text = File.ReadAllText(iniPath, Encoding.UTF8);
                string[] lines = text.Replace("\r\n", "\n").Split('\n');
                string currentSection = "";
                var matched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var raw in lines)
                {
                    string trimmed = raw.Trim();
                    if (trimmed.StartsWith("[") && trimmed.EndsWith("]"))
                    {
                        currentSection = trimmed.Substring(1, trimmed.Length - 2).Trim();
                        continue;
                    }
                    if (trimmed.StartsWith(";") || trimmed.StartsWith("//")) continue;
                    int eq = trimmed.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = trimmed.Substring(0, eq).Trim();
                    string val = trimmed.Substring(eq + 1);
                    int cIdx = val.IndexOf("//", StringComparison.Ordinal);
                    if (cIdx >= 0) val = val.Substring(0, cIdx);
                    int sIdx = val.IndexOf(';');
                    if (sIdx >= 0) val = val.Substring(0, sIdx);
                    val = val.Trim();

                    foreach (var rule in BorderlessRules)
                    {
                        if (currentSection.Equals(rule.Key, StringComparison.OrdinalIgnoreCase)
                            && key.Equals(rule.Value.Key, StringComparison.OrdinalIgnoreCase)
                            && val.Equals(rule.Value.Value, StringComparison.OrdinalIgnoreCase))
                        {
                            matched.Add(rule.Key + "." + rule.Value.Key);
                        }
                    }
                }
                return matched.Count == BorderlessRules.Length;
            }
            catch { return false; }
        }

        public static bool InstallMinimalBorderless(string gameDir, string localZipOverride, Action<string> log, out string error)
        {
            error = "";
            if (!GameChecker.IsValidGameDir(gameDir))
            {
                error = "Dossier du jeu invalide.";
                return false;
            }
            if (GameChecker.IsProcessRunning("splintercell3"))
            {
                error = "Ferme splintercell3.exe avant d'installer Fix Focus (Borderless).";
                return false;
            }

            string zipPath = localZipOverride;
            bool deleteTempZip = false;
            if (string.IsNullOrEmpty(zipPath))
            {
                zipPath = Path.Combine(Path.GetTempPath(), "scct_wsfix_" + Guid.NewGuid().ToString("N") + ".zip.tmp");
                deleteTempZip = true;
                try
                {
                    if (log != null) log("Telechargement de SplinterCellChaosTheory.WidescreenFix.zip...");
                    GameChecker.DownloadFileWithTimeout(Constants.WidescreenFixDownloadUrl, zipPath, 45000);
                }
                catch (Exception ex)
                {
                    try { if (File.Exists(zipPath)) File.Delete(zipPath); } catch { }
                    error = "Echec telechargement WidescreenFix : " + ex.Message;
                    return false;
                }
            }

            try
            {
                if (!File.Exists(zipPath))
                {
                    error = "Archive WidescreenFix introuvable : " + zipPath;
                    return false;
                }

                string zipSha = GameChecker.FullSha256File(zipPath);
                if (!zipSha.Equals(Constants.WsfExpectedZipSha256, StringComparison.OrdinalIgnoreCase))
                {
                    error = "SHA-256 WidescreenFix invalide : " + zipSha;
                    return false;
                }

                string sysDir = Path.Combine(gameDir, "System");
                string backupRoot = Path.Combine(gameDir, "_WidescreenFix_backup", "System");
                string enhBackupRoot = Path.Combine(gameDir, "_EnhancedSCCT_backup", "System");
                var selected = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);

                using (var archive = ZipFile.OpenRead(zipPath))
                {
                    foreach (var entry in archive.Entries)
                    {
                        string mapped = MapAllowedZipEntry(entry.FullName);
                        if (mapped == null) continue;
                        if (entry.Length <= 0)
                        {
                            error = "Entree ZIP vide : " + entry.FullName;
                            return false;
                        }
                        selected[mapped] = entry;
                    }

                    string[] required = { Constants.WsfDllRelPath, Constants.WsfAsiRelPath, Constants.WsfIniRelPath };
                    foreach (var req in required)
                    {
                        if (!selected.ContainsKey(req))
                        {
                            error = "Archive ZIP incomplete : entree manquante (" + req + ").";
                            return false;
                        }
                    }

                    // Lire et valider en memoire avant toute ecriture disque (tout-ou-rien)
                    byte[] dllBytes = ReadEntryBytes(selected[Constants.WsfDllRelPath]);
                    byte[] asiBytes = ReadEntryBytes(selected[Constants.WsfAsiRelPath]);
                    byte[] iniBytes = ReadEntryBytes(selected[Constants.WsfIniRelPath]);

                    if (dllBytes.Length < 2 || dllBytes[0] != (byte)'M' || dllBytes[1] != (byte)'Z')
                    { error = "msvfw32.dll invalide (signature MZ absente)."; return false; }
                    if (asiBytes.Length < 2 || asiBytes[0] != (byte)'M' || asiBytes[1] != (byte)'Z')
                    { error = "WidescreenFix.asi invalide (signature MZ absente)."; return false; }

                    string rawIni = Encoding.UTF8.GetString(iniBytes);
                    string patchedIni;
                    string patchErr;
                    if (!PatchBorderlessIni(rawIni, out patchedIni, out patchErr))
                    { error = patchErr; return false; }

                    // Backup non destructif des fichiers cibles existants
                    Directory.CreateDirectory(backupRoot);
                    var backups = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    var newlyWritten = new List<string>();
                    foreach (var rel in required)
                    {
                        string target = Path.Combine(sysDir, rel);
                        if (File.Exists(target))
                        {
                            string bDst = Path.Combine(backupRoot, rel);
                            Directory.CreateDirectory(Path.GetDirectoryName(bDst));
                            bDst = GameChecker.MakeUniqueBackupPath(bDst);
                            File.Copy(target, bDst, false);
                            backups[rel] = bDst;
                            if (log != null) log("Backup WidescreenFix : " + rel);
                        }
                    }

                    // Ecriture atomique via .tmp + quarantaine avec rollback complet si une etape echoue
                    try
                    {
                        WriteFileAtomic(Path.Combine(sysDir, Constants.WsfDllRelPath), dllBytes);
                        newlyWritten.Add(Constants.WsfDllRelPath);
                        WriteFileAtomic(Path.Combine(sysDir, Constants.WsfAsiRelPath), asiBytes);
                        newlyWritten.Add(Constants.WsfAsiRelPath);
                        WriteFileAtomic(Path.Combine(sysDir, Constants.WsfIniRelPath), Encoding.UTF8.GetBytes(patchedIni));
                        newlyWritten.Add(Constants.WsfIniRelPath);

                        Directory.CreateDirectory(enhBackupRoot);
                        bool qAllOk = true;
                        var qErrors = new List<string>();
                        var quarantined = new List<KeyValuePair<string, string>>();
                        try
                        {
                            foreach (var q in Constants.WsfQuarantineItems)
                            {
                                string qPath = Path.Combine(sysDir, q);
                                if (File.Exists(qPath))
                                {
                                    string movedDst, qErr;
                                    if (GameChecker.MoveRelToBackup(sysDir, enhBackupRoot, q, log, out movedDst, out qErr))
                                    {
                                        if (!string.IsNullOrEmpty(movedDst))
                                            quarantined.Add(new KeyValuePair<string, string>(qPath, movedDst));
                                    }
                                    else
                                    {
                                        qAllOk = false;
                                        qErrors.Add(qErr);
                                    }
                                }
                            }
                            if (!qAllOk)
                                throw new IOException("Quarantaine incomplete : " + string.Join(" | ", qErrors.ToArray()));
                        }
                        catch
                        {
                            for (int qi = quarantined.Count - 1; qi >= 0; qi--)
                            {
                                try
                                {
                                    var pair = quarantined[qi];
                                    if (File.Exists(pair.Value) && !File.Exists(pair.Key))
                                        File.Move(pair.Value, pair.Key);
                                }
                                catch { }
                            }
                            throw;
                        }
                    }
                    catch
                    {
                        foreach (var rel in newlyWritten)
                        {
                            try
                            {
                                string target = Path.Combine(sysDir, rel);
                                string bakFile;
                                if (backups.TryGetValue(rel, out bakFile) && File.Exists(bakFile))
                                {
                                    string rTmp = target + ".rollback_tmp";
                                    File.Copy(bakFile, rTmp, true);
                                    GameChecker.SafeReplaceFile(rTmp, target);
                                }
                                else if (File.Exists(target)) File.Delete(target);
                            }
                            catch { }
                        }
                        throw;
                    }
                }

                if (log != null) log("Fix Focus (Borderless) installe : 3 fichiers surs uniquement (msvfw32.dll + WidescreenFix.asi/.ini).");
                return true;
            }
            catch (Exception ex)
            {
                error = "Erreur installation WidescreenFix : " + ex.Message;
                return false;
            }
            finally
            {
                if (deleteTempZip)
                {
                    try { if (File.Exists(zipPath)) File.Delete(zipPath); } catch { }
                }
            }
        }

        static byte[] ReadEntryBytes(ZipArchiveEntry entry)
        {
            using (var s = entry.Open())
            using (var ms = new MemoryStream())
            {
                s.CopyTo(ms);
                return ms.ToArray();
            }
        }

        static void WriteFileAtomic(string targetPath, byte[] data)
        {
            string dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = targetPath + ".tmp";
            try
            {
                File.WriteAllBytes(tmp, data);
                GameChecker.SafeReplaceFile(tmp, targetPath);
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                throw;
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

        public static List<Process> FindRunningEnhancerProcs()
        {
            var list = new List<Process>();
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    bool keep = false;
                    try
                    {
                        if (p.ProcessName.StartsWith("scct_coop_enhancer", StringComparison.OrdinalIgnoreCase))
                        {
                            list.Add(p);
                            keep = true;
                        }
                    }
                    catch { }
                    finally
                    {
                        if (!keep) { try { p.Dispose(); } catch { } }
                    }
                }
            }
            catch { }
            return list;
        }

        public static bool IsAnyEnhancerProcessRunning()
        {
            var list = FindRunningEnhancerProcs();
            bool any = list.Count > 0;
            foreach (var p in list) { try { p.Dispose(); } catch { } }
            return any;
        }

        static readonly object wsfHashCacheLock = new object();
        static string cachedWsfPath = "";
        static long cachedWsfLen = -1;
        static long cachedWsfTicks = -1;
        static string cachedWsfHash = "";

        public static void SafeReplaceFile(string tmpPath, string targetPath)
        {
            if (File.Exists(targetPath))
                File.Replace(tmpPath, targetPath, null);
            else
                File.Move(tmpPath, targetPath);
        }

        public static bool IsReparsePoint(string path)
        {
            FileAttributes attrs = File.GetAttributes(path);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }

        static string CachedShortSha256(string path)
        {
            if (!File.Exists(path)) return "";
            try
            {
                var fi = new FileInfo(path);
                lock (wsfHashCacheLock)
                {
                    if (cachedWsfPath.Equals(path, StringComparison.OrdinalIgnoreCase)
                        && cachedWsfLen == fi.Length
                        && cachedWsfTicks == fi.LastWriteTimeUtc.Ticks
                        && !string.IsNullOrEmpty(cachedWsfHash))
                        return cachedWsfHash;
                }
                string h = ShortSha256File(path);
                lock (wsfHashCacheLock)
                {
                    cachedWsfPath = path;
                    cachedWsfLen = fi.Length;
                    cachedWsfTicks = fi.LastWriteTimeUtc.Ticks;
                    cachedWsfHash = h;
                }
                return h;
            }
            catch { return ""; }
        }

        public static int KillOrphanEnhancers()
        {
            int killed = 0;
            var list = FindRunningEnhancerProcs();
            foreach (var p in list)
            {
                try
                {
                    if (!p.HasExited)
                    {
                        p.Kill();
                        try { p.WaitForExit(3000); } catch { }
                        killed++;
                    }
                }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            return killed;
        }

        public static bool IsProtectedSystemRelPath(string relPath)
        {
            if (string.IsNullOrEmpty(relPath)) return false;
            string norm = relPath.Replace('/', '\\').TrimStart('\\');
            return Constants.ProtectedSystemRelPaths.Contains(norm);
        }

        public static string MakeUniqueBackupPath(string dstPath)
        {
            if (!File.Exists(dstPath) && !Directory.Exists(dstPath)) return dstPath;
            string dir = Path.GetDirectoryName(dstPath);
            string baseName = Path.GetFileName(dstPath);
            string stamp = DateTime.Now.ToString("yyyyMMddHHmmss");
            string candidate = Path.Combine(dir, baseName + ".bak_" + stamp);
            int idx = 1;
            while (File.Exists(candidate) || Directory.Exists(candidate))
            {
                candidate = Path.Combine(dir, baseName + ".bak_" + stamp + "_" + idx);
                idx++;
            }
            return candidate;
        }

        public static bool MoveRelToBackup(string sysDir, string backupSysDir, string relPath, Action<string> log, out string error)
        {
            string movedDst;
            return MoveRelToBackup(sysDir, backupSysDir, relPath, log, out movedDst, out error);
        }

        public static bool MoveRelToBackup(string sysDir, string backupSysDir, string relPath, Action<string> log, out string movedDstPath, out string error)
        {
            movedDstPath = "";
            error = "";
            if (IsProtectedSystemRelPath(relPath))
            {
                if (log != null) log("Protege (ignore) : " + relPath);
                return true;
            }
            try
            {
                string src = Path.Combine(sysDir, relPath);
                if (!File.Exists(src) && !Directory.Exists(src)) return true;

                if (IsReparsePoint(src))
                {
                    error = "Reparse point / jonction ignore par securite : " + relPath;
                    if (log != null) log("[WARN] " + error);
                    return false;
                }

                string dst = Path.Combine(backupSysDir, relPath);
                string dstParent = Path.GetDirectoryName(dst);
                if (!string.IsNullOrEmpty(dstParent)) Directory.CreateDirectory(dstParent);
                dst = MakeUniqueBackupPath(dst);

                if (File.Exists(src))
                {
                    File.Move(src, dst);
                    movedDstPath = dst;
                    if (log != null) log("Desactive & sauvegarde : " + relPath);
                }
                else
                {
                    Directory.Move(src, dst);
                    movedDstPath = dst;
                    if (log != null) log("Desactive & sauvegarde : " + relPath + "\\");
                }
                return true;
            }
            catch (Exception ex)
            {
                error = "Impossible de deplacer " + relPath + " : " + ex.Message;
                if (log != null) log("[ERR] " + error);
                return false;
            }
        }

        public static List<string> FindEnhancedConflictRelPaths(string sysDir, out bool scanIncomplete)
        {
            scanIncomplete = false;
            var found = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var blockedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            if (string.IsNullOrEmpty(sysDir) || !Directory.Exists(sysDir)) return found;
            try
            {
                if (IsReparsePoint(sysDir)) { scanIncomplete = true; return found; }
            }
            catch { scanIncomplete = true; return found; }

            foreach (var item in Constants.EnhancedPrimaryItems)
            {
                string full = Path.Combine(sysDir, item);
                if (File.Exists(full))
                {
                    if (!IsProtectedSystemRelPath(item) && seen.Add(item)) found.Add(item);
                }
                else if (Directory.Exists(full))
                {
                    blockedDirs.Add(Path.GetFullPath(full).TrimEnd('\\'));
                    if (seen.Add(item)) found.Add(item);
                }
            }

            // Parcours recursif manuel (ne saute pas tout si un sous-dossier est inaccessible)
            var stack = new Stack<string>();
            stack.Push(sysDir);
            string sysRootFull = Path.GetFullPath(sysDir).TrimEnd('\\') + "\\";

            while (stack.Count > 0)
            {
                string cur = stack.Pop();
                string curFull = Path.GetFullPath(cur).TrimEnd('\\');
                if (blockedDirs.Contains(curFull)) continue;

                try
                {
                    if (!curFull.Equals(Path.GetFullPath(sysDir).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) && IsReparsePoint(cur))
                    {
                        scanIncomplete = true;
                        continue;
                    }
                }
                catch { scanIncomplete = true; continue; }

                try
                {
                    foreach (var f in Directory.GetFiles(cur))
                    {
                        string fFull = Path.GetFullPath(f);
                        if (!fFull.StartsWith(sysRootFull, StringComparison.OrdinalIgnoreCase)) continue;
                        string rel = fFull.Substring(sysRootFull.Length);
                        if (IsProtectedSystemRelPath(rel)) continue;
                        try { if (IsReparsePoint(f)) { scanIncomplete = true; continue; } }
                        catch { scanIncomplete = true; continue; }

                        string name = Path.GetFileName(f).ToLowerInvariant();
                        string relLow = rel.ToLowerInvariant();
                        bool isConflict = relLow.Contains("enhancedscct")
                            || name == "dinput8.dll"
                            || name == "msacm32.dll"
                            || name == "xidi.32.dll"
                            || name == "xidi.ini"
                            || (name.EndsWith(".asi") && name.Contains("enhanced"));
                        if (isConflict && seen.Add(rel)) found.Add(rel);
                    }
                }
                catch { scanIncomplete = true; }

                try
                {
                    foreach (var d in Directory.GetDirectories(cur))
                    {
                        try { if (IsReparsePoint(d)) { scanIncomplete = true; continue; } }
                        catch { scanIncomplete = true; continue; }
                        string dFull = Path.GetFullPath(d).TrimEnd('\\');
                        if (!blockedDirs.Contains(dFull)) stack.Push(d);
                    }
                }
                catch { scanIncomplete = true; }
            }

            return found;
        }

        public static void RefreshDiskState(LocalSnapshot s)
        {
            if (s == null) return;
            s.EnhancedActive = false;
            s.EnhancedScanIncomplete = false;
            s.ConflictDetails = "";
            s.AudioLeftoversActive = false;
            s.RemasterActive = false;
            s.WidescreenFixInstalled = false;
            s.WidescreenFixBorderless = false;
            s.WidescreenFixHash = "";

            s.GameFound = IsValidGameDir(s.GameDir);
            string sys = (!string.IsNullOrEmpty(s.GameDir)) ? Path.Combine(s.GameDir, "System") : "";
            if (!s.GameFound || string.IsNullOrEmpty(sys) || !Directory.Exists(sys))
            {
                s.ModVersion = "";
                s.EnhancerPresent = false;
                s.EnhancerHashOk = false;
                s.EnhancerSize = 0;
                s.CoopMapCount = 0;
                s.MapsHash = "";
                s.ExeHash = "";
                s.ExeBakHash = "";
                s.EchelonHash = "";
                s.EngineHash = "";
                return;
            }

            // Revérifier presence des fichiers cles (evite un faux PARITE OK si supprimes apres le check)
            if (!File.Exists(Path.Combine(sys, "scct_coop_version.txt"))) s.ModVersion = "";
            string enhExe = Path.Combine(s.GameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe)) { s.EnhancerPresent = false; s.EnhancerHashOk = false; s.EnhancerSize = 0; }
            if (!File.Exists(Path.Combine(sys, "splintercell3.exe"))) s.ExeHash = "";
            if (!File.Exists(Path.Combine(sys, "splintercell3.exe.bak"))) s.ExeBakHash = "";
            if (!File.Exists(Path.Combine(sys, "Echelon.u"))) s.EchelonHash = "";
            if (!File.Exists(Path.Combine(sys, "Engine.u"))) s.EngineHash = "";
            string mapsDir = Path.Combine(s.GameDir, "Data", "Maps");
            if (!Directory.Exists(mapsDir)) { s.CoopMapCount = 0; s.MapsHash = ""; }
            else
            {
                try
                {
                    int cnt = Directory.GetFiles(mapsDir, "*_COOP.scl").Length;
                    if (cnt != s.CoopMapCount) { s.CoopMapCount = cnt; s.MapsHash = ""; }
                }
                catch { s.CoopMapCount = 0; s.MapsHash = ""; }
            }

            bool incomplete;
            var conflicts = FindEnhancedConflictRelPaths(sys, out incomplete);
            s.EnhancedScanIncomplete = incomplete;
            s.EnhancedActive = (conflicts.Count > 0) || incomplete;
            s.ConflictDetails = string.Join(", ", conflicts.ToArray());

            s.AudioLeftoversActive = Constants.EnhancedAudioItems.Any(i => File.Exists(Path.Combine(sys, i)));
            s.RemasterActive = Constants.RemasterActiveMarkers.Any(i =>
                File.Exists(Path.Combine(sys, i)) || Directory.Exists(Path.Combine(sys, i)));

            string wsfDll = Path.Combine(sys, Constants.WsfDllRelPath);
            string wsfAsi = Path.Combine(sys, Constants.WsfAsiRelPath);
            string wsfIni = Path.Combine(sys, Constants.WsfIniRelPath);
            s.WidescreenFixInstalled = File.Exists(wsfDll) && File.Exists(wsfAsi) && File.Exists(wsfIni);
            s.WidescreenFixBorderless = s.WidescreenFixInstalled && WidescreenFixHelper.IsBorderlessIniConfigured(wsfIni);
            s.WidescreenFixHash = s.WidescreenFixInstalled ? CachedShortSha256(wsfAsi) : "";
        }

        public static void DownloadFileWithTimeout(string url, string destPath, int timeoutMs)
        {
            DownloadFileWithTimeout(url, destPath, timeoutMs, 25L * 1024L * 1024L);
        }

        public static void DownloadFileWithTimeout(string url, string destPath, int timeoutMs, long maxBytes)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.UserAgent = "SCCTFirstTry/" + Constants.ClientVersion;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.AllowAutoRedirect = true;

            long totalDeadlineMs = Math.Max((long)timeoutMs * 2L, 90000L);
            var sw = Stopwatch.StartNew();
            long totalRead = 0;

            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var src = resp.GetResponseStream())
            using (var dst = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                if (src == null) throw new IOException("Reponse HTTP vide.");
                if (resp.ContentLength > maxBytes)
                    throw new IOException("Fichier distant trop volumineux (" + resp.ContentLength + " octets).");
                byte[] buf = new byte[65536];
                int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0)
                {
                    if (sw.ElapsedMilliseconds > totalDeadlineMs)
                        throw new TimeoutException("Telechargement trop long (deadline depassee).");
                    totalRead += n;
                    if (totalRead > maxBytes)
                        throw new IOException("Taille maximale depassee (" + maxBytes + " octets).");
                    dst.Write(buf, 0, n);
                }
            }
        }

        public static string AutoDetectGameDir()
        {
            string here = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            if (IsValidGameDir(here)) return here;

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
                    string c = Path.Combine(d.RootDirectory.FullName, r);
                    if (IsValidGameDir(c)) return c;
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
                                foreach (Match m in Regex.Matches(File.ReadAllText(vdf), "\"path\"\\s+\"([^\"]+)\""))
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

            if (!s.GameFound) return s;

            string sys = Path.Combine(s.GameDir, "System");
            string verFile = Path.Combine(sys, "scct_coop_version.txt");
            if (File.Exists(verFile)) s.ModVersion = File.ReadAllText(verFile).Trim();

            string enhExe = Path.Combine(s.GameDir, Constants.EnhancerFileName);
            if (File.Exists(enhExe))
            {
                s.EnhancerSize = new FileInfo(enhExe).Length;
                s.EnhancerPresent = (s.EnhancerSize == Constants.EnhancerExpectedSize);
                s.EnhancerHashOk = FullSha256File(enhExe).Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase);
            }

            string mapsDir = Path.Combine(s.GameDir, "Data", "Maps");
            if (Directory.Exists(mapsDir))
            {
                var maps = Directory.GetFiles(mapsDir, "*_COOP.scl")
                    .OrderBy(p => Path.GetFileName(p).ToLowerInvariant())
                    .ToList();
                s.CoopMapCount = maps.Count;
                var sb = new StringBuilder();
                foreach (var m in maps)
                    sb.Append(Path.GetFileName(m).ToLowerInvariant()).Append(':').Append(ShortSha256File(m)).Append(';');
                s.MapsHash = ShortSha256String(sb.ToString());
            }

            string gameExe = Path.Combine(sys, "splintercell3.exe");
            string exeBak = Path.Combine(sys, "splintercell3.exe.bak");
            s.ExeHash = ShortSha256File(gameExe);
            s.ExeBakHash = ShortSha256File(exeBak);
            s.EchelonHash = ShortSha256File(Path.Combine(sys, "Echelon.u"));
            s.EngineHash = ShortSha256File(Path.Combine(sys, "Engine.u"));
            s.ExeLaaEnabled = PeHelper.IsLargeAddressAware(gameExe) || PeHelper.IsLargeAddressAware(exeBak);

            // Langue reelle utilisee par Chaos Theory (System\Settings.ini)
            string settingsIni = Path.Combine(sys, "Settings.ini");
            if (File.Exists(settingsIni))
            {
                foreach (var line in File.ReadAllLines(settingsIni))
                {
                    if (line.Trim().StartsWith("Language=", StringComparison.OrdinalIgnoreCase))
                    {
                        s.AudioLanguage = line.Substring(line.IndexOf('=') + 1).Trim().ToLowerInvariant();
                        break;
                    }
                }
            }

            if (checkFirewall)
            {
                s.FirewallGameOk = File.Exists(gameExe)
                    && FirewallHelper.HasInboundAllowRule(gameExe, "UDP")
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

            return s.CloneWithFreshLive(s.Tick60Desired);
        }

        public static string FullSha256File(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return "";
            try
            {
                using (var sha = SHA256.Create())
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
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
                return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(txt))).Replace("-", "").Substring(0, 12).ToLowerInvariant();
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
                    bool isVpn = label.Contains("radmin") || label.Contains("wireguard") || label.Contains("wintun")
                        || label.Contains("zerotier") || label.Contains("tailscale") || label.Contains("hamachi")
                        || label.Contains("tap-windows");

                    int prio = 50;
                    if (label.Contains("radmin")) prio = 1;
                    else if (label.Contains("wireguard") || label.Contains("wintun")) prio = 2;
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
                        if (ip.StartsWith("26.") && prio > 1) { isVpn = true; prio = 1; }
                        else if (ip.StartsWith("10.8.0.") && prio > 2) { isVpn = true; prio = 2; }

                        list.Add(new AdapterChoice { Name = ni.Name, Ip = ip, IsVpn = isVpn, Priority = prio });
                    }
                }
            }
            catch { }
            return list.OrderBy(a => a.Priority).ThenBy(a => a.Ip).ToList();
        }

        public static bool SameVpnFamily(IPAddress localIp, IPAddress peerIp)
        {
            if (localIp == null || peerIp == null) return false;
            byte[] a = localIp.GetAddressBytes();
            byte[] b = peerIp.GetAddressBytes();
            if (a.Length != 4 || b.Length != 4) return false;
            if (a[0] == 26 && b[0] == 26) return true;
            if (a[0] == 25 && b[0] == 25) return true;
            if (a[0] == 100 && b[0] == 100 && a[1] >= 64 && a[1] <= 127 && b[1] >= 64 && b[1] <= 127) return true;
            if (a[0] == b[0] && a[1] == b[1]) return true;
            return false;
        }
    }

    static class ParityEvaluator
    {
        public static void Evaluate(LocalSnapshot l, Dictionary<string, string> r, out List<string> diffs, out List<string> infos)
        {
            diffs = new List<string>();
            infos = new List<string>();

            if (l == null || !l.GameFound)
                diffs.Add("Dossier du jeu introuvable de ton cote !");

            string rGameFound;
            if (r.TryGetValue("game_found", out rGameFound) && rGameFound != "1")
                diffs.Add("Dossier du jeu introuvable chez l'ami !");

            string rVer;
            if (r.TryGetValue("client_ver", out rVer) && !string.IsNullOrEmpty(rVer) && rVer != Constants.ClientVersion)
                infos.Add("Version client differente (toi=v" + Constants.ClientVersion + ", ami=v" + rVer + ") : certains controles v3.1.0 peuvent etre absents cote ami.");

            if (Get(r, "mod_ver") != l.ModVersion)
                diffs.Add("Mod different (toi=v" + l.ModVersion + " / ami=v" + Get(r, "mod_ver") + ")");

            if (l.EnhancedActive || l.EnhancedScanIncomplete)
                diffs.Add("EnhancedSCCT/conflit ACTIF sur ton PC" + (l.EnhancedScanIncomplete ? " (scan incomplet)" : "") + " — clique 1. Preparer !");
            if (Get(r, "enhanced_active") == "1")
                diffs.Add("EnhancedSCCT/conflit ACTIF chez l'ami" + (Get(r, "enhanced_incomplete") == "1" ? " (scan incomplet)" : "") + " — il doit cliquer 1. Preparer !");

            if (l.RemasterActive || Get(r, "remaster_on") == "1")
                diffs.Add("Remaster AVIFIL32 actif (toi=" + (l.RemasterActive ? "ON" : "OFF") + ", ami=" + (Get(r, "remaster_on") == "1" ? "ON" : "OFF") + ") — desactiver des 2 cotes !");

            if (l.AudioLeftoversActive || Get(r, "audio_leftovers") == "1")
                diffs.Add("Restes audio dsound/alsoft presents (toi=" + (l.AudioLeftoversActive ? "ON" : "OFF") + ", ami=" + (Get(r, "audio_leftovers") == "1" ? "ON" : "OFF") + ") — cliquez 1. Preparer !");

            if (!(l.EnhancerPresent && l.EnhancerHashOk))
                diffs.Add("scct_coop_enhancer-1.3.0.exe absent/invalide sur ton PC !");
            if (Get(r, "enhancer_ok") != "1")
                diffs.Add("scct_coop_enhancer-1.3.0.exe absent/invalide chez l'ami !");

            string rMapsCountStr;
            if (r.TryGetValue("coop_maps", out rMapsCountStr))
            {
                int rMaps = 0; int.TryParse(rMapsCountStr, out rMaps);
                if (rMaps < 11) diffs.Add("Cartes *_COOP.scl insuffisantes chez l'ami (" + rMaps + ").");
            }
            if (l.CoopMapCount < 11)
                diffs.Add("Cartes *_COOP.scl insuffisantes sur ton PC (" + l.CoopMapCount + ").");

            CompareHash(diffs, "maps_hash", "Cartes *_COOP.scl", l.MapsHash, r);
            string rBakHash;
            bool hasRBak = r.TryGetValue("exe_bak_hash", out rBakHash);
            if (rVer == "3.0.0" && hasRBak && !string.IsNullOrEmpty(rBakHash) && !string.IsNullOrEmpty(l.ExeBakHash)
                && !rBakHash.Equals(l.ExeBakHash, StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrEmpty(l.ExeHash)
                && rBakHash.Equals(l.ExeHash, StringComparison.OrdinalIgnoreCase))
            {
                infos.Add("exe_bak_hash v3.0.0 correspond a splintercell3.exe (fallback v3.0.0 sans .bak).");
            }
            else
            {
                CompareHash(diffs, "exe_bak_hash", "splintercell3.exe.bak", l.ExeBakHash, r);
            }
            CompareHash(diffs, "echelon_hash", "Echelon.u", l.EchelonHash, r);
            CompareHash(diffs, "engine_hash", "Engine.u", l.EngineHash, r);

            // exe_hash (nouveau v3.1.0, retro-compatible v3.0.0)
            string rExeHash;
            if (r.TryGetValue("exe_hash", out rExeHash))
                CompareHash(diffs, "exe_hash", "splintercell3.exe", l.ExeHash, r);
            else
                infos.Add("exe_hash absent chez l'ami (client v3.0.0).");

            string rLaa = Get(r, "laa");
            if (l.ExeLaaEnabled || rLaa == "1")
                diffs.Add("Flag LAA actif (toi=" + (l.ExeLaaEnabled ? "ON" : "OFF") + ", ami=" + (rLaa == "1" ? "ON" : "OFF") + ") — cliquez 1. Preparer pour aligner stock !");

            if (!l.SteamRunning) diffs.Add("Steam ferme sur ton PC !");
            if (Get(r, "steam") != "1") diffs.Add("Steam ferme chez l'ami !");

            if (!l.FirewallGameOk) diffs.Add("Pare-feu jeu KO sur ton PC !");
            if (!l.FirewallEnhancerOk) diffs.Add("Pare-feu enhancer KO sur ton PC !");
            if (Get(r, "fw_game") != "1") diffs.Add("Pare-feu jeu KO chez l'ami !");
            if (Get(r, "fw_enh") != "1") diffs.Add("Pare-feu enhancer KO chez l'ami !");
            if (!l.FirewallSelfOk) infos.Add("Pare-feu parite UDP 9106 manquant sur ton PC (clique 1. Preparer).");
            string rFwSelf;
            if (r.TryGetValue("fw_self", out rFwSelf) && rFwSelf != "1")
                infos.Add("Pare-feu parite UDP 9106 manquant chez l'ami.");

            string rTick60 = Get(r, "tick60");
            if (rTick60 != (l.Tick60Desired ? "1" : "0"))
                diffs.Add("Option 60 Hz differente (toi=" + (l.Tick60Desired ? "60Hz" : "35Hz") + ", ami=" + (rTick60 == "1" ? "60Hz" : "35Hz") + ")");

            // WidescreenFix (nouveau v3.1.0, optionnel mais signale si asymetrique)
            string rWsfOk;
            if (r.TryGetValue("wsf_ok", out rWsfOk))
            {
                bool remoteWsf = (rWsfOk == "1");
                if (l.WidescreenFixInstalled != remoteWsf)
                    diffs.Add("Fix Focus (WidescreenFix) asymetrique (toi=" + (l.WidescreenFixInstalled ? "ON" : "OFF") + ", ami=" + (remoteWsf ? "ON" : "OFF") + ")");
                else if (l.WidescreenFixInstalled)
                {
                    string rWsfHash;
                    bool hasWsfHash = r.TryGetValue("wsf_hash", out rWsfHash);
                    if (!hasWsfHash || string.IsNullOrEmpty(rWsfHash) || string.IsNullOrEmpty(l.WidescreenFixHash))
                        diffs.Add("Hash WidescreenFix.asi absent/illisible !");
                    else if (!rWsfHash.Equals(l.WidescreenFixHash, StringComparison.OrdinalIgnoreCase))
                        diffs.Add("Version WidescreenFix.asi differente (toi=" + l.WidescreenFixHash + ", ami=" + rWsfHash + ")");

                    string rWsfBorder;
                    if (r.TryGetValue("wsf_borderless", out rWsfBorder))
                    {
                        bool remoteBorder = (rWsfBorder == "1");
                        if (l.WidescreenFixBorderless != remoteBorder)
                            diffs.Add("Config borderless WidescreenFix differente (toi=" + (l.WidescreenFixBorderless ? "ON" : "OFF") + ", ami=" + (remoteBorder ? "ON" : "OFF") + ")");
                    }
                }
            }

            // Verification live des qu'AU MOINS UN jeu tourne (fini le blind-spot single-side !)
            bool rRunning = (Get(r, "game_running") == "1");
            if (l.GameRunning || rRunning)
            {
                if (l.GameRunning)
                {
                    if (l.LiveGameProcCount > 1)
                        diffs.Add("Plusieurs instances de splintercell3.exe ouvertes sur ton PC (" + l.LiveGameProcCount + ") !");
                    if (l.LiveEnhancedLoaded || l.LiveNetVerPatchedByEnhanced)
                        diffs.Add("EnhancedSCCT CHARGE EN MEMOIRE sur ton PC (lobby grise !) — ferme le jeu et relance via 1 + 3 !");
                    else if (l.LiveNetVerReadOk && !l.LiveNetVerOk)
                        diffs.Add("NetVersion non stock sur ton PC (" + l.LiveNetVerStr + ") — ferme le jeu et relance proprement !");
                    if (l.LiveRemasterLoaded)
                        diffs.Add("Remaster AVIFIL32 charge en memoire sur ton PC — ferme le jeu et clique 1. Preparer !");
                    if (!l.LiveValid)
                        diffs.Add("Telemetrie live invalide sur ton PC !");
                    else
                    {
                        if (!l.LiveAllHooksOk)
                            diffs.Add("Tes hooks enhancer sont INACTIFS (" + l.LiveHooksCount + "/3) — clique bouton 3 !");
                        if (string.IsNullOrEmpty(l.LiveBindIp) || l.LiveBindIp == "0.0.0.0")
                            diffs.Add("Ton BindIP live est 0.0.0.0 — relance via bouton 3 !");
                    }
                    if (!l.LiveModulesScanned)
                        diffs.Add("Scan des modules charges impossible sur ton PC !");
                }

                if (rRunning)
                {
                    string rModsOk;
                    if (r.TryGetValue("live_mods_ok", out rModsOk) && rModsOk != "1")
                        diffs.Add("Scan des modules charges impossible chez l'ami !");

                    string rProcsStr;
                    int rProcs = 1;
                    if (r.TryGetValue("live_procs", out rProcsStr) && int.TryParse(rProcsStr, out rProcs) && rProcs > 1)
                        diffs.Add("Plusieurs instances de splintercell3.exe ouvertes chez l'ami (" + rProcs + ") !");

                    string rEnh;
                    string rNvEnh;
                    bool rHasEnh = (r.TryGetValue("live_enhanced", out rEnh) && rEnh == "1")
                        || (r.TryGetValue("live_netver_enh", out rNvEnh) && rNvEnh == "1");
                    if (rHasEnh)
                        diffs.Add("EnhancedSCCT CHARGE EN MEMOIRE chez l'ami (lobby grise !) — il doit fermer le jeu et relancer via 1 + 3 !");
                    else
                    {
                        string rNvRead, rNvOk;
                        if (r.TryGetValue("live_netver_read", out rNvRead) && rNvRead == "1"
                            && r.TryGetValue("live_netver_ok", out rNvOk) && rNvOk != "1")
                            diffs.Add("NetVersion non stock chez l'ami (" + Get(r, "live_netver") + ") — lobby risque d'etre grise !");
                    }

                    string rRemLive;
                    if (r.TryGetValue("live_remaster", out rRemLive) && rRemLive == "1")
                        diffs.Add("Remaster AVIFIL32 charge en memoire chez l'ami !");

                    string rValid;
                    if (r.TryGetValue("live_valid", out rValid) && rValid != "1")
                        diffs.Add("Telemetrie live invalide chez l'ami !");

                    string rHook;
                    if (r.TryGetValue("live_hook", out rHook))
                    {
                        if (rHook != "1")
                            diffs.Add("Hooks enhancer INACTIFS chez l'ami (" + Get(r, "live_hooks") + "/3) — il doit cliquer bouton 3 !");
                    }
                    else
                    {
                        infos.Add("Champ live_hook absent chez l'ami (v3.0.0 ou telemetrie partielle).");
                    }

                    string rBind;
                    if (r.TryGetValue("live_bind", out rBind) && (string.IsNullOrEmpty(rBind) || rBind == "0.0.0.0"))
                        diffs.Add("BindIP live de l'ami = 0.0.0.0 — il doit relancer via bouton 3 !");
                }

                // Comparaison Tick / PeriodDelta
                string rTickStr;
                int rTick = 0;
                bool hasRTick = r.TryGetValue("live_tick", out rTickStr) && int.TryParse(rTickStr, out rTick) && rTick > 0;
                if (l.GameRunning && rRunning && l.LiveValid && hasRTick)
                {
                    if (l.LiveTickHz != 0 && l.LiveTickHz != rTick)
                        diffs.Add("TickHz LIVE different (toi=" + l.LiveTickHz + "Hz, ami=" + rTick + "Hz)");
                    string rDelta;
                    if (r.TryGetValue("live_delta", out rDelta) && rDelta != (l.LiveDeltaPatched ? "1" : "0"))
                        diffs.Add("PeriodDelta LIVE different !");
                }
                else if (rRunning && hasRTick)
                {
                    int expected = (rTick60 == "1") ? 60 : 35;
                    if (rTick != expected)
                        diffs.Add("TickHz LIVE incoherent chez l'ami (" + rTick + "Hz alors que case 60Hz=" + (rTick60 == "1" ? "ON" : "OFF") + ") — jeu lance hors bouton 3 ou EnhancedSCCT !");
                }
                else if (l.GameRunning && l.LiveValid && l.LiveTickHz > 0)
                {
                    int expected = l.Tick60Desired ? 60 : 35;
                    if (l.LiveTickHz != expected)
                        diffs.Add("Ton TickHz LIVE (" + l.LiveTickHz + "Hz) ne correspond pas a ta case 60Hz=" + (l.Tick60Desired ? "ON" : "OFF") + " !");
                }

                if (l.GameRunning != rRunning)
                {
                    infos.Add(l.GameRunning
                        ? "Jeu ferme chez l'ami : lance aussi de son cote pour valider la parite live complete."
                        : "Ton jeu est ferme : lance aussi de ton cote pour valider la parite live complete.");
                }
            }

            string rLang = Get(r, "audio_lang");
            if (!string.IsNullOrEmpty(rLang) && !string.IsNullOrEmpty(l.AudioLanguage) && !rLang.Equals(l.AudioLanguage, StringComparison.OrdinalIgnoreCase))
                infos.Add("Langue audio Settings.ini differente (toi=" + l.AudioLanguage + ", ami=" + rLang + ") — geree par les hooks SOUND/SPEECH WAIT.");
        }

        static void CompareHash(List<string> diffs, string key, string label, string localHash, Dictionary<string, string> r)
        {
            string remoteHash;
            bool hasKey = r.TryGetValue(key, out remoteHash);
            if (string.IsNullOrEmpty(localHash))
            {
                diffs.Add(label + " absent/illisible sur ton PC");
                return;
            }
            if (!hasKey || string.IsNullOrEmpty(remoteHash))
            {
                diffs.Add(label + " absent/illisible chez l'ami");
                return;
            }
            if (!localHash.Equals(remoteHash, StringComparison.OrdinalIgnoreCase))
                diffs.Add(label + " different (toi=" + localHash + ", ami=" + remoteHash + ")");
        }

        static string Get(Dictionary<string, string> d, string k)
        {
            string v;
            return d.TryGetValue(k, out v) ? v : "";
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

        static bool VerifyScctBinarySignature(IntPtr hProc, long delta, out string error)
        {
            error = "";
            uint settersVa = (uint)(Constants.CoopSettersVa + delta);
            byte[] curSetters = new byte[Constants.CoopSettersOrig.Length];
            if (!ReadExact(hProc, settersVa, curSetters)) { error = "lecture signature Setters echouee"; return false; }
            bool dummy60;
            if (!MatchesSetters(curSetters, out dummy60)) { error = "signature binaire Setters inattendue — ecriture refusee"; return false; }

            byte[] nv = new byte[6];
            if (!ReadExact(hProc, (uint)(Constants.NetVersionVa + delta), nv)) { error = "lecture signature NetVersion echouee"; return false; }
            bool nvKnown = (nv[0] == 0x8B && nv[1] == 0x0D) || (nv[0] == 0xB9 && nv[5] == 0x90);
            if (!nvKnown) { error = "signature NetVersion inattendue — ecriture refusee"; return false; }
            return true;
        }

        public static bool InjectDirectPeer(int pid, IPAddress peerIp, out string error)
        {
            error = "";
            IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) { error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")"; return false; }

            try
            {
                long baseLong;
                if (!GetVerifiedBase(pid, hProc, out baseLong, out error)) return false;
                long d = baseLong - Constants.PeImageBase;
                if (!VerifyScctBinarySignature(hProc, d, out error)) return false;

                uint enabledVa = (uint)(Constants.OnlineCaveEnabledVa + d);
                uint ipVa = (uint)(Constants.OnlineCaveIpVa + d);
                uint portVa = (uint)(Constants.OnlineCavePortVa + d);
                uint gamePortVa = (uint)(Constants.JoinGamePortVa + d);
                uint lanPeerVa = (uint)(Constants.LanPeerVa + d);

                byte[] curEn = new byte[1];
                if (!ReadExact(hProc, enabledVa, curEn) || (curEn[0] != 0 && curEn[0] != 1))
                { error = "valeur OnlineCaveEnabled inattendue"; return false; }

                byte[] ipBytes = peerIp.GetAddressBytes();
                byte[] discoBe = { (byte)(Constants.DiscoveryPort >> 8), (byte)(Constants.DiscoveryPort & 0xFF) };
                byte[] gameLe = BitConverter.GetBytes((uint)Constants.GamePort);

                if (!WriteExec(hProc, ipVa, ipBytes)) { error = "ecriture peer ip"; return false; }
                if (!WriteExec(hProc, portVa, discoBe)) { error = "ecriture disco port"; return false; }
                if (!WriteExec(hProc, gamePortVa, gameLe)) { error = "ecriture game port"; return false; }
                if (!WriteData(hProc, lanPeerVa, ipBytes)) { error = "ecriture lan peer ip"; return false; }
                if (!WriteExec(hProc, enabledVa, new byte[] { 1 })) { error = "ecriture enabled=1"; return false; }

                byte[] chkEn = new byte[1], chkIp = new byte[4];
                if (!ReadExact(hProc, enabledVa, chkEn) || chkEn[0] != 1) { error = "relecture enabled != 1"; return false; }
                if (!ReadExact(hProc, ipVa, chkIp) || !chkIp.SequenceEqual(ipBytes)) { error = "relecture peer ip incoherente"; return false; }
                return true;
            }
            catch (Exception ex) { error = ex.Message; return false; }
            finally { CloseHandle(hProc); }
        }

        public static bool ClearDirectPeer(int pid, out string error)
        {
            error = "";
            IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) { error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")"; return false; }

            try
            {
                long baseLong;
                if (!GetVerifiedBase(pid, hProc, out baseLong, out error)) return false;
                long d = baseLong - Constants.PeImageBase;
                if (!VerifyScctBinarySignature(hProc, d, out error)) return false;
                uint enabledVa = (uint)(Constants.OnlineCaveEnabledVa + d);

                byte[] cur = new byte[1];
                if (!ReadExact(hProc, enabledVa, cur)) { error = "lecture enabled echouee"; return false; }
                if (cur[0] == 0) return true;

                if (!WriteExec(hProc, enabledVa, new byte[] { 0 })) { error = "ecriture enabled=0 echouee"; return false; }
                byte[] chk = new byte[1];
                if (!ReadExact(hProc, enabledVa, chk) || chk[0] != 0) { error = "relecture enabled != 0"; return false; }
                return true;
            }
            catch (Exception ex) { error = ex.Message; return false; }
            finally { CloseHandle(hProc); }
        }

        public static bool PatchCoopTickRate60(int pid, string gameDir, out string error)
        {
            error = "";
            var pre = ReadLiveStats(pid, gameDir);
            if (pre.LiveEnhancedLoaded || pre.NetVerPatchedByEnhanced || (pre.NetVerReadOk && !pre.NetVerOk))
            {
                error = "EnhancedSCCT/NetVersion modifie detecte en memoire — patch 60 Hz refuse.";
                return false;
            }

            IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) { error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")"; return false; }

            try
            {
                long baseLong;
                if (!GetVerifiedBase(pid, hProc, out baseLong, out error)) return false;
                long d = baseLong - Constants.PeImageBase;

                uint settersVa = (uint)(Constants.CoopSettersVa + d);
                uint tickImmVa = (uint)(settersVa + Constants.CoopMaxTickRateOffset);
                uint deltaVa = (uint)(Constants.GetNetDeltaTimeVa + d);

                byte[] curSetters = new byte[Constants.CoopSettersOrig.Length];
                if (!ReadExact(hProc, settersVa, curSetters)) { error = "lecture Setters echouee"; return false; }
                bool settersAlready60;
                if (!MatchesSetters(curSetters, out settersAlready60)) { error = "signature Setters inattendue"; return false; }

                byte[] curDelta = new byte[Constants.GetNetDeltaOrig.Length];
                if (!ReadExact(hProc, deltaVa, curDelta)) { error = "lecture GetNetDeltaTime echouee"; return false; }

                byte[] periodDelta = BuildPeriodDelta(Constants.GetNetDeltaOrig);
                bool deltaPatched = curDelta.Take(periodDelta.Length).SequenceEqual(periodDelta);
                if (!deltaPatched && !curDelta.SequenceEqual(Constants.GetNetDeltaOrig))
                { error = "signature GetNetDeltaTime inattendue"; return false; }

                if (!deltaPatched && !WriteExec(hProc, deltaVa, periodDelta))
                { error = "ecriture PeriodDelta echouee"; return false; }
                if (!settersAlready60 && !WriteExec(hProc, tickImmVa, new byte[] { Constants.TargetTickRateByte }))
                { error = "ecriture TickRate=60 echouee"; return false; }

                byte[] chkImm = new byte[1], chkDelta = new byte[periodDelta.Length];
                if (!ReadExact(hProc, tickImmVa, chkImm) || chkImm[0] != Constants.TargetTickRateByte) { error = "relecture TickRate != 60"; return false; }
                if (!ReadExact(hProc, deltaVa, chkDelta) || !chkDelta.SequenceEqual(periodDelta)) { error = "relecture PeriodDelta incoherente"; return false; }
                return true;
            }
            catch (Exception ex) { error = ex.Message; return false; }
            finally { CloseHandle(hProc); }
        }

        public static bool RestoreCoopTickRate35(int pid, string gameDir, out string error)
        {
            error = "";
            var pre = ReadLiveStats(pid, gameDir);
            if (pre.LiveEnhancedLoaded || pre.NetVerPatchedByEnhanced || (pre.NetVerReadOk && !pre.NetVerOk))
            {
                error = "EnhancedSCCT/NetVersion modifie detecte en memoire — restauration 35 Hz refusee.";
                return false;
            }

            IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) { error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")"; return false; }

            try
            {
                long baseLong;
                if (!GetVerifiedBase(pid, hProc, out baseLong, out error)) return false;
                long d = baseLong - Constants.PeImageBase;

                uint settersVa = (uint)(Constants.CoopSettersVa + d);
                uint tickImmVa = (uint)(settersVa + Constants.CoopMaxTickRateOffset);
                uint deltaVa = (uint)(Constants.GetNetDeltaTimeVa + d);

                byte[] curSetters = new byte[Constants.CoopSettersOrig.Length];
                if (!ReadExact(hProc, settersVa, curSetters)) { error = "lecture Setters echouee"; return false; }
                bool settersAlready60;
                if (!MatchesSetters(curSetters, out settersAlready60)) { error = "signature Setters inattendue — restauration annulee"; return false; }

                byte[] curDelta = new byte[Constants.GetNetDeltaOrig.Length];
                if (!ReadExact(hProc, deltaVa, curDelta)) { error = "lecture GetNetDeltaTime echouee"; return false; }

                byte[] periodDelta = BuildPeriodDelta(Constants.GetNetDeltaOrig);
                bool deltaIsPeriod = curDelta.Take(periodDelta.Length).SequenceEqual(periodDelta);
                bool deltaIsOrig = curDelta.SequenceEqual(Constants.GetNetDeltaOrig);
                if (!deltaIsPeriod && !deltaIsOrig) { error = "signature GetNetDeltaTime inattendue — restauration annulee"; return false; }

                if (deltaIsPeriod && !WriteExec(hProc, deltaVa, Constants.GetNetDeltaOrig))
                { error = "ecriture GetNetDeltaOrig echouee"; return false; }
                if (settersAlready60 && !WriteExec(hProc, tickImmVa, new byte[] { Constants.StockTickRateByte }))
                { error = "ecriture TickRate=35 echouee"; return false; }

                byte[] chkImm = new byte[1], chkDelta = new byte[Constants.GetNetDeltaOrig.Length];
                if (!ReadExact(hProc, tickImmVa, chkImm) || chkImm[0] != Constants.StockTickRateByte) { error = "relecture TickRate != 35"; return false; }
                if (!ReadExact(hProc, deltaVa, chkDelta) || !chkDelta.SequenceEqual(Constants.GetNetDeltaOrig)) { error = "relecture GetNetDeltaOrig incoherente"; return false; }
                return true;
            }
            catch (Exception ex) { error = ex.Message; return false; }
            finally { CloseHandle(hProc); }
        }

        static void ScanLoadedModules(int pid, string gameDir, LiveStatsSnapshot s)
        {
            string gameNorm = "";
            if (!string.IsNullOrEmpty(gameDir))
            {
                try { gameNorm = Path.GetFullPath(gameDir).TrimEnd('\\').ToLowerInvariant() + "\\"; }
                catch { }
            }

            try
            {
                using (var p = Process.GetProcessById(pid))
                {
                    foreach (ProcessModule m in p.Modules)
                    {
                        try
                        {
                            string mn = (m.ModuleName ?? "").ToLowerInvariant();
                            string fn = (m.FileName ?? "").ToLowerInvariant();
                            bool inSysDir = fn.Contains(@"\windows\system32\") || fn.Contains(@"\windows\syswow64\");
                            bool inGameDir = !string.IsNullOrEmpty(gameNorm) && fn.StartsWith(gameNorm, StringComparison.OrdinalIgnoreCase);

                            if (mn.Contains("enhancedscct"))
                                s.LiveEnhancedLoaded = true;
                            else if ((mn == "dinput8.dll" || mn == "msacm32.dll" || mn == "xidi.32.dll") && (inGameDir || !inSysDir))
                                s.LiveEnhancedLoaded = true;
                            else if (mn == "avifil32.dll" && (inGameDir || !inSysDir))
                                s.LiveRemasterLoaded = true;
                            else if (mn == "splintercellchaostheory.widescreenfix.asi")
                                s.LiveWsfLoaded = true;
                        }
                        catch { }
                    }
                    s.ModulesScanned = true;
                }
            }
            catch { }
        }

        static string ReadUtf16Z(IntPtr hProc, uint va, int maxChars)
        {
            if (va == 0 || va >= 0x80000000) return "";
            byte[] buf = new byte[maxChars * 2];
            if (!ReadExact(hProc, va, buf)) return "";
            string str = Encoding.Unicode.GetString(buf);
            int z = str.IndexOf('\0');
            return z >= 0 ? str.Substring(0, z) : str;
        }

        public static LiveStatsSnapshot ReadLiveStats(int pid, string gameDir)
        {
            var s = new LiveStatsSnapshot { Pid = pid };
            ScanLoadedModules(pid, gameDir, s);

            IntPtr hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) { s.Error = "OpenProcess echoue (code " + Marshal.GetLastWin32Error() + ")"; return s; }
            try
            {
                long baseLong;
                string err;
                if (!GetVerifiedBase(pid, hProc, out baseLong, out err)) { s.Error = err; return s; }
                long d = baseLong - Constants.PeImageBase;

                byte[] b1 = new byte[1];
                bool okTrace = ReadExact(hProc, (uint)(Constants.TraceCmpVa + d), b1);
                if (okTrace) s.TraceHooked = (b1[0] == 0xE9);

                bool okSound = ReadExact(hProc, (uint)(Constants.SoundWaitVa + d), b1);
                if (okSound) s.SoundWaitHooked = (b1[0] == 0xE9);

                bool okSpeech = ReadExact(hProc, (uint)(Constants.SpeechWaitVa + d), b1);
                if (okSpeech) s.SpeechWaitHooked = (b1[0] == 0xE9);

                if (ReadExact(hProc, (uint)(Constants.OnlineCaveEnabledVa + d), b1)) s.CaveEnabled = (b1[0] == 1);

                bool okTick = ReadExact(hProc, (uint)(Constants.CoopSettersVa + Constants.CoopMaxTickRateOffset + d), b1);
                if (okTick) s.TickHz = b1[0];

                byte[] b4 = new byte[4];
                bool okBind = ReadExact(hProc, (uint)(Constants.LocalBindIpVa + d), b4);
                if (okBind) s.BindIp = new IPAddress(b4).ToString();

                if (ReadExact(hProc, (uint)(Constants.OnlineCaveIpVa + d), b4)) s.CaveIp = new IPAddress(b4).ToString();
                if (ReadExact(hProc, (uint)(Constants.LanPeerVa + d), b4)) s.LanPeerIp = new IPAddress(b4).ToString();

                byte[] pd = BuildPeriodDelta(Constants.GetNetDeltaOrig);
                byte[] dl = new byte[pd.Length];
                if (ReadExact(hProc, (uint)(Constants.GetNetDeltaTimeVa + d), dl))
                    s.DeltaPatched = dl.SequenceEqual(pd);

                // NetVersion check (0x1096426D)
                byte[] nv = new byte[6];
                if (ReadExact(hProc, (uint)(Constants.NetVersionVa + d), nv))
                {
                    s.NetVerReadOk = true;
                    if (nv[0] == 0x8B && nv[1] == 0x0D)
                    {
                        uint ptrVa = BitConverter.ToUInt32(nv, 2);
                        if (ptrVa > 0 && ptrVa < 0x80000000)
                        {
                            uint strVa = ReadU32(hProc, ptrVa);
                            s.NetVerStr = ReadUtf16Z(hProc, strVa, 16);
                            s.NetVerOk = s.NetVerStr.Equals(Constants.ExpectedStockNetVersion, StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    else if (nv[0] == 0xB9 && nv[5] == 0x90)
                    {
                        uint strVa = BitConverter.ToUInt32(nv, 1);
                        s.NetVerStr = ReadUtf16Z(hProc, strVa, 16);
                        s.NetVerPatchedByEnhanced = true;
                        s.NetVerOk = false;
                        s.LiveEnhancedLoaded = true;
                    }
                    else
                    {
                        s.NetVerOk = false;
                        s.NetVerStr = BitConverter.ToString(nv, 0, 2);
                    }
                }

                s.FrameCounter = ReadU32(hProc, (uint)(Constants.FrameCounterVa + d));
                s.WarmupFlag = ReadU32(hProc, (uint)(Constants.WarmupFlagVa + d));
                s.UserChk0 = ReadU32(hProc, (uint)(Constants.UserChecksum0Va + d));
                s.UserChk1 = ReadU32(hProc, (uint)(Constants.UserChecksum1Va + d));
                s.SessionPtr = ReadU32(hProc, (uint)(Constants.SessionPtrVa + d));
                if (s.SessionPtr > 0 && s.SessionPtr < 0x80000000) s.SessionState38 = ReadU32(hProc, s.SessionPtr + 0x38);
                s.SyncEnginePtr = ReadU32(hProc, (uint)(Constants.SyncEnginePtrVa + d));
                if (s.SyncEnginePtr > 0 && s.SyncEnginePtr < 0x80000000)
                {
                    s.Step = ReadU32(hProc, s.SyncEnginePtr + 0x5C);
                    s.Status = ReadU32(hProc, s.SyncEnginePtr + 0x68);
                    s.NegotiatedRate80 = ReadU32(hProc, s.SyncEnginePtr + 0x80);
                    s.MaxRate84 = ReadU32(hProc, s.SyncEnginePtr + 0x84);
                }

                s.Valid = okTrace && okSound && okSpeech && okBind && okTick && s.NetVerReadOk;
                if (!s.Valid) s.Error = "Lectures obligatoires incompletes.";
            }
            catch (Exception ex) { s.Error = ex.Message; }
            finally { CloseHandle(hProc); }
            return s;
        }

        static bool GetVerifiedBase(int pid, IntPtr hProc, out long baseLong, out string error)
        {
            baseLong = 0;
            error = "";
            using (var p = Process.GetProcessById(pid))
            {
                if (p.MainModule == null) { error = "MainModule inaccessible."; return false; }
                string mn = p.MainModule.ModuleName ?? "";
                if (!mn.Equals("splintercell3.exe", StringComparison.OrdinalIgnoreCase))
                { error = "Processus inattendu (PID recycle ?) : " + mn; return false; }
                baseLong = p.MainModule.BaseAddress.ToInt64();
            }
            if (baseLong <= 0 || baseLong > 0xFFFFFFFFL)
            { error = "Adresse de base hors plage PE32 : 0x" + baseLong.ToString("X"); return false; }
            byte[] mz = new byte[2];
            if (!ReadExact(hProc, (uint)baseLong, mz) || mz[0] != (byte)'M' || mz[1] != (byte)'Z')
            { error = "Signature MZ absente a 0x" + baseLong.ToString("X"); return false; }
            return true;
        }

        static uint ReadU32(IntPtr hProc, uint va)
        {
            byte[] buf = new byte[4];
            return ReadExact(hProc, va, buf) ? BitConverter.ToUInt32(buf, 0) : 0;
        }

        static bool ReadExact(IntPtr hProc, uint va, byte[] buf)
        {
            UIntPtr read;
            return ReadProcessMemory(hProc, new IntPtr(unchecked((int)va)), buf, new UIntPtr((uint)buf.Length), out read)
                && read.ToUInt32() == (uint)buf.Length;
        }

        static bool WriteExec(IntPtr hProc, uint va, byte[] data)
        {
            uint oldProt;
            IntPtr addr = new IntPtr(unchecked((int)va));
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
            return WriteProcessMemory(hProc, new IntPtr(unchecked((int)va)), data, new UIntPtr((uint)data.Length), out written)
                && written.ToUInt32() == (uint)data.Length;
        }
    }

    public class MainForm : Form
    {
        TextBox txtGameDir;
        TextBox txtFriendIp;
        TextBox txtFriendCode;
        ComboBox cmbAdapter;
        CheckBox chkInjectUnicast;
        CheckBox chkTick60;
        CheckBox chkLiveLog;
        Button btnBrowse;
        Button btnPrepare;
        Button btnStartSteam;
        Button btnInstallWsf;
        Button btnRestore;
        Button btnTestPeer;
        Button btnLaunchOrAttach;
        Button btnHostCode;
        Button btnJoinCode;
        ListView lvChecks;
        RichTextBox rtbLog;
        Label lblStatus;

        readonly object snapLock = new object();
        readonly object enhancerLock = new object();
        readonly object logFileLock = new object();
        CancellationTokenSource cts = new CancellationTokenSource();

        ClientConfig config = new ClientConfig();
        LocalSnapshot currentSnap = new LocalSnapshot();
        UdpClient parityServer;
        volatile bool serverRunning = true;
        bool initializing = true;
        int busyFlag = 0;
        volatile bool tick60Desired = false;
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
            Text = "SCCT Chaos Theory — Co-op First Try v" + Constants.ClientVersion + " (Clean)";
            Size = new Size(940, 835);
            MinimumSize = new Size(920, 810);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgDark;
            ForeColor = TextLight;
            Font = new Font("Segoe UI", 9.5f);

            BuildUi();

            Load += async (s, e) =>
            {
                try
                {
                    config = ClientConfig.Load();
                    string detected = GameChecker.IsValidGameDir(config.GameDir)
                        ? config.GameDir : GameChecker.AutoDetectGameDir();
                    txtGameDir.Text = detected;
                    txtFriendIp.Text = config.FriendIp;
                    chkInjectUnicast.Checked = config.InjectUnicast;
                    chkTick60.Checked = config.Tick60;
                    tick60Desired = config.Tick60;

                    RefreshAdapters(config.AdapterIp);
                    ResetLiveLogFile(detected);
                    StartParityListener();
                    StartLiveStatsMonitor();

                    Log("SCCT Co-op First Try v" + Constants.ClientVersion + " (Clean) pret.");
                    if (!string.IsNullOrEmpty(detected)) Log("Jeu detecte : " + detected);
                    else Log("Dossier du jeu introuvable : clique sur Parcourir.");
                }
                finally { initializing = false; }
                await RunLocalCheckAsync(false);
            };

            FormClosing += (s, e) =>
            {
                SaveConfigFromUi();
                serverRunning = false;
                liveLogActive = false;
                try { cts.Cancel(); } catch { }
                try { if (parityServer != null) parityServer.Close(); } catch { }
                bool gameAlive = GameChecker.IsProcessRunning("splintercell3");
                DetachEnhancerProcess(!gameAlive);
            };
        }

        LocalSnapshot GetSnap()
        {
            lock (snapLock) return currentSnap;
        }

        void SetSnap(LocalSnapshot s)
        {
            lock (snapLock) currentSnap = s;
        }

        bool TryBeginBusy()
        {
            if (Interlocked.CompareExchange(ref busyFlag, 1, 0) != 0) return false;
            ApplyBusyUi(true);
            return true;
        }

        void EndBusy()
        {
            Interlocked.Exchange(ref busyFlag, 0);
            ApplyBusyUi(false);
        }

        void ApplyBusyUi(bool busy)
        {
            SafeUi(() =>
            {
                bool en = !busy;
                btnPrepare.Enabled = en;
                btnInstallWsf.Enabled = en;
                btnRestore.Enabled = en;
                btnTestPeer.Enabled = en;
                btnLaunchOrAttach.Enabled = en;
                btnHostCode.Enabled = en;
                btnJoinCode.Enabled = en;
            });
        }

        void BuildUi()
        {
            var header = new Panel { Dock = DockStyle.Top, Height = 58, BackColor = PanelDark, Padding = new Padding(16, 10, 16, 8) };
            var lblTitle = new Label
            {
                Text = "SPLINTER CELL: CHAOS THEORY — CO-OP FIRST TRY v" + Constants.ClientVersion + " (CLEAN)",
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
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

            var body = new Panel { Dock = DockStyle.Fill };
            Controls.Add(body);
            Controls.Add(header);

            var lblDir = new Label { Text = "Dossier du jeu :", Location = new Point(14, 14), AutoSize = true, ForeColor = TextMuted };
            txtGameDir = new TextBox { Location = new Point(120, 11), Width = 680, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            btnBrowse = MakeButton("Parcourir...", 810, 10, 100, 25, Color.FromArgb(45, 55, 60));
            btnBrowse.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnBrowse.Click += async (s, e) =>
            {
                using (var fbd = new FolderBrowserDialog { Description = "Selectionne le dossier Splintercell Chaos Theory" })
                {
                    if (fbd.ShowDialog() == DialogResult.OK)
                    {
                        txtGameDir.Text = fbd.SelectedPath;
                        SaveConfigFromUi();
                        await RunLocalCheckAsync(false);
                    }
                }
            };
            body.Controls.AddRange(new Control[] { lblDir, txtGameDir, btnBrowse });

            lvChecks = new ListView
            {
                Location = new Point(14, 44),
                Width = 896,
                Height = 252,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                BackColor = PanelDark,
                ForeColor = TextLight,
                BorderStyle = BorderStyle.FixedSingle,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            lvChecks.Columns.Add("Verification locale (etat propre coop)", 265);
            lvChecks.Columns.Add("Statut", 105);
            lvChecks.Columns.Add("Detail", 502);
            lvChecks.UseCompatibleStateImageBehavior = false;
            body.Controls.Add(lvChecks);

            btnPrepare = MakeButton("1. Preparer / Reparer (Clean)", 14, 306, 230, 36, AccentGreen, Color.FromArgb(12, 20, 14));
            btnPrepare.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            btnPrepare.Click += async (s, e) => await RunLocalCheckAsync(true);

            btnStartSteam = MakeButton("Ouvrir Steam", 252, 306, 115, 36, Color.FromArgb(45, 70, 95));
            btnStartSteam.Click += (s, e) =>
            {
                try { Process.Start("steam://open/main"); Log("Ouverture de Steam (ne clique PAS Jouer dans Steam : utilise le bouton 3 ici)."); }
                catch (Exception ex) { Log("Erreur Steam : " + ex.Message); }
            };

            btnInstallWsf = MakeButton("Fix Focus (Borderless)", 375, 306, 185, 36, Color.FromArgb(55, 80, 95));
            btnInstallWsf.Click += async (s, e) => await InstallWsfAsync();

            var lblCleanNote = new Label
            {
                Text = "Optionnel (des 2 cotes)",
                Location = new Point(568, 316),
                AutoSize = true,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.2f)
            };

            btnRestore = MakeButton("Restaurer backups", 760, 306, 150, 36, Color.FromArgb(85, 50, 50));
            btnRestore.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnRestore.Click += async (s, e) => await RestoreAsync();

            body.Controls.AddRange(new Control[] { btnPrepare, btnStartSteam, btnInstallWsf, lblCleanNote, btnRestore });

            var grpNet = new GroupBox
            {
                Text = " Reseau && Lancement Coop (Radmin / WireGuard / LAN — UDP 9106 / 9100 / 9103 / 9104) ",
                Location = new Point(14, 352),
                Width = 896,
                Height = 176,
                ForeColor = AccentGreen,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            body.Controls.Add(grpNet);

            var lblAd = new Label { Text = "Carte reseau (bind) :", Location = new Point(14, 28), AutoSize = true, ForeColor = TextLight };
            cmbAdapter = new ComboBox { Location = new Point(148, 24), Width = 460, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = PanelDark, ForeColor = TextLight };
            cmbAdapter.SelectedIndexChanged += (s, e) => SaveConfigFromUi();
            var btnRefreshNet = MakeButton("Actualiser", 618, 23, 95, 26, Color.FromArgb(45, 55, 60));
            btnRefreshNet.Click += (s, e) => RefreshAdapters("");

            var lblFriend = new Label { Text = "IP VPN/LAN ami :", Location = new Point(14, 62), AutoSize = true, ForeColor = TextLight };
            txtFriendIp = new TextBox { Location = new Point(148, 59), Width = 165, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            txtFriendIp.Leave += (s, e) => SaveConfigFromUi();

            btnTestPeer = MakeButton("2. Tester parite (ami)", 322, 57, 195, 28, Color.FromArgb(45, 95, 80));
            btnTestPeer.Click += async (s, e) => await TestPeerAsync();

            btnLaunchOrAttach = MakeButton("3. LANCER / ATTACHER LE COOP", 538, 56, 344, 46, AccentGreen, Color.FromArgb(12, 20, 14));
            btnLaunchOrAttach.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
            btnLaunchOrAttach.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnLaunchOrAttach.Click += async (s, e) => await LaunchOrAttachAsync();

            chkInjectUnicast = new CheckBox
            {
                Text = "Forcer decouverte unicast vers IP ami (recommande sur VPN)",
                Location = new Point(14, 93),
                AutoSize = true,
                Checked = true,
                ForeColor = TextLight
            };
            chkInjectUnicast.CheckedChanged += (s, e) => SaveConfigFromUi();

            chkTick60 = new CheckBox
            {
                Text = "Optionnel : debrider Coop 60 Hz (OFF = 35 Hz vanilla stable ; les 2 joueurs doivent matcher)",
                Location = new Point(14, 117),
                AutoSize = true,
                Checked = false,
                ForeColor = WarnAmber
            };
            chkTick60.CheckedChanged += (s, e) =>
            {
                tick60Desired = chkTick60.Checked;
                SetSnap(GetSnap().WithTick60Desired(tick60Desired));
                SaveConfigFromUi();
            };

            var lblFallback = new Label { Text = "Secours Code ami :", Location = new Point(14, 146), AutoSize = true, ForeColor = TextMuted };
            btnHostCode = MakeButton("Host (Code)", 148, 142, 110, 25, Color.FromArgb(50, 62, 70));
            btnHostCode.Click += async (s, e) => await LaunchOnlineModeAsync(true);
            txtFriendCode = new TextBox { Location = new Point(268, 144), Width = 85, CharacterCasing = CharacterCasing.Upper, MaxLength = 5, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            btnJoinCode = MakeButton("Join Code", 362, 142, 95, 25, Color.FromArgb(50, 62, 70));
            btnJoinCode.Click += async (s, e) => await LaunchOnlineModeAsync(false);

            chkLiveLog = new CheckBox
            {
                Text = "Log stats live (System\\scct_live_stats.log)",
                Location = new Point(538, 145),
                AutoSize = true,
                Checked = true,
                ForeColor = TextMuted
            };
            chkLiveLog.CheckedChanged += (s, e) => { liveLogActive = chkLiveLog.Checked; };

            grpNet.Controls.AddRange(new Control[] {
                lblAd, cmbAdapter, btnRefreshNet,
                lblFriend, txtFriendIp, btnTestPeer, btnLaunchOrAttach,
                chkInjectUnicast, chkTick60,
                lblFallback, btnHostCode, txtFriendCode, btnJoinCode, chkLiveLog
            });

            rtbLog = new RichTextBox
            {
                Location = new Point(14, 538),
                Width = 896,
                Height = 182,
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
            var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(w, h), FlatStyle = FlatStyle.Flat, BackColor = bg, ForeColor = fg ?? TextLight, Cursor = Cursors.Hand };
            b.FlatAppearance.BorderSize = 0;
            return b;
        }

        void SaveConfigFromUi()
        {
            try
            {
                if (initializing || !CanTouchUi()) return;
                config.GameDir = txtGameDir.Text.Trim();
                var sel = cmbAdapter.SelectedItem as AdapterChoice;
                config.AdapterIp = sel != null ? sel.Ip : "";
                config.FriendIp = txtFriendIp.Text.Trim();
                config.InjectUnicast = chkInjectUnicast.Checked;
                config.Tick60 = chkTick60.Checked;
                config.Save();
            }
            catch { }
        }

        bool CanTouchUi() { return !IsDisposed && !Disposing && IsHandleCreated; }

        void SafeUi(Action act)
        {
            if (!CanTouchUi()) return;
            try { if (InvokeRequired) BeginInvoke(act); else act(); }
            catch { }
        }

        void Log(string msg)
        {
            SafeUi(() =>
            {
                if (rtbLog == null || rtbLog.IsDisposed) return;
                rtbLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg + Environment.NewLine);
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

        void RefreshAdapters(string preferredIp)
        {
            var prev = cmbAdapter.SelectedItem as AdapterChoice;
            string wantIp = !string.IsNullOrEmpty(preferredIp) ? preferredIp : (prev != null ? prev.Ip : "");
            var adapters = GameChecker.ListNetworkAdapters();
            cmbAdapter.Items.Clear();
            int selIdx = 0;
            for (int i = 0; i < adapters.Count; i++)
            {
                cmbAdapter.Items.Add(adapters[i]);
                if (!string.IsNullOrEmpty(wantIp) && adapters[i].Ip == wantIp) selIdx = i;
            }
            if (cmbAdapter.Items.Count > 0)
            {
                cmbAdapter.SelectedIndex = selIdx;
                Log("Carte reseau : " + adapters[selIdx].ToString());
            }
        }

        void ResetLiveLogFile(string gameDir)
        {
            try
            {
                if (string.IsNullOrEmpty(gameDir)) return;
                string path = Path.Combine(gameDir, "System", "scct_live_stats.log");
                lock (logFileLock)
                    File.WriteAllText(path, "=== SCCT First Try v" + Constants.ClientVersion + " session " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " ===" + Environment.NewLine, Encoding.UTF8);
            }
            catch { }
        }

        void AppendLiveLog(string line)
        {
            Log(line);
            try
            {
                var snap = GetSnap();
                string gameDir = snap != null ? snap.GameDir : "";
                if (!string.IsNullOrEmpty(gameDir))
                {
                    string path = Path.Combine(gameDir, "System", "scct_live_stats.log");
                    lock (logFileLock)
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
                    var lastByIp = new Dictionary<string, DateTime>(StringComparer.Ordinal);
                    DateTime lastGlobal = DateTime.MinValue;
                    while (serverRunning && !cts.IsCancellationRequested)
                    {
                        try
                        {
                            byte[] buf = parityServer.Receive(ref ep);
                            string req = Encoding.UTF8.GetString(buf);
                            if (req.StartsWith("SCCT_PARITY_PING"))
                            {
                                DateTime now = DateTime.UtcNow;
                                string srcKey = ep.Address.ToString();
                                if ((now - lastGlobal).TotalMilliseconds < 150) continue;
                                DateTime prevIp;
                                if (lastByIp.TryGetValue(srcKey, out prevIp) && (now - prevIp).TotalMilliseconds < 500) continue;
                                if (lastByIp.Count > 64) lastByIp.Clear();
                                lastGlobal = now;
                                lastByIp[srcKey] = now;

                                var fresh = GetSnap().CloneWithFreshLive(tick60Desired);
                                string resp = "SCCT_PARITY_PONG\n" + fresh.Serialize();
                                byte[] rb = Encoding.UTF8.GetBytes(resp);
                                parityServer.Send(rb, rb.Length, ep);
                                string tag = fresh.GameRunning
                                    ? ("live hooks=" + fresh.LiveHooksCount + "/3, " + fresh.LiveTickHz + "Hz, enh=" + (fresh.LiveEnhancedLoaded ? "1" : "0"))
                                    : "jeu ferme";
                                Log("Parite repondue a " + ep.Address + " (" + tag + ")");
                            }
                        }
                        catch { if (!serverRunning) break; }
                    }
                });
                Log("Ecoute parite UDP " + Constants.ParityPort + " active.");
            }
            catch (Exception ex) { Log("Avertissement UDP " + Constants.ParityPort + " : " + ex.Message); }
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
                var seenDumps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                while (serverRunning && !cts.IsCancellationRequested)
                {
                    if (cts.Token.WaitHandle.WaitOne(1000)) break;
                    if (!liveLogActive) continue;

                    string gd = "";
                    try
                    {
                        var snap = GetSnap();
                        gd = snap != null ? snap.GameDir : "";
                        if (!string.IsNullOrEmpty(gd))
                        {
                            string sysDir = Path.Combine(gd, "System");
                            if (Directory.Exists(sysDir))
                            {
                                foreach (var f in Directory.GetFiles(sysDir, "scct_desync_dump*.txt"))
                                {
                                    if (seenDumps.Add(f))
                                        AppendLiveLog("[DESYNC DUMP DETECTE] " + f);
                                }
                            }
                        }
                    }
                    catch { }

                    var procs = Process.GetProcessesByName("splintercell3");
                    if (procs.Length == 0)
                    {
                        if (lastPid != 0)
                        {
                            AppendLiveLog("[LIVE] Jeu ferme (ancien PID=" + lastPid + ").");
                            lastPid = 0; lastSig = ""; lastFc = 0;
                        }
                        continue;
                    }
                    int pid = procs[0].Id;
                    foreach (var p in procs) { try { p.Dispose(); } catch { } }

                    var st = MemoryPatcher.ReadLiveStats(pid, gd);
                    if (!st.Valid && !st.LiveEnhancedLoaded && !st.NetVerPatchedByEnhanced) continue;

                    DateTime now = DateTime.UtcNow;
                    double dt = (now - lastFcTime).TotalSeconds;
                    double fps = (pid == lastPid && dt > 0.2 && st.FrameCounter >= lastFc)
                        ? ((st.FrameCounter - lastFc) / dt) : 0.0;
                    lastFc = st.FrameCounter;
                    lastFcTime = now;
                    lastPid = pid;

                    string sig = st.StateSignature();
                    tickCount++;
                    if (sig != lastSig || (st.SyncEnginePtr != 0 && (tickCount % 3 == 0)) || (tickCount % 15 == 0))
                    {
                        AppendLiveLog((sig != lastSig ? "[LIVE CHG] " : "[LIVE] ") + st.ToShortLine(fps));
                        lastSig = sig;
                    }
                }
            });
        }

        async Task InstallWsfAsync()
        {
            if (!TryBeginBusy()) return;
            string gameDir = txtGameDir.Text.Trim();
            string err = "";
            bool ok = false;
            try
            {
                ok = await Task.Run(() => WidescreenFixHelper.InstallMinimalBorderless(gameDir, null, Log, out err));
                if (!ok) Log("[ERR] " + err);
            }
            catch (Exception ex)
            {
                err = ex.Message;
                Log("Erreur Fix Focus : " + ex.Message);
            }
            finally { EndBusy(); }
            await RunLocalCheckAsync(false);
            if (ok)
                SetStatus("Fix Focus (Borderless) installe — pense a l'installer aussi chez ton ami !", AccentGreen);
            else
                SetStatus("Echec Fix Focus : " + err, BadRed);
        }

        async Task RunLocalCheckAsync(bool repair)
        {
            if (!TryBeginBusy()) return;

            string gameDir = txtGameDir.Text.Trim();
            SafeUi(() => lvChecks.Items.Clear());

            try
            {
                await Task.Run(() =>
                {
                    if (!GameChecker.IsValidGameDir(gameDir))
                    {
                        gameDir = GameChecker.AutoDetectGameDir();
                        if (!string.IsNullOrEmpty(gameDir)) SafeUi(() => txtGameDir.Text = gameDir);
                    }

                    if (!GameChecker.IsValidGameDir(gameDir))
                    {
                        AddCheckRow("Dossier Chaos Theory", "ERREUR", "Introuvable — clique sur Parcourir.", BadRed);
                        SetStatus("Dossier du jeu manquant.", BadRed);
                        return;
                    }

                    string sys = Path.Combine(gameDir, "System");
                    string enhBackupSys = Path.Combine(gameDir, "_EnhancedSCCT_backup", "System");
                    string remBackupSys = Path.Combine(gameDir, "_Remaster_backup", "System");
                    string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);

                    if (repair)
                    {
                        if (GameChecker.IsProcessRunning("splintercell3"))
                        {
                            Log("Ferme splintercell3.exe avant de preparer / reparer !");
                            SetStatus("Ferme le jeu avant de reparer.", BadRed);
                            return;
                        }

                        int orphans = GameChecker.KillOrphanEnhancers();
                        if (orphans > 0) Log("Nettoyage : " + orphans + " enhancer(s) orphelin(s) ferme(s).");

                        // 1. Telechargement atomique + timeout + SHA-256 epingle de scct_coop_enhancer-1.3.0.exe
                        bool needDl = !File.Exists(enhExe)
                            || new FileInfo(enhExe).Length != Constants.EnhancerExpectedSize
                            || !GameChecker.FullSha256File(enhExe).Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase);

                        if (needDl)
                        {
                            string tmp = enhExe + ".tmp";
                            try
                            {
                                Log("Telechargement de " + Constants.EnhancerFileName + "...");
                                GameChecker.DownloadFileWithTimeout(Constants.EnhancerDownloadUrl, tmp, 45000);
                                string dlHash = GameChecker.FullSha256File(tmp);
                                if (!dlHash.Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase))
                                    throw new Exception("SHA-256 invalide : " + dlHash);
                                GameChecker.SafeReplaceFile(tmp, enhExe);
                                Log("scct_coop_enhancer-1.3.0.exe telecharge et verifie (SHA-256 OK).");
                            }
                            finally
                            {
                                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                            }
                        }

                        // 2. Quarantaine recursive d'EnhancedSCCT + restes audio (preserve WidescreenFix)
                        Directory.CreateDirectory(enhBackupSys);
                        bool scanInc;
                        var conflicts = GameChecker.FindEnhancedConflictRelPaths(sys, out scanInc);
                        bool quarantineOk = true;
                        foreach (var rel in conflicts.Concat(Constants.EnhancedAudioItems))
                        {
                            string mErr;
                            if (!GameChecker.MoveRelToBackup(sys, enhBackupSys, rel, Log, out mErr))
                                quarantineOk = false;
                        }
                        if (!quarantineOk) Log("[ATTENTION] Certains fichiers conflictuels n'ont pas pu etre deplaces (verrouilles ?).");

                        // 3. Desactivation propre de Remaster 2.1.0 (AVIFIL32.dll + Localization)
                        Directory.CreateDirectory(remBackupSys);
                        foreach (var name in Constants.RemasterItems)
                        {
                            string mErr;
                            GameChecker.MoveRelToBackup(sys, remBackupSys, name, Log, out mErr);
                        }

                        // 4. Restauration du flag PE stock (LAA=OFF)
                        string exePath = Path.Combine(sys, "splintercell3.exe");
                        string bakPath = Path.Combine(sys, "splintercell3.exe.bak");
                        string bakPreLaa = Path.Combine(sys, "splintercell3.exe.bak.prelaa.bak");
                        string exePreLaa = Path.Combine(sys, "splintercell3.exe.prelaa.bak");
                        string oldBakDir = Path.Combine(gameDir, "_old_scct_backups");
                        if (File.Exists(bakPreLaa))
                        {
                            Directory.CreateDirectory(oldBakDir);
                            File.Copy(bakPreLaa, bakPath, true);
                            string mErr;
                            GameChecker.MoveRelToBackup(sys, oldBakDir, "splintercell3.exe.bak.prelaa.bak", Log, out mErr);
                            Log("splintercell3.exe.bak stock restaure depuis .bak.prelaa.bak.");
                        }
                        if (File.Exists(exePreLaa))
                        {
                            Directory.CreateDirectory(oldBakDir);
                            string mErr;
                            GameChecker.MoveRelToBackup(sys, oldBakDir, "splintercell3.exe.prelaa.bak", Log, out mErr);
                        }
                        if (!File.Exists(exePath) && File.Exists(bakPath))
                        {
                            File.Copy(bakPath, exePath, false);
                            Log("splintercell3.exe absent — restaure depuis splintercell3.exe.bak.");
                        }
                        string m1, m2;
                        if (PeHelper.IsLargeAddressAware(bakPath) && PeHelper.ClearLargeAddressAware(bakPath, out m1)) Log("(.bak) " + m1);
                        if (PeHelper.IsLargeAddressAware(exePath) && PeHelper.ClearLargeAddressAware(exePath, out m2)) Log("(.exe) " + m2);

                        // 5. Patch scct_enhanced_coop v1.3.0 si besoin
                        var pre = GameChecker.CollectSnapshot(gameDir, false);
                        if (pre.ModVersion != Constants.EnhancerVersion || pre.CoopMapCount < 11)
                        {
                            Log("Installation du patch scct_coop_enhancer v" + Constants.EnhancerVersion + "...");
                            int rc = RunProcessCapture(enhExe, "--cli --game-dir \"" + gameDir + "\"", gameDir, 120000);
                            Log("Patch termine (code " + rc + ").");
                            if (rc != 0) Log("[ATTENTION] Le patch --cli a retourne le code " + rc + ".");
                        }

                        // 6. Regles pare-feu Windows (jeu, enhancer, client)
                        var fw = GameChecker.CollectSnapshot(gameDir, true);
                        if ((!fw.FirewallGameOk && File.Exists(exePath)) || !fw.FirewallEnhancerOk || !fw.FirewallSelfOk)
                        {
                            Log("Configuration du pare-feu Windows...");
                            if (FirewallHelper.IsAdmin())
                            {
                                bool o1 = File.Exists(exePath) && FirewallHelper.AddAllowRules(exePath, "SCCT FirstTry - Game");
                                bool o2 = FirewallHelper.AddAllowRules(enhExe, "SCCT FirstTry - Enhancer");
                                bool o3 = FirewallHelper.AddAllowRules(Application.ExecutablePath, "SCCT FirstTry - Parity");
                                Log((o1 && o2 && o3) ? "Regles pare-feu ajoutees." : "Echec partiel pare-feu.");
                            }
                            else
                            {
                                var psi = new ProcessStartInfo(Application.ExecutablePath, "--fix-firewall \"" + gameDir + "\"") { Verb = "runas", UseShellExecute = true };
                                using (var p = Process.Start(psi))
                                {
                                    if (p != null && p.WaitForExit(30000) && p.ExitCode == 0) Log("Regles pare-feu appliquees via UAC.");
                                    else Log("UAC refuse ou echoue.");
                                }
                            }
                        }
                    }

                    var snap = GameChecker.CollectSnapshot(gameDir, true);
                    snap.Tick60Desired = tick60Desired;
                    SetSnap(snap);

                    AddCheckRow("Dossier du jeu", snap.GameFound ? "OK" : "ERREUR", snap.GameDir, snap.GameFound ? AccentGreen : BadRed);
                    AddCheckRow("Enhancer v" + Constants.EnhancerVersion,
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "OK" : "ERREUR",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "Officiel v1.3.0 (SHA-256 OK)" : "Absent/invalide — clique 1. Preparer",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? AccentGreen : BadRed);
                    AddCheckRow("Patch coop + cartes solo",
                        (snap.ModVersion == Constants.EnhancerVersion && snap.CoopMapCount >= 11) ? "OK" : "ERREUR",
                        "v" + snap.ModVersion + " | " + snap.CoopMapCount + " cartes *_COOP.scl (SHA " + snap.MapsHash + ")",
                        (snap.ModVersion == Constants.EnhancerVersion && snap.CoopMapCount >= 11) ? AccentGreen : BadRed);
                    AddCheckRow("EnhancedSCCT / ASI conflits",
                        (!snap.EnhancedActive && !snap.EnhancedScanIncomplete) ? "PROPRE" : "CONFLIT",
                        (!snap.EnhancedActive && !snap.EnhancedScanIncomplete)
                            ? "Aucune trace (scan recursif OK)"
                            : (snap.EnhancedScanIncomplete ? "Scan incomplet ! " : "") + snap.ConflictDetails,
                        (!snap.EnhancedActive && !snap.EnhancedScanIncomplete) ? AccentGreen : BadRed);
                    AddCheckRow("Remaster (AVIFIL32.dll)",
                        !snap.RemasterActive ? "PROPRE" : "CONFLIT",
                        !snap.RemasterActive ? "Desactive (0 hook Tick/FPU/textes)" : "ACTIF (cause desync/textes) — clique 1. Preparer",
                        !snap.RemasterActive ? AccentGreen : BadRed);
                    AddCheckRow("Audio (DARE d'origine)",
                        !snap.AudioLeftoversActive ? "PROPRE" : "A NETTOYER",
                        (!snap.AudioLeftoversActive ? "Propre" : "dsound/alsoft presents — clique 1. Preparer") + " | Langue=" + (string.IsNullOrEmpty(snap.AudioLanguage) ? "?" : snap.AudioLanguage),
                        !snap.AudioLeftoversActive ? AccentGreen : WarnAmber);
                    AddCheckRow("Executable PE stock",
                        (!snap.ExeLaaEnabled && !string.IsNullOrEmpty(snap.ExeHash) && !string.IsNullOrEmpty(snap.ExeBakHash)) ? "PROPRE" : "A REPARER",
                        "exe=" + (string.IsNullOrEmpty(snap.ExeHash) ? "?" : snap.ExeHash) + " | bak=" + (string.IsNullOrEmpty(snap.ExeBakHash) ? "?" : snap.ExeBakHash) + (snap.ExeLaaEnabled ? " | LAA=ON" : " | stock"),
                        (!snap.ExeLaaEnabled && !string.IsNullOrEmpty(snap.ExeHash) && !string.IsNullOrEmpty(snap.ExeBakHash)) ? AccentGreen : WarnAmber);
                    AddCheckRow("Anti-Crash Focus (WidescreenFix)",
                        snap.WidescreenFixInstalled ? (snap.WidescreenFixBorderless ? "OK (Borderless)" : "PARTIEL") : "OPTIONNEL",
                        snap.WidescreenFixInstalled
                            ? ("3 fichiers OK (SHA " + snap.WidescreenFixHash + (snap.WidescreenFixBorderless ? ", borderless)" : ", ini non borderless)"))
                            : "Clique 'Fix Focus (Borderless)' si crash Alt-Tab",
                        snap.WidescreenFixInstalled ? (snap.WidescreenFixBorderless ? AccentGreen : WarnAmber) : TextMuted);
                    AddCheckRow("Pare-feu Windows (3/3)",
                        (snap.FirewallGameOk && snap.FirewallEnhancerOk && snap.FirewallSelfOk) ? "OK" : "A REPARER",
                        "jeu=" + (snap.FirewallGameOk ? "OK" : "KO") + " | enhancer=" + (snap.FirewallEnhancerOk ? "OK" : "KO") + " | parite9106=" + (snap.FirewallSelfOk ? "OK" : "KO"),
                        (snap.FirewallGameOk && snap.FirewallEnhancerOk && snap.FirewallSelfOk) ? AccentGreen : BadRed);
                    AddCheckRow("Steam ouvert",
                        snap.SteamRunning ? "OK" : "OUVRIR",
                        snap.SteamRunning ? "Steam est ouvert (lance le jeu via le bouton 3 ici)" : "Clique 'Ouvrir Steam' AVANT le bouton 3",
                        snap.SteamRunning ? AccentGreen : WarnAmber);

                    if (snap.AllLocalOk)
                    {
                        SetStatus("Installation 100% CLEAN — teste la parite (2) puis lance ici (3) !", AccentGreen);
                        Log("Verification locale : 100% PROPRE.");
                    }
                    else
                    {
                        SetStatus("Clique sur '1. Preparer / Reparer (Clean)' pour tout aligner.", WarnAmber);
                    }
                });
            }
            catch (Exception ex)
            {
                Log("Erreur verification : " + ex.Message);
                SetStatus("Erreur : " + ex.Message, BadRed);
            }
            finally { EndBusy(); }
        }

        async Task TestPeerAsync()
        {
            if (!TryBeginBusy()) return;
            SaveConfigFromUi();
            string ipStr = txtFriendIp.Text.Trim();
            IPAddress ip;
            if (!IPAddress.TryParse(ipStr, out ip))
            {
                Log("Entre d'abord l'IP VPN/LAN de ton ami (ex: 26.x.x.x sur Radmin).");
                SetStatus("IP ami manquante ou invalide.", WarnAmber);
                EndBusy();
                return;
            }

            string gameDir = txtGameDir.Text.Trim();
            Log("Test de parite vers " + ipStr + " (UDP " + Constants.ParityPort + ")...");

            try
            {
                await Task.Run(() =>
                {
                    var local = GameChecker.CollectSnapshot(gameDir, true);
                    local.Tick60Desired = tick60Desired;
                    SetSnap(local);

                    try
                    {
                        using (var pinger = new Ping())
                        {
                            var pr = pinger.Send(ip, 2000);
                            Log(pr.Status == IPStatus.Success
                                ? ("  [PING] ICMP OK en " + pr.RoundtripTime + " ms")
                                : ("  [PING] Pas de reponse ICMP (" + pr.Status + ")."));
                        }
                    }
                    catch { }

                    try
                    {
                        using (var cli = new UdpClient())
                        {
                            cli.Client.ReceiveTimeout = 3000;
                            byte[] req = Encoding.UTF8.GetBytes("SCCT_PARITY_PING");
                            var sw = Stopwatch.StartNew();
                            cli.Send(req, req.Length, new IPEndPoint(ip, Constants.ParityPort));

                            byte[] resp = null;
                            var rem = new IPEndPoint(IPAddress.Any, 0);
                            while (sw.ElapsedMilliseconds < 3200)
                            {
                                byte[] pkt = cli.Receive(ref rem);
                                if (rem.Address.Equals(ip) && rem.Port == Constants.ParityPort)
                                {
                                    resp = pkt;
                                    break;
                                }
                            }
                            sw.Stop();
                            if (resp == null) { Log("  [PARITE] Aucune reponse valide depuis " + ipStr + "."); return; }

                            string text = Encoding.UTF8.GetString(resp);
                            if (!text.StartsWith("SCCT_PARITY_PONG")) { Log("  [PARITE] Reponse inattendue."); return; }

                            var r = LocalSnapshot.ParseMap(text);
                            List<string> diffs, infos;
                            ParityEvaluator.Evaluate(local, r, out diffs, out infos);

                            foreach (var info in infos) Log("  [INFO] " + info);

                            string rHost = Get(r, "host");
                            string rVer = Get(r, "client_ver");
                            bool rRunning = (Get(r, "game_running") == "1");
                            if (diffs.Count == 0)
                            {
                                string liveTag = (local.GameRunning && rRunning) ? " + LIVE HOOKS & NETVER OK" : "";
                                Log("  [PARITE 100% OK] " + rHost + " (v" + rVer + ") en " + sw.ElapsedMilliseconds + " ms" + liveTag + " !");
                                SetStatus("PARITE 100% OK avec " + rHost + " (" + sw.ElapsedMilliseconds + " ms)" + liveTag, AccentGreen);
                            }
                            else
                            {
                                Log("  [ECARTS DETECTES] avec " + rHost + " :");
                                foreach (var d in diffs) Log("    - " + d);
                                SetStatus("PARITE KO : " + diffs.Count + " ecart(s) — voir journal.", BadRed);
                            }
                        }
                    }
                    catch (SocketException)
                    {
                        Log("  [PARITE] Aucune reponse sur UDP " + Constants.ParityPort + ". Verifie que ton ami a ouvert SCCTFirstTry.exe et est sur le meme VPN.");
                        SetStatus("Ami injoignable sur UDP " + Constants.ParityPort + ".", WarnAmber);
                    }
                    catch (Exception ex) { Log("  [PARITE] Erreur : " + ex.Message); }
                });
            }
            catch (Exception ex)
            {
                Log("Erreur test parite : " + ex.Message);
                SetStatus("Erreur : " + ex.Message, BadRed);
            }
            finally { EndBusy(); }
        }

        async Task LaunchOrAttachAsync()
        {
            if (!TryBeginBusy()) return;
            SaveConfigFromUi();

            string gameDir = txtGameDir.Text.Trim();
            string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe))
            {
                Log("Clique d'abord sur '1. Preparer / Reparer (Clean)'.");
                SetStatus("Lance d'abord l'etape 1 (Preparer / Reparer).", WarnAmber);
                EndBusy();
                return;
            }
            if (!GameChecker.IsProcessRunning("steam"))
            {
                Log("Steam n'est pas ouvert ! Clique 'Ouvrir Steam' d'abord (sinon exit code 53).");
                SetStatus("Ouvre Steam avant de lancer le coop.", BadRed);
                EndBusy();
                return;
            }

            var sel = cmbAdapter.SelectedItem as AdapterChoice;
            string bindIpStr = sel != null ? sel.Ip : "";
            IPAddress bindIp = null;
            IPAddress.TryParse(bindIpStr, out bindIp);

            string friendIpStr = txtFriendIp.Text.Trim();
            IPAddress friendIp = null;
            bool injectUnicast = chkInjectUnicast.Checked && IPAddress.TryParse(friendIpStr, out friendIp);
            if (injectUnicast && bindIp != null && !GameChecker.SameVpnFamily(bindIp, friendIp))
            {
                Log("[ATTENTION] IP ami (" + friendIpStr + ") != reseau de ta carte (" + bindIpStr + ") -> injection unicast ignoree !");
                injectUnicast = false;
                friendIp = null;
            }
            bool tick60 = chkTick60.Checked;

            try
            {
                await Task.Run(() =>
                {
                    var initialProcs = Process.GetProcessesByName("splintercell3");
                    int initialCount = initialProcs.Length;
                    int existingPid = initialCount > 0 ? initialProcs[0].Id : 0;
                    foreach (var p in initialProcs) { try { p.Dispose(); } catch { } }

                    if (initialCount > 1)
                    {
                        Log("Plusieurs instances de splintercell3.exe detectees (" + initialCount + ") ! Ferme-les toutes avant de relancer.");
                        SetStatus("Double instance detectee — ferme le jeu.", BadRed);
                        return;
                    }

                    bool alreadyRunning = (initialCount == 1);
                    if (!alreadyRunning)
                    {
                        int orphans = GameChecker.KillOrphanEnhancers();
                        if (orphans > 0) Log("Nettoyage : " + orphans + " enhancer(s) orphelin(s) ferme(s).");

                        string args = "--lan --resync --game-dir \"" + gameDir + "\"";
                        if (!string.IsNullOrEmpty(bindIpStr)) args += " --bind-ip " + bindIpStr;
                        Log("Lancement propre : " + Constants.EnhancerFileName + " " + args);
                        SetStatus("Lancement du jeu via scct_coop_enhancer...", AccentGreen);
                        StartEnhancerBackground(enhExe, args, gameDir);
                    }
                    else
                    {
                        var preExisting = MemoryPatcher.ReadLiveStats(existingPid, gameDir);
                        if (preExisting.LiveEnhancedLoaded || preExisting.NetVerPatchedByEnhanced || (preExisting.NetVerReadOk && !preExisting.NetVerOk))
                        {
                            Log("[BLOQUE] EnhancedSCCT ou NetVersion modifie detecte en memoire (nv=" + preExisting.NetVerStr + ") ! Ferme splintercell3.exe, clique 1. Preparer, puis 3. Lancer.");
                            SetStatus("BLOQUE : EnhancedSCCT en memoire — ferme et relance via 1 + 3 !", BadRed);
                            return;
                        }
                        if (preExisting.LiveRemasterLoaded)
                        {
                            Log("[BLOQUE] Remaster AVIFIL32.dll charge en memoire ! Ferme splintercell3.exe, clique 1. Preparer, puis 3. Lancer.");
                            SetStatus("BLOQUE : Remaster en memoire — ferme et relance via 1 + 3 !", BadRed);
                            return;
                        }
                        Log("splintercell3.exe est deja ouvert (propre) -> mode ATTACHEMENT automatique.");
                        SetStatus("Attachement de scct_coop_enhancer au jeu ouvert...", WarnAmber);
                    }

                    // Attendre un PID stable (2.5 s)
                    int stablePid = 0, stableTicks = 0;
                    for (int i = 0; i < 60 && serverRunning && !cts.IsCancellationRequested; i++)
                    {
                        var procs = Process.GetProcessesByName("splintercell3");
                        int count = procs.Length;
                        int pid = count > 0 ? procs[0].Id : 0;
                        foreach (var pr in procs) { try { pr.Dispose(); } catch { } }

                        if (count > 1)
                        {
                            Log("Plusieurs instances de splintercell3.exe ouvertes — operation annulee.");
                            SetStatus("Double instance detectee — ferme le jeu.", BadRed);
                            DetachEnhancerProcess(true);
                            return;
                        }
                        if (count == 1)
                        {
                            if (pid == stablePid) stableTicks++;
                            else { stablePid = pid; stableTicks = 1; }
                            if (stableTicks >= 5) break;
                        }
                        else { stablePid = 0; stableTicks = 0; }
                        if (cts.Token.WaitHandle.WaitOne(500)) break;
                    }

                    if (stablePid == 0)
                    {
                        Log("Timeout : splintercell3.exe n'a pas demarre.");
                        SetStatus("Echec lancement (voir journal).", BadRed);
                        DetachEnhancerProcess(true);
                        return;
                    }

                    // Si l'enhancer parent vient de lancer le jeu, attendre jusqu'a 8 s que les hooks apparaissent avant de conclure
                    var pre = MemoryPatcher.ReadLiveStats(stablePid, gameDir);
                    if (!alreadyRunning && !pre.AllHooksOk)
                    {
                        for (int w = 0; w < 16 && serverRunning && !cts.IsCancellationRequested; w++)
                        {
                            if (pre.LiveEnhancedLoaded || pre.NetVerPatchedByEnhanced || (pre.NetVerReadOk && !pre.NetVerOk) || pre.LiveRemasterLoaded)
                                break;
                            if (pre.AllHooksOk) break;
                            if (cts.Token.WaitHandle.WaitOne(500)) return;
                            pre = MemoryPatcher.ReadLiveStats(stablePid, gameDir);
                        }
                    }

                    if (pre.LiveEnhancedLoaded || pre.NetVerPatchedByEnhanced || (pre.NetVerReadOk && !pre.NetVerOk))
                    {
                        Log("[BLOQUE] EnhancedSCCT detecte apres demarrage (nv=" + pre.NetVerStr + ") ! Ferme splintercell3.exe et clique 1. Preparer.");
                        SetStatus("BLOQUE : EnhancedSCCT charge — clique 1. Preparer !", BadRed);
                        return;
                    }
                    if (pre.LiveRemasterLoaded)
                    {
                        Log("[BLOQUE] Remaster AVIFIL32.dll charge apres demarrage ! Ferme splintercell3.exe et clique 1. Preparer.");
                        SetStatus("BLOQUE : Remaster charge — clique 1. Preparer !", BadRed);
                        return;
                    }

                    if (!pre.AllHooksOk)
                    {
                        if (!alreadyRunning && IsOwnEnhancerAlive())
                        {
                            Log("[ATTENTION] L'enhancer parent tourne encore mais hooks=" + pre.HooksCount + "/3 — on ne le tue pas pour eviter un double hook.");
                        }
                        else
                        {
                            string attachArgs = "--lan --attach --pid " + stablePid + " --resync --game-dir \"" + gameDir + "\"";
                            if (!string.IsNullOrEmpty(bindIpStr)) attachArgs += " --bind-ip " + bindIpStr;
                            Log("Attachement hooks sur PID " + stablePid + " : " + attachArgs);
                            StartEnhancerBackground(enhExe, attachArgs, gameDir);
                            if (cts.Token.WaitHandle.WaitOne(2200)) return;
                            if (alreadyRunning)
                                Log("Rappel : si tu es deja dans le menu Coop, reviens au Menu Principal puis rentre dans Coop -> Enhanced Coop.");
                        }
                    }

                    string uniErr = "", tickErr = "";
                    bool uniOk = false;
                    bool tickOk = false;
                    for (int attempt = 0; attempt < 4 && serverRunning && !cts.IsCancellationRequested; attempt++)
                    {
                        if (cts.Token.WaitHandle.WaitOne(attempt == 0 ? 400 : 600)) return;

                        if (!uniOk)
                        {
                            if (injectUnicast) uniOk = MemoryPatcher.InjectDirectPeer(stablePid, friendIp, out uniErr);
                            else uniOk = MemoryPatcher.ClearDirectPeer(stablePid, out uniErr);
                        }
                        if (!tickOk)
                        {
                            if (tick60) tickOk = MemoryPatcher.PatchCoopTickRate60(stablePid, gameDir, out tickErr);
                            else tickOk = MemoryPatcher.RestoreCoopTickRate35(stablePid, gameDir, out tickErr);
                        }
                        if (uniOk && tickOk) break;
                    }

                    if (cts.Token.WaitHandle.WaitOne(1200)) return;
                    var post = MemoryPatcher.ReadLiveStats(stablePid, gameDir);
                    if (!uniOk) Log((injectUnicast ? "Injection unicast" : "ClearDirectPeer") + " echoue : " + uniErr);
                    if (!tickOk) Log((tick60 ? "Patch 60 Hz" : "Restore 35 Hz") + " echoue : " + tickErr);

                    AppendLiveLog("[VERIF LIVE] " + post.ToShortLine(0));
                    bool allGood = post.Valid
                        && post.AllHooksOk
                        && post.ModulesScanned
                        && post.NetVerReadOk
                        && post.NetVerOk
                        && !post.LiveEnhancedLoaded
                        && !post.LiveRemasterLoaded
                        && (injectUnicast ? post.CaveEnabled : !post.CaveEnabled)
                        && (tick60 ? (post.TickHz == 60 && post.DeltaPatched) : (post.TickHz == 35 && !post.DeltaPatched));

                    if (allGood)
                    {
                        string mode = tick60 ? "60 Hz (PeriodDelta)" : "35 Hz vanilla";
                        SetStatus("PRET LIVE (PID " + stablePid + " | hooks 3/3 OK | nv=" + post.NetVerStr + " | " + mode + ") — Coop -> Enhanced Coop !", AccentGreen);
                    }
                    else
                    {
                        SetStatus("Attention : verification live incomplete (" + post.HooksCount + "/3 hooks, nv=" + post.NetVerStr + ") — voir journal.", BadRed);
                    }
                });
            }
            catch (Exception ex)
            {
                Log("Erreur lancement/attachement : " + ex.Message);
                SetStatus("Erreur : " + ex.Message, BadRed);
            }
            finally { EndBusy(); }
        }

        async Task LaunchOnlineModeAsync(bool isHost)
        {
            if (!TryBeginBusy()) return;
            try
            {
                string gameDir = txtGameDir.Text.Trim();
                string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
                if (!File.Exists(enhExe)) { Log("Clique d'abord sur '1. Preparer / Reparer'."); return; }
                if (GameChecker.IsProcessRunning("splintercell3") || IsAnyEnhancerRunning())
                { Log("Ferme d'abord le jeu et l'enhancer en cours avant le mode Code ami."); return; }

                string args;
                if (isHost) args = "--host --resync --game-dir \"" + gameDir + "\"";
                else
                {
                    string code = txtFriendCode.Text.Trim().ToUpperInvariant();
                    if (code.Length != 5) { Log("Entre un code ami de 5 lettres."); return; }
                    args = "--join " + code + " --resync --game-dir \"" + gameDir + "\"";
                }
                Log("Mode secours Code ami : " + args);
                await Task.Run(() =>
                {
                    StartEnhancerBackground(enhExe, args, gameDir);
                    cts.Token.WaitHandle.WaitOne(1500);
                });
            }
            catch (Exception ex) { Log("Erreur Code ami : " + ex.Message); }
            finally { EndBusy(); }
        }

        async Task RestoreAsync()
        {
            if (!TryBeginBusy()) return;
            string gameDir = txtGameDir.Text.Trim();
            if (!GameChecker.IsValidGameDir(gameDir)) { EndBusy(); return; }
            if (GameChecker.IsProcessRunning("splintercell3") || IsAnyEnhancerRunning())
            {
                Log("Ferme le jeu et tout enhancer (orphelin inclus) avant de restaurer !");
                EndBusy();
                return;
            }

            var confirm = MessageBox.Show(
                "Desinstaller scct_enhanced_coop v1.3.0 (--restore) et restaurer _EnhancedSCCT_backup / _Remaster_backup (WidescreenFix preserve) ?",
                "Restaurer les backups", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes) { EndBusy(); return; }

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
                        if (rc != 0)
                        {
                            SetStatus("Echec --restore (code " + rc + ") — restauration des backups interrompue.", BadRed);
                            Log("[ERR] Restauration arretee pour eviter d'ecraser un etat incoherent.");
                            return;
                        }
                    }
                    string sys = Path.Combine(gameDir, "System");
                    bool ok1 = RestoreFolder(Path.Combine(gameDir, "_EnhancedSCCT_backup", "System"), sys, "");
                    bool ok2 = RestoreFolder(Path.Combine(gameDir, "_Remaster_backup", "System"), sys, "");
                    if (ok1 && ok2) SetStatus("Restauration terminee.", AccentGreen);
                    else SetStatus("Restauration incomplete — voir journal.", WarnAmber);
                });
            }
            catch (Exception ex) { Log("Erreur restauration : " + ex.Message); }
            finally { EndBusy(); }
            await RunLocalCheckAsync(false);
        }

        bool RestoreFolder(string srcDir, string dstDir, string relPrefix)
        {
            if (!Directory.Exists(srcDir)) return true;
            try { if (GameChecker.IsReparsePoint(srcDir)) { Log("[ERR] Jonction/reparse point ignore : " + srcDir); return false; } }
            catch (Exception ex) { Log("[ERR] Attributs inaccessibles " + srcDir + " : " + ex.Message); return false; }
            if (Directory.Exists(dstDir))
            {
                try { if (GameChecker.IsReparsePoint(dstDir)) { Log("[ERR] Destination reparse point refusee : " + dstDir); return false; } }
                catch (Exception ex) { Log("[ERR] Attributs destination inaccessibles " + dstDir + " : " + ex.Message); return false; }
            }
            bool allOk = true;
            try { Directory.CreateDirectory(dstDir); }
            catch (Exception ex) { Log("[ERR] Creation dossier echouee " + dstDir + " : " + ex.Message); return false; }

            string[] files = new string[0];
            try { files = Directory.GetFiles(srcDir); }
            catch (Exception ex) { Log("[ERR] Lecture dossier echouee " + srcDir + " : " + ex.Message); allOk = false; }

            foreach (var f in files)
            {
                string name = Path.GetFileName(f);
                string rel = string.IsNullOrEmpty(relPrefix) ? name : Path.Combine(relPrefix, name);
                if (GameChecker.IsProtectedSystemRelPath(rel))
                {
                    Log("Ignore (fichier protege WidescreenFix) : " + rel);
                    continue;
                }
                try
                {
                    if (GameChecker.IsReparsePoint(f))
                    {
                        allOk = false;
                        Log("[ERR] Fichier reparse point ignore : " + rel);
                        continue;
                    }
                    string dst = Path.Combine(dstDir, name);
                    if (File.Exists(dst))
                    {
                        string tmp = dst + ".restore_tmp";
                        File.Copy(f, tmp, true);
                        GameChecker.SafeReplaceFile(tmp, dst);
                        File.Delete(f);
                    }
                    else
                    {
                        File.Move(f, dst);
                    }
                    Log("Restaure : " + rel);
                }
                catch (Exception ex)
                {
                    allOk = false;
                    Log("[ERR] Restauration echouee pour " + rel + " : " + ex.Message);
                }
            }

            string[] dirs = new string[0];
            try { dirs = Directory.GetDirectories(srcDir); }
            catch (Exception ex) { Log("[ERR] Enumeration sous-dossiers echouee " + srcDir + " : " + ex.Message); allOk = false; }

            foreach (var d in dirs)
            {
                string name = Path.GetFileName(d);
                string rel = string.IsNullOrEmpty(relPrefix) ? name : Path.Combine(relPrefix, name);
                if (!RestoreFolder(d, Path.Combine(dstDir, name), rel)) allOk = false;
                try
                {
                    if (Directory.GetFiles(d).Length == 0 && Directory.GetDirectories(d).Length == 0)
                        Directory.Delete(d);
                }
                catch { }
            }
            return allOk;
        }

        string Get(Dictionary<string, string> d, string k)
        {
            string v;
            return d.TryGetValue(k, out v) ? v : "";
        }

        bool IsOwnEnhancerAlive()
        {
            lock (enhancerLock)
            {
                try { return runningEnhancerProc != null && !runningEnhancerProc.HasExited; }
                catch { return false; }
            }
        }

        bool IsAnyEnhancerRunning()
        {
            if (IsOwnEnhancerAlive()) return true;
            return GameChecker.IsAnyEnhancerProcessRunning();
        }

        void DetachEnhancerProcess(bool killProcess)
        {
            lock (enhancerLock)
            {
                try
                {
                    if (runningEnhancerProc != null)
                    {
                        runningEnhancerProc.OutputDataReceived -= OnEnhancerOut;
                        runningEnhancerProc.ErrorDataReceived -= OnEnhancerErr;
                        runningEnhancerProc.Exited -= OnEnhancerExit;
                        if (killProcess)
                        {
                            try
                            {
                                if (!runningEnhancerProc.HasExited)
                                {
                                    runningEnhancerProc.Kill();
                                    try { runningEnhancerProc.WaitForExit(3000); } catch { }
                                }
                            }
                            catch { }
                        }
                        runningEnhancerProc.Dispose();
                        runningEnhancerProc = null;
                    }
                }
                catch { }
            }
        }

        void OnEnhancerOut(object s, DataReceivedEventArgs e) { if (!string.IsNullOrEmpty(e.Data)) Log("[ENH] " + e.Data); }
        void OnEnhancerErr(object s, DataReceivedEventArgs e) { if (!string.IsNullOrEmpty(e.Data)) Log("[ERR] " + e.Data); }
        void OnEnhancerExit(object s, EventArgs e) { Log("Processus enhancer termine."); }

        void StartEnhancerBackground(string enhExe, string args, string workDir)
        {
            if (!serverRunning || cts.IsCancellationRequested) return;
            DetachEnhancerProcess(true);
            var psi = new ProcessStartInfo(enhExe, args)
            {
                WorkingDirectory = workDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += OnEnhancerOut;
            proc.ErrorDataReceived += OnEnhancerErr;
            proc.Exited += OnEnhancerExit;
            proc.Start();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
            lock (enhancerLock) runningEnhancerProc = proc;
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
                if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return -2; }
                return p.ExitCode;
            }
        }
    }
}
