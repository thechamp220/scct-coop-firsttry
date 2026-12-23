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
        public const string ClientVersion = "3.0.0";
        public const string EnhancerVersion = "1.3.0";
        public const string EnhancerFileName = "scct_coop_enhancer-1.3.0.exe";
        public const string EnhancerDownloadUrl = "https://github.com/sholtrop/scct_enhanced_coop/releases/download/1.3.0/scct_coop_enhancer-1.3.0.exe";
        public const long EnhancerExpectedSize = 8872960L;
        public const string EnhancerExpectedSha256 = "33b2a6357a69d569b8bc3889b86cd6497670a50131bb219113d8dfdadfe0c091";
        public const string ConfigFileName = "SCCTFirstTry.cfg";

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
        public const uint LocalBindIpVa = 0x113303A4;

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

        public static readonly string[] EnhancedPrimaryItems = { "dinput8.dll", "plugins", "Enhanced" };
        public static readonly string[] EnhancedAudioItems = { "dsound.dll", "dsoal-aldrv.dll", "alsoft.ini" };
        public static readonly string[] RemasterItems = { "AVIFIL32.dll", "AVIFIL32.dll.disabled", "Remaster.ini", "Remaster.ini.bak", "Remaster.log", "Localization" };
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

        public string StateSignature()
        {
            return HooksCount + "|" + BindIp + "|" + CaveEnabled + "|" + CaveIp
                + "|" + TickHz + "|" + DeltaPatched + "|" + WarmupFlag
                + "|" + (SessionPtr != 0) + "|" + SessionState38
                + "|" + (SyncEnginePtr != 0) + "|" + Status + "|" + NegotiatedRate80 + "|" + MaxRate84;
        }

        public string ToShortLine(double fps)
        {
            return "PID=" + Pid
                + " hooks=" + HooksCount + "/3"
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
        public bool AudioLeftoversActive = false;
        public bool RemasterActive = false;
        public int CoopMapCount = 0;
        public string MapsHash = "";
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
        public int LiveHooksCount = 0;
        public bool LiveAllHooksOk = false;
        public string LiveBindIp = "";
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
                    && !AudioLeftoversActive
                    && !RemasterActive
                    && !ExeLaaEnabled
                    && CoopMapCount >= 11
                    && SteamRunning
                    && FirewallGameOk
                    && FirewallEnhancerOk
                    && FirewallSelfOk;
            }
        }

        public LocalSnapshot CloneWithFreshLive(bool tick60Desired)
        {
            var c = (LocalSnapshot)MemberwiseClone();
            c.Tick60Desired = tick60Desired;
            c.SteamRunning = GameChecker.IsProcessRunning("steam");
            c.GameRunning = false;
            c.LiveHooksCount = 0;
            c.LiveAllHooksOk = false;
            c.LiveBindIp = "";
            c.LiveCaveEnabled = false;
            c.LiveTickHz = 0;
            c.LiveDeltaPatched = false;

            var procs = Process.GetProcessesByName("splintercell3");
            if (procs.Length > 0)
            {
                c.GameRunning = true;
                var ls = MemoryPatcher.ReadLiveStats(procs[0].Id);
                if (ls.Valid)
                {
                    c.LiveHooksCount = ls.HooksCount;
                    c.LiveAllHooksOk = ls.AllHooksOk;
                    c.LiveBindIp = ls.BindIp;
                    c.LiveCaveEnabled = ls.CaveEnabled;
                    c.LiveTickHz = ls.TickHz;
                    c.LiveDeltaPatched = ls.DeltaPatched;
                }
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
            sb.Append("enhanced_active=").Append(EnhancedActive ? "1" : "0").Append('\n');
            sb.Append("audio_leftovers=").Append(AudioLeftoversActive ? "1" : "0").Append('\n');
            sb.Append("remaster_on=").Append(RemasterActive ? "1" : "0").Append('\n');
            sb.Append("coop_maps=").Append(CoopMapCount).Append('\n');
            sb.Append("maps_hash=").Append(Esc(MapsHash)).Append('\n');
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
                sb.Append("live_hooks=").Append(LiveHooksCount).Append('\n');
                sb.Append("live_hook=").Append(LiveAllHooksOk ? "1" : "0").Append('\n');
                sb.Append("live_bind=").Append(Esc(LiveBindIp)).Append('\n');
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
            sb.AppendLine("RemasterActive=" + RemasterActive);
            sb.AppendLine("CoopMapCount=" + CoopMapCount + " MapsHash=" + MapsHash);
            sb.AppendLine("ExeBakHash=" + ExeBakHash);
            sb.AppendLine("EchelonHash=" + EchelonHash);
            sb.AppendLine("EngineHash=" + EngineHash);
            sb.AppendLine("ExeLaaEnabled=" + ExeLaaEnabled);
            sb.AppendLine("AudioLanguage=" + AudioLanguage);
            sb.AppendLine("SteamRunning=" + SteamRunning);
            sb.AppendLine("GameRunning=" + GameRunning);
            sb.AppendLine("FirewallGameOk=" + FirewallGameOk);
            sb.AppendLine("FirewallEnhancerOk=" + FirewallEnhancerOk);
            sb.AppendLine("FirewallSelfOk=" + FirewallSelfOk);
            sb.AppendLine("AllLocalOk=" + AllLocalOk);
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
                File.WriteAllBytes(exePath, bytes);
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
            if (!File.Exists(exePath)) return false;
            RunNetsh("advfirewall firewall delete rule name=\"" + ruleName + " (TCP)\"");
            RunNetsh("advfirewall firewall delete rule name=\"" + ruleName + " (UDP)\"");
            int rc1 = RunNetsh("advfirewall firewall add rule name=\"" + ruleName + " (TCP)\" dir=in action=allow program=\"" + exePath + "\" enable=yes protocol=TCP profile=any");
            int rc2 = RunNetsh("advfirewall firewall add rule name=\"" + ruleName + " (UDP)\" dir=in action=allow program=\"" + exePath + "\" enable=yes protocol=UDP profile=any");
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

            s.EnhancedActive = Constants.EnhancedPrimaryItems.Any(i =>
                File.Exists(Path.Combine(sys, i)) || Directory.Exists(Path.Combine(sys, i)));
            s.AudioLeftoversActive = Constants.EnhancedAudioItems.Any(i =>
                File.Exists(Path.Combine(sys, i)));
            s.RemasterActive = File.Exists(Path.Combine(sys, "AVIFIL32.dll"));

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
            s.ExeBakHash = ShortSha256File(File.Exists(exeBak) ? exeBak : gameExe);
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

            return s.CloneWithFreshLive(s.Tick60Desired);
        }

        public static string FullSha256File(string path)
        {
            if (!File.Exists(path)) return "";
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
            // Radmin (26.0.0.0/8), Hamachi (25.0.0.0/8), Tailscale (100.64.0.0/10)
            if (a[0] == 26 && b[0] == 26) return true;
            if (a[0] == 25 && b[0] == 25) return true;
            if (a[0] == 100 && b[0] == 100) return true;
            // LAN / WireGuard / ZeroTier : meme /16 ou /24
            if (a[0] == b[0] && a[1] == b[1]) return true;
            return false;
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

                uint enabledVa = (uint)(Constants.OnlineCaveEnabledVa + d);
                uint ipVa = (uint)(Constants.OnlineCaveIpVa + d);
                uint portVa = (uint)(Constants.OnlineCavePortVa + d);
                uint gamePortVa = (uint)(Constants.JoinGamePortVa + d);
                uint lanPeerVa = (uint)(Constants.LanPeerVa + d);

                byte[] ipBytes = peerIp.GetAddressBytes();
                byte[] discoBe = { (byte)(Constants.DiscoveryPort >> 8), (byte)(Constants.DiscoveryPort & 0xFF) };
                byte[] gameLe = BitConverter.GetBytes((uint)Constants.GamePort);

                if (!WriteExec(hProc, ipVa, ipBytes)) { error = "ecriture peer ip"; return false; }
                if (!WriteExec(hProc, portVa, discoBe)) { error = "ecriture disco port"; return false; }
                if (!WriteExec(hProc, gamePortVa, gameLe)) { error = "ecriture game port"; return false; }
                WriteData(hProc, lanPeerVa, ipBytes);
                if (!WriteExec(hProc, enabledVa, new byte[] { 1 })) { error = "ecriture enabled=1"; return false; }

                byte[] chkEn = new byte[1], chkIp = new byte[4];
                if (!ReadExact(hProc, enabledVa, chkEn) || chkEn[0] != 1) { error = "relecture enabled != 1"; return false; }
                if (!ReadExact(hProc, ipVa, chkIp) || !chkIp.SequenceEqual(ipBytes)) { error = "relecture peer ip incoherente"; return false; }
                return true;
            }
            catch (Exception ex) { error = ex.Message; return false; }
            finally { CloseHandle(hProc); }
        }

        public static bool PatchCoopTickRate60(int pid, out string error)
        {
            error = "";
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

        public static LiveStatsSnapshot ReadLiveStats(int pid)
        {
            var s = new LiveStatsSnapshot { Pid = pid };
            IntPtr hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid);
            if (hProc == IntPtr.Zero) return s;
            try
            {
                long baseLong;
                string err;
                if (!GetVerifiedBase(pid, hProc, out baseLong, out err)) return s;
                long d = baseLong - Constants.PeImageBase;

                byte[] b1 = new byte[1];
                if (ReadExact(hProc, (uint)(Constants.TraceCmpVa + d), b1)) s.TraceHooked = (b1[0] == 0xE9);
                if (ReadExact(hProc, (uint)(Constants.SoundWaitVa + d), b1)) s.SoundWaitHooked = (b1[0] == 0xE9);
                if (ReadExact(hProc, (uint)(Constants.SpeechWaitVa + d), b1)) s.SpeechWaitHooked = (b1[0] == 0xE9);
                if (ReadExact(hProc, (uint)(Constants.OnlineCaveEnabledVa + d), b1)) s.CaveEnabled = (b1[0] == 1);
                if (ReadExact(hProc, (uint)(Constants.CoopSettersVa + Constants.CoopMaxTickRateOffset + d), b1)) s.TickHz = b1[0];

                byte[] b4 = new byte[4];
                if (ReadExact(hProc, (uint)(Constants.LocalBindIpVa + d), b4)) s.BindIp = new IPAddress(b4).ToString();
                if (ReadExact(hProc, (uint)(Constants.OnlineCaveIpVa + d), b4)) s.CaveIp = new IPAddress(b4).ToString();
                if (ReadExact(hProc, (uint)(Constants.LanPeerVa + d), b4)) s.LanPeerIp = new IPAddress(b4).ToString();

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
                    s.NegotiatedRate80 = ReadU32(hProc, s.SyncEnginePtr + 0x80);
                    s.MaxRate84 = ReadU32(hProc, s.SyncEnginePtr + 0x84);
                }
                s.Valid = true;
            }
            catch { }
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
                baseLong = p.MainModule.BaseAddress.ToInt64();
            }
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
        CheckBox chkInjectUnicast;
        CheckBox chkTick60;
        CheckBox chkLiveLog;
        Button btnBrowse;
        Button btnPrepare;
        Button btnStartSteam;
        Button btnRestore;
        Button btnTestPeer;
        Button btnLaunchOrAttach;
        Button btnHostCode;
        Button btnJoinCode;
        ListView lvChecks;
        RichTextBox rtbLog;
        Label lblStatus;

        ClientConfig config = new ClientConfig();
        LocalSnapshot currentSnap = new LocalSnapshot();
        UdpClient parityServer;
        volatile bool serverRunning = true;
        volatile bool isBusy = false;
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
            Size = new Size(940, 795);
            MinimumSize = new Size(920, 770);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgDark;
            ForeColor = TextLight;
            Font = new Font("Segoe UI", 9.5f);

            BuildUi();

            Load += async (s, e) =>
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
                await RunLocalCheckAsync(false);
            };

            FormClosing += (s, e) =>
            {
                SaveConfigFromUi();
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
                Height = 232,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                BackColor = PanelDark,
                ForeColor = TextLight,
                BorderStyle = BorderStyle.FixedSingle,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            lvChecks.Columns.Add("Verification locale (etat propre coop)", 265);
            lvChecks.Columns.Add("Statut", 95);
            lvChecks.Columns.Add("Detail", 512);
            lvChecks.UseCompatibleStateImageBehavior = false;
            body.Controls.Add(lvChecks);

            btnPrepare = MakeButton("1. Preparer / Reparer (Clean)", 14, 286, 235, 36, AccentGreen, Color.FromArgb(12, 20, 14));
            btnPrepare.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            btnPrepare.Click += async (s, e) => await RunLocalCheckAsync(true);

            btnStartSteam = MakeButton("Ouvrir Steam", 260, 286, 120, 36, Color.FromArgb(45, 70, 95));
            btnStartSteam.Click += (s, e) =>
            {
                try { Process.Start("steam://open/main"); Log("Ouverture de Steam (ne clique PAS Jouer dans Steam : utilise le bouton 3 ici)."); }
                catch (Exception ex) { Log("Erreur Steam : " + ex.Message); }
            };

            var lblCleanNote = new Label
            {
                Text = "Desactive EnhancedSCCT + Remaster + LAA pour garantir 100% de parite",
                Location = new Point(390, 296),
                AutoSize = true,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.5f)
            };

            btnRestore = MakeButton("Restaurer backups", 760, 286, 150, 36, Color.FromArgb(85, 50, 50));
            btnRestore.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnRestore.Click += async (s, e) => await RestoreAsync();

            body.Controls.AddRange(new Control[] { btnPrepare, btnStartSteam, lblCleanNote, btnRestore });

            var grpNet = new GroupBox
            {
                Text = " Reseau && Lancement Coop (Radmin / WireGuard / LAN — UDP 9106 / 9100 / 9103 / 9104) ",
                Location = new Point(14, 332),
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
                currentSnap.Tick60Desired = tick60Desired;
                SaveConfigFromUi();
            };

            var lblFallback = new Label { Text = "Secours Code ami :", Location = new Point(14, 146), AutoSize = true, ForeColor = TextMuted };
            btnHostCode = MakeButton("Host (Code)", 148, 142, 110, 25, Color.FromArgb(50, 62, 70));
            btnHostCode.Click += (s, e) => LaunchOnlineMode(true);
            txtFriendCode = new TextBox { Location = new Point(268, 144), Width = 85, CharacterCasing = CharacterCasing.Upper, MaxLength = 5, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            btnJoinCode = MakeButton("Join Code", 362, 142, 95, 25, Color.FromArgb(50, 62, 70));
            btnJoinCode.Click += (s, e) => LaunchOnlineMode(false);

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
                Location = new Point(14, 518),
                Width = 896,
                Height = 162,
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
                if (!CanTouchUi()) return;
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

        void SetBusy(bool busy)
        {
            isBusy = busy;
            SafeUi(() =>
            {
                bool en = !busy;
                btnPrepare.Enabled = en;
                btnRestore.Enabled = en;
                btnTestPeer.Enabled = en;
                btnLaunchOrAttach.Enabled = en;
                btnHostCode.Enabled = en;
                btnJoinCode.Enabled = en;
            });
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
                File.WriteAllText(path, "=== SCCT First Try v" + Constants.ClientVersion + " session " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " ===" + Environment.NewLine, Encoding.UTF8);
            }
            catch { }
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
                                // Toujours rafraichir l'etat live (jeu ouvert, hooks, tick, bind) avant de repondre !
                                var fresh = currentSnap.CloneWithFreshLive(tick60Desired);
                                string resp = "SCCT_PARITY_PONG\n" + fresh.Serialize();
                                byte[] rb = Encoding.UTF8.GetBytes(resp);
                                parityServer.Send(rb, rb.Length, ep);
                                Log("Parite repondue a " + ep.Address + (fresh.GameRunning ? (" (live hooks=" + fresh.LiveHooksCount + "/3, " + fresh.LiveTickHz + "Hz)") : " (jeu ferme)"));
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

                while (serverRunning)
                {
                    Thread.Sleep(1000);
                    if (!liveLogActive) continue;

                    // Detecter tout nouveau dump de desync ecrit par scct_coop_enhancer
                    try
                    {
                        string gd = currentSnap != null ? currentSnap.GameDir : "";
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
                    if (sig != lastSig || (st.SyncEnginePtr != 0 && (tickCount % 3 == 0)) || (tickCount % 15 == 0))
                    {
                        AppendLiveLog((sig != lastSig ? "[LIVE CHG] " : "[LIVE] ") + st.ToShortLine(fps));
                        lastSig = sig;
                    }
                }
            });
        }

        async Task RunLocalCheckAsync(bool repair)
        {
            if (isBusy) return;
            SetBusy(true);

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

                        // 1. Telechargement atomique + SHA-256 epingle de scct_coop_enhancer-1.3.0.exe
                        bool needDl = !File.Exists(enhExe)
                            || new FileInfo(enhExe).Length != Constants.EnhancerExpectedSize
                            || !GameChecker.FullSha256File(enhExe).Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase);

                        if (needDl)
                        {
                            string tmp = enhExe + ".tmp";
                            Log("Telechargement de " + Constants.EnhancerFileName + "...");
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
                                throw new Exception("SHA-256 invalide : " + dlHash);
                            }
                            if (File.Exists(enhExe)) File.Delete(enhExe);
                            File.Move(tmp, enhExe);
                            Log("scct_coop_enhancer-1.3.0.exe telecharge et verifie (SHA-256 OK).");
                        }

                        // 2. Desactivation propre d'EnhancedSCCT + restes audio
                        Directory.CreateDirectory(enhBackupSys);
                        foreach (var name in Constants.EnhancedPrimaryItems.Concat(Constants.EnhancedAudioItems))
                            MoveToBackup(sys, enhBackupSys, name);

                        // 3. Desactivation propre de Remaster 2.1.0 (AVIFIL32.dll + Localization) — incompatible parite coop
                        Directory.CreateDirectory(remBackupSys);
                        foreach (var name in Constants.RemasterItems)
                            MoveToBackup(sys, remBackupSys, name);

                        // 4. Restauration du flag PE stock (LAA=OFF) si modifie par une ancienne version
                        string exePath = Path.Combine(sys, "splintercell3.exe");
                        string bakPath = Path.Combine(sys, "splintercell3.exe.bak");
                        string bakPreLaa = Path.Combine(sys, "splintercell3.exe.bak.prelaa.bak");
                        string exePreLaa = Path.Combine(sys, "splintercell3.exe.prelaa.bak");
                        string oldBakDir = Path.Combine(gameDir, "_old_scct_backups");
                        if (File.Exists(bakPreLaa))
                        {
                            Directory.CreateDirectory(oldBakDir);
                            File.Copy(bakPreLaa, bakPath, true);
                            MoveToBackup(sys, oldBakDir, "splintercell3.exe.bak.prelaa.bak");
                            Log("splintercell3.exe.bak stock restaure depuis .bak.prelaa.bak.");
                        }
                        if (File.Exists(exePreLaa))
                        {
                            Directory.CreateDirectory(oldBakDir);
                            MoveToBackup(sys, oldBakDir, "splintercell3.exe.prelaa.bak");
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
                        }

                        // 6. Regles pare-feu Windows (jeu, enhancer, client)
                        var fw = GameChecker.CollectSnapshot(gameDir, true);
                        if (!fw.FirewallGameOk || !fw.FirewallEnhancerOk || !fw.FirewallSelfOk)
                        {
                            Log("Configuration du pare-feu Windows...");
                            if (FirewallHelper.IsAdmin())
                            {
                                bool o1 = FirewallHelper.AddAllowRules(exePath, "SCCT FirstTry - Game");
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
                    currentSnap = snap;

                    AddCheckRow("Dossier du jeu", snap.GameFound ? "OK" : "ERREUR", snap.GameDir, snap.GameFound ? AccentGreen : BadRed);
                    AddCheckRow("Enhancer v" + Constants.EnhancerVersion,
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "OK" : "ERREUR",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "Officiel v1.3.0 (SHA-256 OK)" : "Absent/invalide — clique 1. Preparer",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? AccentGreen : BadRed);
                    AddCheckRow("Patch coop + 12 cartes",
                        (snap.ModVersion == Constants.EnhancerVersion && snap.CoopMapCount >= 11) ? "OK" : "ERREUR",
                        "v" + snap.ModVersion + " | " + snap.CoopMapCount + " cartes *_COOP.scl (SHA " + snap.MapsHash + ")",
                        (snap.ModVersion == Constants.EnhancerVersion && snap.CoopMapCount >= 11) ? AccentGreen : BadRed);
                    AddCheckRow("EnhancedSCCT",
                        !snap.EnhancedActive ? "PROPRE" : "CONFLIT",
                        !snap.EnhancedActive ? "Desactive (_EnhancedSCCT_backup)" : "ACTIF — clique 1. Preparer",
                        !snap.EnhancedActive ? AccentGreen : BadRed);
                    AddCheckRow("Remaster (AVIFIL32.dll)",
                        !snap.RemasterActive ? "PROPRE" : "CONFLIT",
                        !snap.RemasterActive ? "Desactive (0 hook Tick/FPU/textes)" : "ACTIF (cause desync/textes) — clique 1. Preparer",
                        !snap.RemasterActive ? AccentGreen : BadRed);
                    AddCheckRow("Audio (DARE d'origine)",
                        !snap.AudioLeftoversActive ? "PROPRE" : "A NETTOYER",
                        (!snap.AudioLeftoversActive ? "Propre" : "dsound/alsoft presents — clique 1. Preparer") + " | Langue Settings.ini=" + (string.IsNullOrEmpty(snap.AudioLanguage) ? "?" : snap.AudioLanguage),
                        !snap.AudioLeftoversActive ? AccentGreen : WarnAmber);
                    AddCheckRow("Executable PE stock",
                        !snap.ExeLaaEnabled ? "PROPRE" : "MODIFIE",
                        !snap.ExeLaaEnabled ? "Stock 0x010E (bak=" + snap.ExeBakHash + ")" : "Flag LAA actif — clique 1. Preparer pour aligner stock",
                        !snap.ExeLaaEnabled ? AccentGreen : WarnAmber);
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
            finally { SetBusy(false); }
        }

        async Task TestPeerAsync()
        {
            if (isBusy) return;
            SaveConfigFromUi();
            string ipStr = txtFriendIp.Text.Trim();
            IPAddress ip;
            if (!IPAddress.TryParse(ipStr, out ip))
            {
                Log("Entre d'abord l'IP VPN/LAN de ton ami (ex: 26.x.x.x sur Radmin).");
                SetStatus("IP ami manquante ou invalide.", WarnAmber);
                return;
            }

            SetBusy(true);
            string gameDir = txtGameDir.Text.Trim();
            Log("Test de parite vers " + ipStr + " (UDP " + Constants.ParityPort + ")...");

            try
            {
                await Task.Run(() =>
                {
                    currentSnap = GameChecker.CollectSnapshot(gameDir, true).CloneWithFreshLive(tick60Desired);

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
                            var rem = new IPEndPoint(IPAddress.Any, 0);
                            byte[] resp = cli.Receive(ref rem);
                            sw.Stop();

                            string text = Encoding.UTF8.GetString(resp);
                            if (!text.StartsWith("SCCT_PARITY_PONG")) { Log("  [PARITE] Reponse inattendue."); return; }

                            var r = LocalSnapshot.ParseMap(text);
                            var l = currentSnap;
                            var diffs = new List<string>();

                            if (Get(r, "mod_ver") != l.ModVersion) diffs.Add("Mod different (toi=v" + l.ModVersion + " / ami=v" + Get(r, "mod_ver") + ")");
                            if (Get(r, "enhanced_active") == "1") diffs.Add("EnhancedSCCT ACTIF chez l'ami !");
                            if (Get(r, "remaster_on") == "1" || l.RemasterActive) diffs.Add("Remaster AVIFIL32 actif (toi=" + (l.RemasterActive ? "ON" : "OFF") + ", ami=" + (Get(r, "remaster_on") == "1" ? "ON" : "OFF") + ") — desactiver des 2 cotes !");
                            if (Get(r, "enhancer_ok") != "1") diffs.Add("scct_coop_enhancer-1.3.0.exe absent/invalide chez l'ami");
                            if (Get(r, "maps_hash") != l.MapsHash) diffs.Add("Cartes *_COOP.scl differentes");
                            if (Get(r, "exe_bak_hash") != l.ExeBakHash) diffs.Add("splintercell3.exe.bak different (cliquez 1. Preparer tous les deux)");
                            if (Get(r, "echelon_hash") != l.EchelonHash) diffs.Add("Echelon.u different !");
                            if (Get(r, "engine_hash") != l.EngineHash) diffs.Add("Engine.u different !");
                            if (Get(r, "laa") != (l.ExeLaaEnabled ? "1" : "0")) diffs.Add("Flag LAA different (toi=" + (l.ExeLaaEnabled ? "ON" : "OFF") + ", ami=" + (Get(r, "laa") == "1" ? "ON" : "OFF") + ") — cliquez 1. Preparer");
                            if (Get(r, "steam") != "1") diffs.Add("Steam ferme chez l'ami");
                            if (Get(r, "fw_game") != "1") diffs.Add("Pare-feu jeu KO chez l'ami");
                            if (Get(r, "fw_enh") != "1") diffs.Add("Pare-feu enhancer KO chez l'ami");
                            string rTick60 = Get(r, "tick60");
                            if (rTick60 != (l.Tick60Desired ? "1" : "0"))
                                diffs.Add("Option 60 Hz differente (toi=" + (l.Tick60Desired ? "60Hz" : "35Hz") + ", ami=" + (rTick60 == "1" ? "60Hz" : "35Hz") + ")");

                            // Verification live si les 2 jeux tournent
                            if (l.GameRunning && Get(r, "game_running") == "1")
                            {
                                string rHook = Get(r, "live_hook");
                                if (!l.LiveAllHooksOk) diffs.Add("Tes hooks enhancer sont INACTIFS (" + l.LiveHooksCount + "/3) — clique bouton 3 !");
                                if (rHook != "1") diffs.Add("Hooks enhancer INACTIFS chez l'ami (" + Get(r, "live_hooks") + "/3) — il doit cliquer bouton 3 !");
                                int rTick = 0; int.TryParse(Get(r, "live_tick"), out rTick);
                                if (l.LiveTickHz != 0 && rTick != 0 && l.LiveTickHz != rTick)
                                    diffs.Add("TickHz LIVE different (toi=" + l.LiveTickHz + "Hz, ami=" + rTick + "Hz)");
                                if (!string.IsNullOrEmpty(Get(r, "live_delta")) && Get(r, "live_delta") != (l.LiveDeltaPatched ? "1" : "0"))
                                    diffs.Add("PeriodDelta LIVE different !");
                            }

                            string rLang = Get(r, "audio_lang");
                            if (!string.IsNullOrEmpty(rLang) && !string.IsNullOrEmpty(l.AudioLanguage) && !rLang.Equals(l.AudioLanguage, StringComparison.OrdinalIgnoreCase))
                                Log("  [INFO] Langue audio Settings.ini differente (toi=" + l.AudioLanguage + ", ami=" + rLang + ") — geree par les hooks SOUND/SPEECH WAIT.");

                            if (diffs.Count == 0)
                            {
                                string liveTag = (l.GameRunning && Get(r, "game_running") == "1") ? " + LIVE HOOKS OK" : "";
                                Log("  [PARITE 100% OK] " + Get(r, "host") + " (v" + Get(r, "client_ver") + ") en " + sw.ElapsedMilliseconds + " ms" + liveTag + " !");
                                SetStatus("PARITE 100% OK avec " + Get(r, "host") + " (" + sw.ElapsedMilliseconds + " ms)" + liveTag, AccentGreen);
                            }
                            else
                            {
                                Log("  [ECARTS DETECTES] avec " + Get(r, "host") + " :");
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
            finally { SetBusy(false); }
        }

        async Task LaunchOrAttachAsync()
        {
            if (isBusy) return;
            SaveConfigFromUi();

            string gameDir = txtGameDir.Text.Trim();
            string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe))
            {
                Log("Clique d'abord sur '1. Preparer / Reparer (Clean)'.");
                SetStatus("Lance d'abord l'etape 1 (Preparer / Reparer).", WarnAmber);
                return;
            }
            if (!GameChecker.IsProcessRunning("steam"))
            {
                Log("Steam n'est pas ouvert ! Clique 'Ouvrir Steam' d'abord (sinon exit code 53).");
                SetStatus("Ouvre Steam avant de lancer le coop.", BadRed);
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
                Log("[ATTENTION] IP ami (" + friendIpStr + ") != reseau de ta carte (" + bindIpStr + ") -> injection unicast ignoree pour ne pas detourner le trafic !");
                injectUnicast = false;
                friendIp = null;
            }
            bool tick60 = chkTick60.Checked;

            SetBusy(true);
            try
            {
                await Task.Run(() =>
                {
                    bool alreadyRunning = GameChecker.IsProcessRunning("splintercell3");
                    if (!alreadyRunning)
                    {
                        string args = "--lan --resync --game-dir \"" + gameDir + "\"";
                        if (!string.IsNullOrEmpty(bindIpStr)) args += " --bind-ip " + bindIpStr;
                        Log("Lancement propre : " + Constants.EnhancerFileName + " " + args);
                        SetStatus("Lancement du jeu via scct_coop_enhancer...", AccentGreen);
                        StartEnhancerBackground(enhExe, args, gameDir);
                    }
                    else
                    {
                        Log("splintercell3.exe est deja ouvert -> mode ATTACHEMENT automatique.");
                        SetStatus("Attachement de scct_coop_enhancer au jeu ouvert...", WarnAmber);
                    }

                    // Attendre un PID stable (2.5 s)
                    int stablePid = 0, stableTicks = 0;
                    for (int i = 0; i < 60; i++)
                    {
                        var procs = Process.GetProcessesByName("splintercell3");
                        if (procs.Length > 0)
                        {
                            int pid = procs[0].Id;
                            foreach (var pr in procs) { try { pr.Dispose(); } catch { } }
                            if (pid == stablePid) stableTicks++;
                            else { stablePid = pid; stableTicks = 1; }
                            if (stableTicks >= 5) break;
                        }
                        else { stablePid = 0; stableTicks = 0; }
                        Thread.Sleep(500);
                    }

                    if (stablePid == 0)
                    {
                        Log("Timeout : splintercell3.exe n'a pas demarre.");
                        SetStatus("Echec lancement (voir journal).", BadRed);
                        return;
                    }

                    var pre = MemoryPatcher.ReadLiveStats(stablePid);
                    if (!pre.AllHooksOk || !IsEnhancerRunning())
                    {
                        string attachArgs = "--lan --attach --pid " + stablePid + " --resync --game-dir \"" + gameDir + "\"";
                        if (!string.IsNullOrEmpty(bindIpStr)) attachArgs += " --bind-ip " + bindIpStr;
                        Log("Attachement hooks sur PID " + stablePid + " : " + attachArgs);
                        StartEnhancerBackground(enhExe, attachArgs, gameDir);
                        Thread.Sleep(2200);
                        if (alreadyRunning)
                            Log("Rappel : si tu es deja dans le menu Coop, reviens au Menu Principal puis rentre dans Coop -> Enhanced Coop.");
                    }

                    // Injection unicast (si IP ami valide sur meme reseau) et 60 Hz optionnel
                    string uniErr = "", tickErr = "";
                    bool uniOk = !injectUnicast;
                    bool tickOk = !tick60;
                    for (int attempt = 0; attempt < 4; attempt++)
                    {
                        Thread.Sleep(attempt == 0 ? 400 : 600);
                        if (injectUnicast) uniOk = MemoryPatcher.InjectDirectPeer(stablePid, friendIp, out uniErr);
                        if (tick60) tickOk = MemoryPatcher.PatchCoopTickRate60(stablePid, out tickErr);
                        if (uniOk && tickOk && attempt >= 1) break;
                    }

                    Thread.Sleep(1200);
                    var post = MemoryPatcher.ReadLiveStats(stablePid);
                    if (injectUnicast && !uniOk) Log("Injection unicast echouee : " + uniErr);
                    if (tick60 && !tickOk) Log("Patch 60 Hz echoue : " + tickErr);

                    AppendLiveLog("[VERIF LIVE] " + post.ToShortLine(0));
                    bool allGood = post.AllHooksOk
                        && (!injectUnicast || post.CaveEnabled)
                        && (!tick60 || (post.TickHz == 60 && post.DeltaPatched));

                    if (allGood)
                    {
                        string mode = tick60 ? "60 Hz (PeriodDelta)" : "35 Hz vanilla";
                        SetStatus("PRET LIVE (PID " + stablePid + " | hooks 3/3 OK | " + mode + ") — Coop -> Enhanced Coop !", AccentGreen);
                    }
                    else
                    {
                        SetStatus("Attention : verification live incomplete (" + post.HooksCount + "/3 hooks) — voir journal.", BadRed);
                    }
                });
            }
            catch (Exception ex)
            {
                Log("Erreur lancement/attachement : " + ex.Message);
                SetStatus("Erreur : " + ex.Message, BadRed);
            }
            finally { SetBusy(false); }
        }

        void LaunchOnlineMode(bool isHost)
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
            if (!File.Exists(enhExe)) { Log("Clique d'abord sur '1. Preparer / Reparer'."); return; }
            if (GameChecker.IsProcessRunning("splintercell3") || IsEnhancerRunning())
            { Log("Ferme d'abord le jeu en cours avant le mode Code ami."); return; }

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

        async Task RestoreAsync()
        {
            if (isBusy) return;
            string gameDir = txtGameDir.Text.Trim();
            if (!GameChecker.IsValidGameDir(gameDir)) return;
            if (GameChecker.IsProcessRunning("splintercell3") || IsEnhancerRunning())
            { Log("Ferme le jeu et l'enhancer avant de restaurer !"); return; }

            var confirm = MessageBox.Show(
                "Desinstaller scct_enhanced_coop v1.3.0 (--restore) et restaurer _EnhancedSCCT_backup / _Remaster_backup ?",
                "Restaurer les backups", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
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
                    RestoreFolder(Path.Combine(gameDir, "_EnhancedSCCT_backup", "System"), sys);
                    RestoreFolder(Path.Combine(gameDir, "_Remaster_backup", "System"), sys);
                });
            }
            catch (Exception ex) { Log("Erreur restauration : " + ex.Message); }
            finally { SetBusy(false); }
            await RunLocalCheckAsync(false);
        }

        void RestoreFolder(string srcDir, string dstDir)
        {
            if (!Directory.Exists(srcDir)) return;
            foreach (var f in Directory.GetFiles(srcDir))
            {
                string dst = Path.Combine(dstDir, Path.GetFileName(f));
                if (File.Exists(dst)) File.Delete(dst);
                File.Move(f, dst);
                Log("Restaure : " + Path.GetFileName(f));
            }
            foreach (var d in Directory.GetDirectories(srcDir))
            {
                string dst = Path.Combine(dstDir, Path.GetFileName(d));
                if (Directory.Exists(dst)) Directory.Delete(dst, true);
                Directory.Move(d, dst);
                Log("Restaure : " + Path.GetFileName(d) + "\\");
            }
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
                    Log("Desactive & sauvegarde : " + name);
                }
                else if (Directory.Exists(src))
                {
                    if (Directory.Exists(dst)) Directory.Delete(dst, true);
                    Directory.Move(src, dst);
                    Log("Desactive & sauvegarde : " + name + "\\");
                }
            }
            catch (Exception ex) { Log("Impossible de deplacer " + name + " : " + ex.Message); }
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
        void OnEnhancerExit(object s, EventArgs e) { Log("Processus enhancer termine."); }

        void StartEnhancerBackground(string enhExe, string args, string workDir)
        {
            DetachEnhancerProcess();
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
