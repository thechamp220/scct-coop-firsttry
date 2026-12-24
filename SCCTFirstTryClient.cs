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
using System.ServiceProcess;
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
                    string sysDir = Path.Combine(gameDir, "System");
                    string enhancerExe = Path.Combine(gameDir, Constants.EnhancerFileName);
                    string gameExe = Path.Combine(sysDir, "splintercell3.exe");
                    string selfExe = Application.ExecutablePath;
                    bool ok1 = FirewallHelper.AddAllowRules(gameExe, "SCCT FirstTry - Game");
                    bool ok2 = FirewallHelper.AddAllowRules(enhancerExe, "SCCT FirstTry - Enhancer");
                    bool ok3 = FirewallHelper.AddAllowRules(selfExe, "SCCT FirstTry - Parity");
                    bool wsfNow = File.Exists(Path.Combine(sysDir, Constants.WsfDllRelPath))
                        && File.Exists(Path.Combine(sysDir, Constants.WsfAsiRelPath))
                        && File.Exists(Path.Combine(sysDir, Constants.WsfIniRelPath));
                    string iniErr;
                    bool ok4 = IniAuditHelper.Normalize(gameDir, wsfNow, true, null, out iniErr);
                    if (!ok4)
                        MessageBox.Show("Normalisation INI incomplete : " + iniErr, "SCCT First Try", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    Environment.Exit((ok1 && ok2 && ok3 && ok4) ? 0 : 1);
                }
                catch (Exception ex)
                {
                    MessageBox.Show("Erreur pare-feu / INI : " + ex.Message, "SCCT First Try", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    Environment.Exit(1);
                }
                return;
            }

            if (args.Length >= 1 && args[0] == "--check")
            {
                string g = (args.Length >= 2) ? args[1] : GameChecker.AutoDetectGameDir();
                var cfg = ClientConfig.Load();
                var snap = GameChecker.CollectSnapshot(g, true);
                snap.ApplyConfigContext(cfg, null);
                Console.WriteLine(snap.ToSummaryText());
                Console.Out.Flush();
                Environment.Exit(snap.AllLocalOk ? 0 : 2);
                return;
            }

            if (args.Length >= 1 && args[0] == "--self-test")
            {
                bool ok = SelfTestRunner.RunAll();
                Console.Out.Flush();
                Environment.Exit(ok ? 0 : 1);
                return;
            }

            Application.Run(new MainForm());
        }
    }

    static class Constants
    {
        public const string ClientVersion = "3.2.0";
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
        public const int SioUdpConnReset = -1744830452;

        public const string RoleHost = "host";
        public const string RoleClient = "client";

        public static readonly int[] CoopUdpPorts = { ParityPort, DiscoveryPort, GamePort, ResyncPort };

        public static readonly string[] ExtraCoopPackages = {
            "Core.u",
            "EchelonMenus.u",
            "EchelonCharacter.u",
            "EchelonIngredient.u",
            "EchelonPattern.u"
        };

        public static string PortLabel(int port)
        {
            if (port == ParityPort) return "Parite";
            if (port == DiscoveryPort) return "Decouverte LAN";
            if (port == GamePort) return "Jeu";
            if (port == ResyncPort) return "Resync";
            return "Port " + port;
        }

        public static string NormalizeRole(string role)
        {
            if (!string.IsNullOrEmpty(role) && role.Trim().Equals(RoleClient, StringComparison.OrdinalIgnoreCase))
                return RoleClient;
            return RoleHost;
        }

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
        public string Role = Constants.RoleHost;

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
                    else if (k.Equals("Role", StringComparison.OrdinalIgnoreCase)) cfg.Role = Constants.NormalizeRole(v);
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
                sb.AppendLine("Role=" + Constants.NormalizeRole(Role));
                File.WriteAllText(ConfigPath(), sb.ToString(), Encoding.UTF8);
            }
            catch { }
        }
    }

    class AdapterChoice
    {
        public string Name;
        public string Description = "";
        public string Ip;
        public bool IsVpn;
        public bool IsRadmin;
        public int Priority;

        public override string ToString()
        {
            string tag = IsRadmin ? " [RADMIN VPN]" : (IsVpn ? " [VPN/LAN]" : "");
            return Ip + " — " + Name + tag;
        }
    }

    class RadminStatus
    {
        public bool AdapterPresent;
        public bool AdapterUp;
        public bool AdapterHas26Ip;
        public string DetectedAdapterName = "";
        public string DetectedIp = "";
        public string SelectedIp = "";
        public string ServiceState = "Inaccessible";
        public bool Ok;
        public string Detail = "";
    }

    static class RadminHelper
    {
        public static bool TryParseStrictIpv4(string ipStr, out IPAddress ip)
        {
            ip = null;
            if (string.IsNullOrEmpty(ipStr)) return false;
            string s = ipStr.Trim();
            string[] parts = s.Split('.');
            if (parts.Length != 4) return false;
            byte[] bytes = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                string part = parts[i];
                if (part.Length < 1 || part.Length > 3) return false;
                int val = 0;
                for (int j = 0; j < part.Length; j++)
                {
                    char c = part[j];
                    if (c < '0' || c > '9') return false;
                    val = val * 10 + (c - '0');
                }
                if (val < 0 || val > 255) return false;
                bytes[i] = (byte)val;
            }
            ip = new IPAddress(bytes);
            return true;
        }

        public static string CanonicalIp(string ipStr)
        {
            IPAddress ip;
            if (!TryParseStrictIpv4(ipStr, out ip)) return "";
            return ip.ToString();
        }

        public static bool IsRadminIp(string ipStr)
        {
            IPAddress ip;
            if (!TryParseStrictIpv4(ipStr, out ip)) return false;
            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 && b[0] == 26;
        }

        public static bool IsPrivateLanIp(string ipStr)
        {
            IPAddress ip;
            if (!TryParseStrictIpv4(ipStr, out ip)) return false;
            byte[] b = ip.GetAddressBytes();
            if (b.Length != 4) return false;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 10) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            return false;
        }

        public static string QueryRvControlServiceState()
        {
            try
            {
                using (var sc = new ServiceController("RvControlSvc"))
                {
                    ServiceControllerStatus st = sc.Status;
                    if (st == ServiceControllerStatus.Running) return "Running";
                    if (st == ServiceControllerStatus.Stopped) return "Stopped";
                    if (st == ServiceControllerStatus.StartPending || st == ServiceControllerStatus.StopPending
                        || st == ServiceControllerStatus.ContinuePending || st == ServiceControllerStatus.PausePending)
                        return "Pending";
                    return st.ToString();
                }
            }
            catch (InvalidOperationException) { return "NotInstalled"; }
            catch (System.ComponentModel.Win32Exception) { return "Inaccessible"; }
            catch { return "Inaccessible"; }
        }

        public static RadminStatus InspectCurrentHost(string selectedAdapterIp)
        {
            var status = new RadminStatus();
            string rawSel = (selectedAdapterIp ?? "").Trim();
            string canonSel = CanonicalIp(rawSel);
            status.SelectedIp = string.IsNullOrEmpty(canonSel) ? rawSel : canonSel;
            status.ServiceState = QueryRvControlServiceState();

            var assigned26Ips = new HashSet<string>(StringComparer.Ordinal);
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    string label = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
                    bool nameMatches = label.Contains("radmin");
                    string ip26 = "";

                    if (ni.OperationalStatus == OperationalStatus.Up)
                    {
                        foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                        {
                            if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                            string ip = ua.Address.ToString();
                            if (IsRadminIp(ip))
                            {
                                assigned26Ips.Add(ip);
                                if (string.IsNullOrEmpty(ip26)) ip26 = ip;
                            }
                        }
                    }

                    if (nameMatches || !string.IsNullOrEmpty(ip26))
                    {
                        status.AdapterPresent = true;
                        bool isUp = (ni.OperationalStatus == OperationalStatus.Up);
                        bool has26 = !string.IsNullOrEmpty(ip26);

                        if (!status.AdapterHas26Ip && (has26 || !status.AdapterUp))
                        {
                            status.AdapterUp = isUp;
                            status.AdapterHas26Ip = has26;
                            status.DetectedAdapterName = ni.Name ?? "";
                            status.DetectedIp = ip26;
                        }
                    }
                }
            }
            catch { }

            string effectiveIp = string.IsNullOrEmpty(status.SelectedIp) ? status.DetectedIp : status.SelectedIp;

            if (!status.AdapterPresent)
            {
                status.Ok = false;
                status.Detail = "Radmin VPN absent (installe/demarre Radmin VPN | RvControlSvc=" + status.ServiceState + ").";
            }
            else if (status.ServiceState != "Running" && status.ServiceState != "Inaccessible")
            {
                status.Ok = false;
                status.Detail = "Service RvControlSvc non actif (" + status.ServiceState + ") — demarre Radmin VPN.";
            }
            else if (!status.AdapterUp || !status.AdapterHas26Ip)
            {
                status.Ok = false;
                status.Detail = "Adaptateur Radmin VPN inactif ou sans IPv4 26.x.x.x (RvControlSvc=" + status.ServiceState + ").";
            }
            else if (!string.IsNullOrEmpty(status.SelectedIp) && !IsRadminIp(status.SelectedIp))
            {
                status.Ok = false;
                if (IsPrivateLanIp(status.SelectedIp))
                    status.Detail = "Adaptateur LAN/Wi-Fi (" + status.SelectedIp + ") selectionne au lieu de Radmin VPN (" + status.DetectedIp + ").";
                else
                    status.Detail = "Adaptateur non-Radmin (" + status.SelectedIp + ") selectionne au lieu de " + status.DetectedIp + ".";
            }
            else if (!string.IsNullOrEmpty(status.SelectedIp) && !assigned26Ips.Contains(status.SelectedIp))
            {
                status.Ok = false;
                status.Detail = "IP Radmin " + status.SelectedIp + " non assignee sur ce PC (detectee : " + status.DetectedIp + ").";
            }
            else
            {
                status.Ok = true;
                status.Detail = "Radmin VPN OK (" + effectiveIp + " | RvControlSvc=" + status.ServiceState + ")";
            }

            return status;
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
        public string CoreHash = "";
        public string EchelonMenusHash = "";
        public string EchelonCharacterHash = "";
        public string EchelonIngredientHash = "";
        public string EchelonPatternHash = "";
        public bool ExeLaaEnabled = false;
        public string AudioLanguage = "";
        public bool SteamRunning = false;
        public bool GameRunning = false;
        public bool FirewallGameOk = false;
        public bool FirewallEnhancerOk = false;
        public bool FirewallSelfOk = false;
        public string FirewallProfile = "";
        public bool FirewallPublicActive = false;
        public bool Tick60Desired = false;

        // Reseau, Radmin VPN, sondes ports, role & audit INI (v3.2.0)
        public string AdapterIp = "";
        public string AdapterName = "";
        public string FriendIp = "";
        public bool InjectUnicast = true;
        public bool RadminOk = false;
        public string RadminServiceState = "";
        public string RadminDetail = "";
        public bool PortsTested = false;
        public bool PortsOk = false;
        public string PortsSummary = "";
        public string PortsDetail = "";
        public string Role = Constants.RoleHost;
        public bool IniAuditOk = false;
        public string IniIssues = "";

        // Etat live (rafraichi dynamiquement sur chaque ping de parite)
        public int LiveGameProcCount = 0;
        public bool LiveValid = false;
        public int LiveHooksCount = 0;
        public bool LiveAllHooksOk = false;
        public string LiveBindIp = "";
        public bool LiveCaveEnabled = false;
        public string LiveCaveIp = "";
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
        public uint LiveSessionPtr = 0;
        public uint LiveSessionState38 = 0;
        public uint LiveSyncEnginePtr = 0;
        public uint LiveStep = 0;
        public uint LiveStatus = 0;
        public uint LiveNegotiatedRate80 = 0;
        public uint LiveMaxRate84 = 0;
        public uint LiveWarmupFlag = 0;
        public uint LiveUserChk0 = 0;
        public uint LiveUserChk1 = 0;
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
                    && !string.IsNullOrEmpty(EchelonHash)
                    && !string.IsNullOrEmpty(EngineHash)
                    && !string.IsNullOrEmpty(CoreHash)
                    && !string.IsNullOrEmpty(EchelonMenusHash)
                    && !string.IsNullOrEmpty(EchelonCharacterHash)
                    && !string.IsNullOrEmpty(EchelonIngredientHash)
                    && !string.IsNullOrEmpty(EchelonPatternHash)
                    && CoopMapCount >= 11
                    && RadminOk
                    && IniAuditOk
                    && SteamRunning
                    && FirewallGameOk
                    && FirewallEnhancerOk;
            }
        }

        public void ApplyConfigContext(ClientConfig cfg, PortProbeReport probeReport)
        {
            if (cfg != null)
            {
                Tick60Desired = cfg.Tick60;
                InjectUnicast = cfg.InjectUnicast;
                FriendIp = (cfg.FriendIp ?? "").Trim();
                Role = Constants.NormalizeRole(cfg.Role);
                AdapterIp = (cfg.AdapterIp ?? "").Trim();
            }

            var rad = RadminHelper.InspectCurrentHost(AdapterIp);
            if (string.IsNullOrEmpty(AdapterIp) && rad.AdapterHas26Ip)
            {
                AdapterIp = rad.DetectedIp;
                AdapterName = rad.DetectedAdapterName;
            }
            RadminOk = rad.Ok;
            RadminServiceState = rad.ServiceState;
            RadminDetail = rad.Detail;

            if (probeReport != null && probeReport.Tested)
            {
                PortsTested = true;
                PortsOk = probeReport.AllOk;
                PortsSummary = probeReport.Summary ?? "";
                PortsDetail = probeReport.BlockedDetails ?? "";
            }
        }

        public LocalSnapshot WithRuntimeContext(string adapterIp, string adapterName, string friendIp, bool injectUnicast, bool tick60, string role, PortProbeReport probeReport)
        {
            var c = (LocalSnapshot)MemberwiseClone();
            string rawAd = (adapterIp ?? "").Trim();
            string canonAd = RadminHelper.CanonicalIp(rawAd);
            c.AdapterIp = string.IsNullOrEmpty(canonAd) ? rawAd : canonAd;
            c.AdapterName = adapterName ?? "";
            string rawFr = (friendIp ?? "").Trim();
            string canonFr = RadminHelper.CanonicalIp(rawFr);
            c.FriendIp = string.IsNullOrEmpty(canonFr) ? rawFr : canonFr;
            c.InjectUnicast = injectUnicast;
            c.Tick60Desired = tick60;
            c.Role = Constants.NormalizeRole(role);

            var rad = RadminHelper.InspectCurrentHost(c.AdapterIp);
            if (string.IsNullOrEmpty(c.AdapterIp) && rad.AdapterHas26Ip)
            {
                c.AdapterIp = rad.DetectedIp;
                c.AdapterName = rad.DetectedAdapterName;
            }
            c.RadminOk = rad.Ok;
            c.RadminServiceState = rad.ServiceState;
            c.RadminDetail = rad.Detail;

            if (probeReport != null && probeReport.Tested)
            {
                c.PortsTested = true;
                c.PortsOk = probeReport.AllOk;
                c.PortsSummary = probeReport.Summary ?? "";
                c.PortsDetail = probeReport.BlockedDetails ?? "";
            }
            else
            {
                c.PortsTested = false;
                c.PortsOk = false;
                c.PortsSummary = "";
                c.PortsDetail = "";
            }
            return c;
        }

        public LocalSnapshot WithTick60Desired(bool desired)
        {
            var c = (LocalSnapshot)MemberwiseClone();
            c.Tick60Desired = desired;
            return c;
        }

        public LocalSnapshot CloneWithFreshLive(bool tick60Desired)
        {
            return CloneWithFreshLive(tick60Desired, AdapterIp, AdapterName, FriendIp, InjectUnicast, Role, null, false);
        }

        public LocalSnapshot CloneWithFreshLive(bool tick60Desired, string adapterIp, string adapterName, string friendIp, bool injectUnicast, string role, PortProbeReport probeReport, bool overrideProbeReport)
        {
            var c = (LocalSnapshot)MemberwiseClone();
            c.Tick60Desired = tick60Desired;
            string rawAd = (adapterIp ?? "").Trim();
            string canonAd = RadminHelper.CanonicalIp(rawAd);
            c.AdapterIp = string.IsNullOrEmpty(canonAd) ? rawAd : canonAd;
            c.AdapterName = adapterName ?? "";
            string rawFr = (friendIp ?? "").Trim();
            string canonFr = RadminHelper.CanonicalIp(rawFr);
            c.FriendIp = string.IsNullOrEmpty(canonFr) ? rawFr : canonFr;
            c.InjectUnicast = injectUnicast;
            c.Role = Constants.NormalizeRole(role);
            c.SteamRunning = GameChecker.IsProcessRunning("steam");
            GameChecker.RefreshDiskState(c);

            var rad = RadminHelper.InspectCurrentHost(c.AdapterIp);
            if (string.IsNullOrEmpty(c.AdapterIp) && rad.AdapterHas26Ip)
            {
                c.AdapterIp = rad.DetectedIp;
                c.AdapterName = rad.DetectedAdapterName;
            }
            c.RadminOk = rad.Ok;
            c.RadminServiceState = rad.ServiceState;
            c.RadminDetail = rad.Detail;

            if (overrideProbeReport)
            {
                if (probeReport != null && probeReport.Tested)
                {
                    c.PortsTested = true;
                    c.PortsOk = probeReport.AllOk;
                    c.PortsSummary = probeReport.Summary ?? "";
                    c.PortsDetail = probeReport.BlockedDetails ?? "";
                }
                else
                {
                    c.PortsTested = false;
                    c.PortsOk = false;
                    c.PortsSummary = "";
                    c.PortsDetail = "";
                }
            }

            c.GameRunning = false;
            c.LiveGameProcCount = 0;
            c.LiveValid = false;
            c.LiveHooksCount = 0;
            c.LiveAllHooksOk = false;
            c.LiveBindIp = "";
            c.LiveCaveEnabled = false;
            c.LiveCaveIp = "";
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
            c.LiveSessionPtr = 0;
            c.LiveSessionState38 = 0;
            c.LiveSyncEnginePtr = 0;
            c.LiveStep = 0;
            c.LiveStatus = 0;
            c.LiveNegotiatedRate80 = 0;
            c.LiveMaxRate84 = 0;
            c.LiveWarmupFlag = 0;
            c.LiveUserChk0 = 0;
            c.LiveUserChk1 = 0;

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
                        c.LiveCaveIp = ls.CaveIp;
                        c.LiveTickHz = ls.TickHz;
                        c.LiveDeltaPatched = ls.DeltaPatched;
                        c.LiveSessionPtr = ls.SessionPtr;
                        c.LiveSessionState38 = ls.SessionState38;
                        c.LiveSyncEnginePtr = ls.SyncEnginePtr;
                        c.LiveStep = ls.Step;
                        c.LiveStatus = ls.Status;
                        c.LiveNegotiatedRate80 = ls.NegotiatedRate80;
                        c.LiveMaxRate84 = ls.MaxRate84;
                        c.LiveWarmupFlag = ls.WarmupFlag;
                        c.LiveUserChk0 = ls.UserChk0;
                        c.LiveUserChk1 = ls.UserChk1;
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
            sb.Append("core_hash=").Append(Esc(CoreHash)).Append('\n');
            sb.Append("echelon_menus_hash=").Append(Esc(EchelonMenusHash)).Append('\n');
            sb.Append("echelon_char_hash=").Append(Esc(EchelonCharacterHash)).Append('\n');
            sb.Append("echelon_ingr_hash=").Append(Esc(EchelonIngredientHash)).Append('\n');
            sb.Append("echelon_pat_hash=").Append(Esc(EchelonPatternHash)).Append('\n');
            sb.Append("laa=").Append(ExeLaaEnabled ? "1" : "0").Append('\n');
            sb.Append("audio_lang=").Append(Esc(AudioLanguage)).Append('\n');
            sb.Append("steam=").Append(SteamRunning ? "1" : "0").Append('\n');
            sb.Append("fw_game=").Append(FirewallGameOk ? "1" : "0").Append('\n');
            sb.Append("fw_enh=").Append(FirewallEnhancerOk ? "1" : "0").Append('\n');
            sb.Append("fw_self=").Append(FirewallSelfOk ? "1" : "0").Append('\n');
            sb.Append("fw_profile=").Append(Esc(FirewallProfile)).Append('\n');
            sb.Append("tick60=").Append(Tick60Desired ? "1" : "0").Append('\n');
            sb.Append("adapter_ip=").Append(Esc(AdapterIp)).Append('\n');
            sb.Append("friend_ip=").Append(Esc(FriendIp)).Append('\n');
            sb.Append("inject_unicast=").Append(InjectUnicast ? "1" : "0").Append('\n');
            sb.Append("radmin_ok=").Append(RadminOk ? "1" : "0").Append('\n');
            sb.Append("radmin_svc=").Append(Esc(RadminServiceState)).Append('\n');
            sb.Append("ports_tested=").Append(PortsTested ? "1" : "0").Append('\n');
            sb.Append("ports_ok=").Append(PortsOk ? "1" : "0").Append('\n');
            sb.Append("ports_summary=").Append(Esc(Trunc(PortsSummary, 100))).Append('\n');
            sb.Append("role=").Append(Esc(Constants.NormalizeRole(Role))).Append('\n');
            sb.Append("ini_ok=").Append(IniAuditOk ? "1" : "0").Append('\n');
            sb.Append("ini_issues=").Append(Esc(Trunc(IniIssues, 100))).Append('\n');
            sb.Append("game_running=").Append(GameRunning ? "1" : "0").Append('\n');
            if (GameRunning)
            {
                sb.Append("live_procs=").Append(LiveGameProcCount).Append('\n');
                sb.Append("live_valid=").Append(LiveValid ? "1" : "0").Append('\n');
                sb.Append("live_hooks=").Append(LiveHooksCount).Append('\n');
                sb.Append("live_hook=").Append(LiveAllHooksOk ? "1" : "0").Append('\n');
                sb.Append("live_bind=").Append(Esc(LiveBindIp)).Append('\n');
                sb.Append("live_cave=").Append(LiveCaveEnabled ? "1" : "0").Append('\n');
                sb.Append("live_cave_ip=").Append(Esc(LiveCaveIp)).Append('\n');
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
                sb.Append("live_s38=").Append(LiveSessionPtr != 0 ? LiveSessionState38.ToString() : "-").Append('\n');
                sb.Append("live_se_ptr=").Append(LiveSyncEnginePtr.ToString("X")).Append('\n');
                sb.Append("live_neg_rate=").Append(LiveNegotiatedRate80).Append('\n');
                sb.Append("live_wf=").Append(LiveWarmupFlag).Append('\n');
                sb.Append("live_chk0=").Append(LiveUserChk0.ToString("X")).Append('\n');
                sb.Append("live_chk1=").Append(LiveUserChk1.ToString("X")).Append('\n');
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

        static string Trunc(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Length <= maxLen ? s : (s.Substring(0, maxLen - 3) + "...");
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
            sb.AppendLine("CoreHash=" + CoreHash);
            sb.AppendLine("EchelonMenusHash=" + EchelonMenusHash);
            sb.AppendLine("EchelonCharacterHash=" + EchelonCharacterHash);
            sb.AppendLine("EchelonIngredientHash=" + EchelonIngredientHash);
            sb.AppendLine("EchelonPatternHash=" + EchelonPatternHash);
            sb.AppendLine("ExeLaaEnabled=" + ExeLaaEnabled);
            sb.AppendLine("AudioLanguage=" + AudioLanguage);
            sb.AppendLine("RadminOk=" + RadminOk + " Service=" + RadminServiceState + " AdapterIp=" + AdapterIp);
            if (!string.IsNullOrEmpty(RadminDetail)) sb.AppendLine("RadminDetail=" + RadminDetail);
            sb.AppendLine("Role=" + Constants.NormalizeRole(Role) + " FriendIp=" + FriendIp + " InjectUnicast=" + InjectUnicast);
            sb.AppendLine("IniAuditOk=" + IniAuditOk + (string.IsNullOrEmpty(IniIssues) ? "" : (" Issues=" + IniIssues)));
            sb.AppendLine("PortsTested=" + PortsTested + " PortsOk=" + PortsOk + (string.IsNullOrEmpty(PortsSummary) ? "" : (" Summary=" + PortsSummary)));
            sb.AppendLine("SteamRunning=" + SteamRunning);
            sb.AppendLine("GameRunning=" + GameRunning + " ProcCount=" + LiveGameProcCount);
            if (GameRunning)
            {
                sb.AppendLine("LiveValid=" + LiveValid + " Hooks=" + LiveHooksCount + "/3 Bind=" + LiveBindIp + " Cave=" + (LiveCaveEnabled ? LiveCaveIp : "OFF") + " Tick=" + LiveTickHz + "Hz");
                sb.AppendLine("LiveNetVerRead=" + LiveNetVerReadOk + " NetVerOk=" + LiveNetVerOk + " NetVer=" + LiveNetVerStr + " EnhancedLoaded=" + LiveEnhancedLoaded + " RemasterLoaded=" + LiveRemasterLoaded + " WsfLoaded=" + LiveWsfLoaded);
                sb.AppendLine("LiveSession=" + LiveSessionPtr.ToString("X") + " s38=" + LiveSessionState38 + " SyncEngine=" + LiveSyncEnginePtr.ToString("X") + " Rate=" + LiveNegotiatedRate80 + " WF=" + LiveWarmupFlag + " Chk=" + LiveUserChk0.ToString("X") + "/" + LiveUserChk1.ToString("X"));
            }
            sb.AppendLine("FirewallGameOk=" + FirewallGameOk);
            sb.AppendLine("FirewallEnhancerOk=" + FirewallEnhancerOk);
            sb.AppendLine("FirewallSelfOk=" + FirewallSelfOk);
            sb.AppendLine("FirewallProfile=" + FirewallProfile + " PublicActive=" + FirewallPublicActive);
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

        public static string GetActiveFirewallProfileInfo(out bool isPublicActive)
        {
            isPublicActive = false;
            object policyObj = null;
            try
            {
                Type t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (t == null) return "Inconnu";
                policyObj = Activator.CreateInstance(t);
                dynamic policy = policyObj;
                int prof = policy.CurrentProfileTypes;
                var parts = new List<string>();
                if ((prof & 1) != 0) parts.Add("Domaine");
                if ((prof & 2) != 0) parts.Add("Prive");
                if ((prof & 4) != 0) { parts.Add("Public"); isPublicActive = true; }
                return parts.Count > 0 ? string.Join("+", parts.ToArray()) : "Aucun";
            }
            catch { return "Inconnu"; }
            finally
            {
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
            Rule("MAIN", "DisableAltTabFix", "0"),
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

    class IniAuditResult
    {
        public bool Ok;
        public List<string> Issues = new List<string>();
        public string Summary
        {
            get { return Issues.Count == 0 ? "OK" : string.Join(" ; ", Issues.ToArray()); }
        }
    }

    static class IniAuditHelper
    {
        public static string GetProgramDataIniPath()
        {
            try
            {
                string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (string.IsNullOrEmpty(pd)) return "";
                return Path.Combine(pd, @"Ubisoft\Tom Clancy's Splinter Cell Chaos Theory\SplinterCell3.ini");
            }
            catch { return ""; }
        }

        static string StripInlineComment(string val)
        {
            if (string.IsNullOrEmpty(val)) return "";
            int cIdx = val.IndexOf("//", StringComparison.Ordinal);
            int sIdx = val.IndexOf(';');
            int cut = -1;
            if (cIdx >= 0 && sIdx >= 0) cut = Math.Min(cIdx, sIdx);
            else if (cIdx >= 0) cut = cIdx;
            else if (sIdx >= 0) cut = sIdx;
            if (cut >= 0) val = val.Substring(0, cut);
            return val.Trim();
        }

        static string ReadIniValue(string content, string section, string key)
        {
            if (string.IsNullOrEmpty(content)) return null;
            string[] lines = content.Replace("\r\n", "\n").Split('\n');
            string curSection = "";
            foreach (var raw in lines)
            {
                string t = raw.Trim();
                if (t.StartsWith("[") && t.EndsWith("]"))
                {
                    curSection = t.Substring(1, t.Length - 2).Trim();
                    continue;
                }
                if (t.Length == 0 || t.StartsWith(";") || t.StartsWith("//")) continue;
                if (!curSection.Equals(section, StringComparison.OrdinalIgnoreCase)) continue;
                int eq = t.IndexOf('=');
                if (eq <= 0) continue;
                string k = t.Substring(0, eq).Trim();
                if (k.Equals(key, StringComparison.OrdinalIgnoreCase))
                    return StripInlineComment(t.Substring(eq + 1));
            }
            return null;
        }

        // Modifie uniquement les cles cibles dans leur section exacte, en preservant CRLF/LF, commentaires et cles dupliquees hors cible
        static string SetIniValues(string content, List<KeyValuePair<string, KeyValuePair<string, string>>> updates, out int changedCount)
        {
            changedCount = 0;
            string eol = content.Contains("\r\n") ? "\r\n" : "\n";
            var lines = new List<string>(content.Replace("\r\n", "\n").Split('\n'));
            var applied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string curSection = "";
            for (int i = 0; i < lines.Count; i++)
            {
                string t = lines[i].Trim();
                if (t.StartsWith("[") && t.EndsWith("]"))
                {
                    curSection = t.Substring(1, t.Length - 2).Trim();
                    continue;
                }
                if (t.Length == 0 || t.StartsWith(";") || t.StartsWith("//")) continue;
                int eq = lines[i].IndexOf('=');
                if (eq <= 0) continue;
                string key = lines[i].Substring(0, eq).Trim();

                foreach (var u in updates)
                {
                    if (curSection.Equals(u.Key, StringComparison.OrdinalIgnoreCase)
                        && key.Equals(u.Value.Key, StringComparison.OrdinalIgnoreCase))
                    {
                        string id = u.Key + "." + u.Value.Key;
                        string afterEq = lines[i].Substring(eq + 1);
                        string curVal = StripInlineComment(afterEq);
                        string comment = "";
                        int cIdx = afterEq.IndexOf("//", StringComparison.Ordinal);
                        int sIdx = afterEq.IndexOf(';');
                        int cut = -1;
                        if (cIdx >= 0 && sIdx >= 0) cut = Math.Min(cIdx, sIdx);
                        else if (cIdx >= 0) cut = cIdx;
                        else if (sIdx >= 0) cut = sIdx;
                        if (cut >= 0) comment = afterEq.Substring(cut).TrimStart();

                        if (!curVal.Equals(u.Value.Value, StringComparison.OrdinalIgnoreCase))
                        {
                            lines[i] = key + "=" + u.Value.Value + (comment.Length > 0 ? (" " + comment) : "");
                            changedCount++;
                        }
                        applied.Add(id);
                        break;
                    }
                }
            }

            // Ajouter proprement les cles manquantes dans leur section (ou creer la section en fin de fichier)
            foreach (var u in updates)
            {
                string id = u.Key + "." + u.Value.Key;
                if (applied.Contains(id)) continue;

                int insertAt = -1;
                string sName = "";
                for (int i = 0; i < lines.Count; i++)
                {
                    string t = lines[i].Trim();
                    if (t.StartsWith("[") && t.EndsWith("]"))
                    {
                        string nextSec = t.Substring(1, t.Length - 2).Trim();
                        if (sName.Equals(u.Key, StringComparison.OrdinalIgnoreCase))
                        {
                            insertAt = i;
                            break;
                        }
                        sName = nextSec;
                    }
                }
                if (insertAt < 0 && sName.Equals(u.Key, StringComparison.OrdinalIgnoreCase))
                    insertAt = lines.Count;

                if (insertAt >= 0)
                {
                    while (insertAt > 0 && lines[insertAt - 1].Trim().Length == 0) insertAt--;
                    lines.Insert(insertAt, u.Value.Key + "=" + u.Value.Value);
                }
                else
                {
                    if (lines.Count > 0 && lines[lines.Count - 1].Trim().Length > 0) lines.Add("");
                    lines.Add("[" + u.Key + "]");
                    lines.Add(u.Value.Key + "=" + u.Value.Value);
                }
                changedCount++;
                applied.Add(id);
            }

            return string.Join(eol, lines.ToArray());
        }

        internal static void AuditSingleGameIni(string path, string label, bool wsfInstalled, bool checkStartupFullscreen, List<string> issues)
        {
            string raw;
            try { raw = File.ReadAllText(path, Encoding.UTF8); }
            catch (Exception ex) { issues.Add(label + " illisible (" + ex.Message + ")"); return; }

            string maxFpsStr = ReadIniValue(raw, "SIMULATION", "MAXFPS");
            int maxFps = 0;
            if (string.IsNullOrEmpty(maxFpsStr) || !int.TryParse(maxFpsStr, out maxFps) || maxFps < 30 || maxFps > 60)
                issues.Add(label + ": MAXFPS=" + (string.IsNullOrEmpty(maxFpsStr) ? "absent" : maxFpsStr) + " (requis 30..60)");

            string emuIn = ReadIniValue(raw, "TRANSPORT_INBOUND", "USE_EMULATOR");
            if (!string.IsNullOrEmpty(emuIn) && !emuIn.Equals("false", StringComparison.OrdinalIgnoreCase))
                issues.Add(label + ": TRANSPORT_INBOUND.USE_EMULATOR=" + emuIn);

            string emuOut = ReadIniValue(raw, "TRANSPORT_OUTBOUND", "USE_EMULATOR");
            if (!string.IsNullOrEmpty(emuOut) && !emuOut.Equals("false", StringComparison.OrdinalIgnoreCase))
                issues.Add(label + ": TRANSPORT_OUTBOUND.USE_EMULATOR=" + emuOut);

            string useFs = ReadIniValue(raw, "D3DDrv.D3DRenderDevice", "UseFullscreen");
            if (string.IsNullOrEmpty(useFs) || !useFs.Equals("False", StringComparison.OrdinalIgnoreCase))
                issues.Add(label + ": UseFullscreen=" + (string.IsNullOrEmpty(useFs) ? "absent" : useFs) + " (requis False)");

            if (checkStartupFullscreen)
            {
                string wantStartupFs = wsfInstalled ? "False" : "True";
                string startupFs = ReadIniValue(raw, "WinDrv.WindowsClient", "StartupFullscreen");
                if (string.IsNullOrEmpty(startupFs) || !startupFs.Equals(wantStartupFs, StringComparison.OrdinalIgnoreCase))
                    issues.Add(label + ": StartupFullscreen=" + (string.IsNullOrEmpty(startupFs) ? "absent" : startupFs) + " (attendu " + wantStartupFs + (wsfInstalled ? " avec WSF" : " sans WSF") + ")");
            }
        }

        public static IniAuditResult Audit(string gameDir, bool wsfInstalled, bool wsfBorderless, bool includeProgramData)
        {
            var res = new IniAuditResult();
            if (string.IsNullOrEmpty(gameDir) || !Directory.Exists(gameDir))
            {
                res.Issues.Add("Dossier du jeu introuvable");
                res.Ok = false;
                return res;
            }

            string sysDir = Path.Combine(gameDir, "System");
            string mainIni = Path.Combine(sysDir, "SplinterCell3.ini");
            if (!File.Exists(mainIni))
                res.Issues.Add("System\\SplinterCell3.ini absent");
            else
                AuditSingleGameIni(mainIni, "System\\SplinterCell3.ini", wsfInstalled, true, res.Issues);

            if (includeProgramData)
            {
                string pdIni = GetProgramDataIniPath();
                if (!string.IsNullOrEmpty(pdIni) && File.Exists(pdIni))
                    AuditSingleGameIni(pdIni, "ProgramData\\SplinterCell3.ini", wsfInstalled, !wsfInstalled, res.Issues);
            }

            string settingsIni = Path.Combine(sysDir, "Settings.ini");
            if (!File.Exists(settingsIni))
            {
                res.Issues.Add("System\\Settings.ini absent");
            }
            else
            {
                try
                {
                    string sRaw = File.ReadAllText(settingsIni, Encoding.UTF8);
                    string lang = ReadIniValue(sRaw, "Localization", "Language");
                    if (string.IsNullOrEmpty(lang))
                        res.Issues.Add("Settings.ini: [Localization] Language vide/absent");
                }
                catch (Exception ex) { res.Issues.Add("Settings.ini illisible (" + ex.Message + ")"); }
            }

            if (wsfInstalled && !wsfBorderless)
                res.Issues.Add("WidescreenFix.ini non normalise (borderless/FPSLimit=60/DisableAltTabFix=0)");

            res.Ok = (res.Issues.Count == 0);
            return res;
        }

        static KeyValuePair<string, KeyValuePair<string, string>> MakeRule(string section, string key, string value)
        {
            return new KeyValuePair<string, KeyValuePair<string, string>>(section, new KeyValuePair<string, string>(key, value));
        }

        static bool NormalizeSingleGameIni(string path, string backupDir, bool wsfInstalled, bool setStartupFullscreen, bool allowAccessDeniedWarn, Action<string> log, out string error)
        {
            error = "";
            if (!File.Exists(path)) return true;

            string raw;
            try { raw = File.ReadAllText(path, Encoding.UTF8); }
            catch (UnauthorizedAccessException ex)
            {
                if (allowAccessDeniedWarn)
                {
                    if (log != null) log("[WARN] Acces refuse sur " + path + " (" + ex.Message + "). Ignore.");
                    return true;
                }
                error = "Acces refuse : " + path;
                return false;
            }
            catch (Exception ex) { error = "Lecture impossible " + path + " : " + ex.Message; return false; }

            var updates = new List<KeyValuePair<string, KeyValuePair<string, string>>>();
            updates.Add(MakeRule("SIMULATION", "MAXFPS", "60"));
            updates.Add(MakeRule("TRANSPORT_INBOUND", "USE_EMULATOR", "false"));
            updates.Add(MakeRule("TRANSPORT_OUTBOUND", "USE_EMULATOR", "false"));
            updates.Add(MakeRule("D3DDrv.D3DRenderDevice", "UseFullscreen", "False"));
            if (setStartupFullscreen)
                updates.Add(MakeRule("WinDrv.WindowsClient", "StartupFullscreen", wsfInstalled ? "False" : "True"));

            int changed;
            string patched = SetIniValues(raw, updates, out changed);
            if (changed == 0) return true;

            try
            {
                Directory.CreateDirectory(backupDir);
                string bakPath = GameChecker.MakeUniqueBackupPath(Path.Combine(backupDir, Path.GetFileName(path)));
                File.Copy(path, bakPath, false);

                string tmp = path + ".ini_tmp";
                try
                {
                    File.WriteAllText(tmp, patched, new UTF8Encoding(false));
                    GameChecker.SafeReplaceFile(tmp, path);
                }
                catch
                {
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                    throw;
                }
                if (log != null) log("INI normalise (" + changed + " cle(s)) : " + path + " (backup: " + Path.GetFileName(bakPath) + ")");
                return true;
            }
            catch (UnauthorizedAccessException ex)
            {
                if (allowAccessDeniedWarn)
                {
                    if (log != null) log("[WARN] Ecriture refusee sur " + path + " (" + ex.Message + "). Lance en admin si besoin.");
                    return true;
                }
                error = "Ecriture refusee : " + path;
                return false;
            }
            catch (Exception ex) { error = "Erreur ecriture INI " + path + " : " + ex.Message; return false; }
        }

        public static bool Normalize(string gameDir, bool wsfInstalled, bool includeProgramData, Action<string> log, out string error)
        {
            return NormalizeInternal(gameDir, wsfInstalled, includeProgramData, true, log, out error);
        }

        internal static bool NormalizeInternal(string gameDir, bool wsfInstalled, bool includeProgramData, bool checkRunningGame, Action<string> log, out string error)
        {
            error = "";
            if (string.IsNullOrEmpty(gameDir) || !Directory.Exists(gameDir))
            {
                error = "Dossier du jeu invalide.";
                return false;
            }
            if (checkRunningGame && GameChecker.IsProcessRunning("splintercell3"))
            {
                error = "Ferme splintercell3.exe avant de normaliser les fichiers INI.";
                return false;
            }

            string sysDir = Path.Combine(gameDir, "System");
            string mainIni = Path.Combine(sysDir, "SplinterCell3.ini");
            string bakSys = Path.Combine(gameDir, "_Ini_backup", "System");
            string bakPd = Path.Combine(gameDir, "_Ini_backup", "ProgramData");

            if (!NormalizeSingleGameIni(mainIni, bakSys, wsfInstalled, true, false, log, out error))
                return false;

            if (includeProgramData)
            {
                string pdIni = GetProgramDataIniPath();
                if (!string.IsNullOrEmpty(pdIni) && File.Exists(pdIni))
                {
                    string pdErr;
                    if (!NormalizeSingleGameIni(pdIni, bakPd, wsfInstalled, !wsfInstalled, false, log, out pdErr))
                    {
                        error = "ProgramData INI (elevation admin UAC requise ?) : " + pdErr;
                        return false;
                    }
                }
            }

            if (wsfInstalled)
            {
                string wsfIni = Path.Combine(sysDir, Constants.WsfIniRelPath);
                if (File.Exists(wsfIni) && !WidescreenFixHelper.IsBorderlessIniConfigured(wsfIni))
                {
                    try
                    {
                        string rawWsf = File.ReadAllText(wsfIni, Encoding.UTF8);
                        string patchedWsf, pErr;
                        if (WidescreenFixHelper.PatchBorderlessIni(rawWsf, out patchedWsf, out pErr))
                        {
                            string bakWsfDir = Path.Combine(bakSys, "scripts");
                            Directory.CreateDirectory(bakWsfDir);
                            string bakWsf = GameChecker.MakeUniqueBackupPath(Path.Combine(bakWsfDir, Path.GetFileName(wsfIni)));
                            File.Copy(wsfIni, bakWsf, false);

                            string tmp = wsfIni + ".ini_tmp";
                            try
                            {
                                File.WriteAllText(tmp, patchedWsf, new UTF8Encoding(false));
                                GameChecker.SafeReplaceFile(tmp, wsfIni);
                            }
                            catch
                            {
                                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                                throw;
                            }
                            if (log != null) log("WidescreenFix.ini normalise (borderless + FPSLimit=60 + DisableAltTabFix=0).");
                        }
                        else if (log != null)
                        {
                            log("[WARN] Patch WidescreenFix.ini : " + pErr);
                        }
                    }
                    catch (Exception ex)
                    {
                        if (log != null) log("[WARN] Normalisation WidescreenFix.ini : " + ex.Message);
                    }
                }
            }

            return true;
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

        class FileHashCacheEntry
        {
            public long Length;
            public long LastWriteTicks;
            public string ShortHash;
        }

        static readonly object fileHashCacheLock = new object();
        static readonly Dictionary<string, FileHashCacheEntry> fileHashCache = new Dictionary<string, FileHashCacheEntry>(StringComparer.OrdinalIgnoreCase);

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

        public static string CachedShortSha256(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return "";
            try
            {
                var fi = new FileInfo(path);
                lock (fileHashCacheLock)
                {
                    FileHashCacheEntry existing;
                    if (fileHashCache.TryGetValue(path, out existing)
                        && existing.Length == fi.Length
                        && existing.LastWriteTicks == fi.LastWriteTimeUtc.Ticks
                        && !string.IsNullOrEmpty(existing.ShortHash))
                        return existing.ShortHash;
                }
                string h = ShortSha256File(path);
                lock (fileHashCacheLock)
                {
                    if (fileHashCache.Count > 128) fileHashCache.Clear();
                    fileHashCache[path] = new FileHashCacheEntry
                    {
                        Length = fi.Length,
                        LastWriteTicks = fi.LastWriteTimeUtc.Ticks,
                        ShortHash = h
                    };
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
                        try { if (IsReparsePoint(f)) { scanIncomplete = true; continue; } }
                        catch { scanIncomplete = true; continue; }
                        if (IsProtectedSystemRelPath(rel)) continue;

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
            if (!File.Exists(Path.Combine(sys, "Core.u"))) s.CoreHash = "";
            if (!File.Exists(Path.Combine(sys, "EchelonMenus.u"))) s.EchelonMenusHash = "";
            if (!File.Exists(Path.Combine(sys, "EchelonCharacter.u"))) s.EchelonCharacterHash = "";
            if (!File.Exists(Path.Combine(sys, "EchelonIngredient.u"))) s.EchelonIngredientHash = "";
            if (!File.Exists(Path.Combine(sys, "EchelonPattern.u"))) s.EchelonPatternHash = "";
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
            if (s.WidescreenFixInstalled)
            {
                string hDll = CachedShortSha256(wsfDll);
                string hAsi = CachedShortSha256(wsfAsi);
                string hIni = CachedShortSha256(wsfIni);
                s.WidescreenFixHash = (!string.IsNullOrEmpty(hDll) && !string.IsNullOrEmpty(hAsi) && !string.IsNullOrEmpty(hIni))
                    ? ShortSha256String(hDll + ":" + hAsi + ":" + hIni)
                    : "";
            }
            else
            {
                s.WidescreenFixHash = "";
            }

            var iniAudit = IniAuditHelper.Audit(s.GameDir, s.WidescreenFixInstalled, s.WidescreenFixBorderless, true);
            s.IniAuditOk = iniAudit.Ok;
            s.IniIssues = iniAudit.Ok ? "" : iniAudit.Summary;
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
                        throw new System.TimeoutException("Telechargement trop long (deadline depassee).");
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
            s.ExeHash = CachedShortSha256(gameExe);
            s.ExeBakHash = CachedShortSha256(exeBak);
            s.EchelonHash = CachedShortSha256(Path.Combine(sys, "Echelon.u"));
            s.EngineHash = CachedShortSha256(Path.Combine(sys, "Engine.u"));
            s.CoreHash = CachedShortSha256(Path.Combine(sys, "Core.u"));
            s.EchelonMenusHash = CachedShortSha256(Path.Combine(sys, "EchelonMenus.u"));
            s.EchelonCharacterHash = CachedShortSha256(Path.Combine(sys, "EchelonCharacter.u"));
            s.EchelonIngredientHash = CachedShortSha256(Path.Combine(sys, "EchelonIngredient.u"));
            s.EchelonPatternHash = CachedShortSha256(Path.Combine(sys, "EchelonPattern.u"));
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

            bool isPub;
            s.FirewallProfile = FirewallHelper.GetActiveFirewallProfileInfo(out isPub);
            s.FirewallPublicActive = isPub;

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

                    string label = ((ni.Name ?? "") + " " + (ni.Description ?? "")).ToLowerInvariant();
                    bool isRadminName = label.Contains("radmin");
                    bool isVpn = isRadminName || label.Contains("wireguard") || label.Contains("wintun")
                        || label.Contains("zerotier") || label.Contains("tailscale") || label.Contains("hamachi")
                        || label.Contains("tap-windows");

                    int basePrio = 50;
                    if (isRadminName) basePrio = 0;
                    else if (label.Contains("wireguard") || label.Contains("wintun")) basePrio = 2;
                    else if (label.Contains("zerotier")) basePrio = 3;
                    else if (label.Contains("tailscale")) basePrio = 4;
                    else if (label.Contains("hamachi")) basePrio = 5;
                    else if (label.Contains("ethernet")) basePrio = 20;
                    else if (label.Contains("wi-fi") || label.Contains("wifi")) basePrio = 25;

                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = ua.Address.ToString();
                        if (ip.StartsWith("127.") || ip.StartsWith("169.254.")) continue;

                        int prio = basePrio;
                        bool ip26 = RadminHelper.IsRadminIp(ip);
                        bool isRad = false;
                        if (isRadminName && ip26) { isRad = true; isVpn = true; prio = 0; }
                        else if (ip26) { isRad = true; isVpn = true; prio = 1; }
                        else if (isRadminName) { isVpn = true; prio = 6; }
                        else if (ip.StartsWith("10.8.0.") && prio > 2) { isVpn = true; prio = 2; }

                        list.Add(new AdapterChoice
                        {
                            Name = ni.Name,
                            Description = ni.Description ?? "",
                            Ip = ip,
                            IsVpn = isVpn,
                            IsRadmin = isRad,
                            Priority = prio
                        });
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

    class PortDirectionStats
    {
        public int Sent;
        public int Received;
        public long MinRttMs;
        public long AvgRttMs;
        public long MaxRttMs;
        public int LossPct
        {
            get { return Sent <= 0 ? 100 : (int)Math.Round(100.0 * (Sent - Received) / Sent); }
        }
        public bool Ok
        {
            get { return Sent > 0 && Received == Sent; }
        }

        public string ToCompactString()
        {
            if (Sent <= 0) return "n/a";
            if (Received <= 0) return "0/" + Sent + " (100% perte)";
            return Received + "/" + Sent + " " + AvgRttMs + "ms (" + LossPct + "% perte)";
        }
    }

    class PortProbeEntry
    {
        public int Port;
        public string Label = "";
        public bool LocalBindOk = true;
        public bool RemoteBindOk = true;
        public PortDirectionStats Forward = new PortDirectionStats();
        public PortDirectionStats Reverse = new PortDirectionStats();
        public bool Ok { get { return LocalBindOk && RemoteBindOk && Forward.Ok && Reverse.Ok; } }
        public string DiagnosticText = "";
    }

    class PortProbeReport
    {
        public bool Tested;
        public bool BusyGameRunning;
        public string Error = "";
        public string LocalIp = "";
        public string PeerIp = "";
        public DateTime TimestampUtc = DateTime.MinValue;
        public List<PortProbeEntry> Entries = new List<PortProbeEntry>();
        public bool AllOk;
        public string Summary = "";
        public string BlockedDetails = "";

        public string FormatTable()
        {
            var sb = new StringBuilder();
            foreach (var e in Entries)
            {
                sb.AppendLine("  UDP " + e.Port + " (" + e.Label + ") : "
                    + (e.Ok ? "OK" : "BLOQUE")
                    + " | moi->ami: " + e.Forward.ToCompactString()
                    + " | ami->moi: " + e.Reverse.ToCompactString()
                    + (string.IsNullOrEmpty(e.DiagnosticText) ? "" : (" | " + e.DiagnosticText)));
            }
            return sb.ToString();
        }
    }

    class ParitySyncResult
    {
        public bool Ok;
        public long RttMs;
        public Dictionary<string, string> RemoteMap;
        public string Error = "";
    }

    class ParityAndProbeNode : IDisposable
    {
        readonly IPAddress bindAddress;
        readonly int[] ports;
        readonly Func<LocalSnapshot> getFreshLocalSnap;
        readonly Func<bool> isGameOrEnhancerRunning;
        readonly Func<string> getAllowedFriendIp;
        readonly Action<IPAddress, Dictionary<string, string>> onPeerSnapReceived;
        readonly Action<string, IPAddress, string> onCommittedReport;
        readonly Action<string> log;
        readonly HashSet<int> simulatedDropPorts = new HashSet<int>();
        readonly object dropLock = new object();
        readonly object tempLock = new object();
        readonly object sessionLock = new object();
        readonly Dictionary<int, UdpClient> tempListeners = new Dictionary<int, UdpClient>();
        readonly Dictionary<int, CancellationTokenSource> tempCts = new Dictionary<int, CancellationTokenSource>();
        readonly HashSet<int> allowedPortsSet;
        int reverseProbeRunning = 0;
        string activeProbeNonce = "";
        IPAddress activeProbePeerIp;
        DateTime activeProbeUtc = DateTime.MinValue;
        volatile bool running = false;
        volatile bool disposed = false;
        UdpClient parityServer;
        CancellationTokenSource serverCts;
        DateTime tempExpiryUtc = DateTime.MinValue;

        public ParityAndProbeNode(
            IPAddress bindAddress,
            int[] ports,
            Func<LocalSnapshot> getFreshLocalSnap,
            Func<bool> isGameOrEnhancerRunning,
            Action<IPAddress, Dictionary<string, string>> onPeerSnapReceived,
            Action<string, IPAddress, string> onCommittedReport,
            Action<string> log,
            Func<string> getAllowedFriendIp = null)
        {
            this.bindAddress = bindAddress ?? IPAddress.Any;
            this.ports = (ports != null && ports.Length == 4) ? (int[])ports.Clone() : (int[])Constants.CoopUdpPorts.Clone();
            this.allowedPortsSet = new HashSet<int>(this.ports);
            this.getFreshLocalSnap = getFreshLocalSnap;
            this.isGameOrEnhancerRunning = isGameOrEnhancerRunning ?? (() => false);
            this.getAllowedFriendIp = getAllowedFriendIp;
            this.onPeerSnapReceived = onPeerSnapReceived;
            this.onCommittedReport = onCommittedReport;
            this.log = log;
        }

        bool IsAllowedFriend(IPAddress srcIp, bool requireConfigured)
        {
            if (getAllowedFriendIp == null) return true;
            string allowed = RadminHelper.CanonicalIp(getAllowedFriendIp());
            if (string.IsNullOrEmpty(allowed)) return !requireConfigured;
            return srcIp != null && srcIp.ToString() == allowed;
        }

        bool MatchesActiveProbeSession(string nonce, IPAddress srcIp)
        {
            if (string.IsNullOrEmpty(nonce) || srcIp == null) return false;
            lock (sessionLock)
            {
                if (string.IsNullOrEmpty(activeProbeNonce) || activeProbePeerIp == null) return false;
                if ((DateTime.UtcNow - activeProbeUtc).TotalSeconds > 30.0) return false;
                return activeProbeNonce == nonce && activeProbePeerIp.Equals(srcIp);
            }
        }

        public int ParityPort { get { return ports[0]; } }
        public int[] Ports { get { return (int[])ports.Clone(); } }

        public void SetSimulatedDropPorts(IEnumerable<int> dropPorts)
        {
            lock (dropLock)
            {
                simulatedDropPorts.Clear();
                if (dropPorts != null)
                {
                    foreach (var p in dropPorts) simulatedDropPorts.Add(p);
                }
            }
        }

        bool IsPortDropped(int port)
        {
            lock (dropLock) return simulatedDropPorts.Contains(port);
        }

        public static void DisableConnReset(UdpClient client)
        {
            if (client == null) return;
            try
            {
                client.Client.IOControl((IOControlCode)Constants.SioUdpConnReset, new byte[] { 0, 0, 0, 0 }, null);
            }
            catch { }
        }

        static UdpClient CreateBoundUdp(IPAddress ip, int port, int recvTimeoutMs)
        {
            var cli = new UdpClient(new IPEndPoint(ip ?? IPAddress.Any, port));
            DisableConnReset(cli);
            if (recvTimeoutMs > 0) cli.Client.ReceiveTimeout = recvTimeoutMs;
            return cli;
        }

        void LogMsg(string msg)
        {
            if (log != null) log(msg);
        }

        public bool Start(out string error)
        {
            error = "";
            if (running) return true;
            try
            {
                serverCts = new CancellationTokenSource();
                parityServer = CreateBoundUdp(bindAddress, ports[0], 0);
                running = true;

                var localServer = parityServer;
                var localCts = serverCts;

                Task.Run(() =>
                {
                    var ep = new IPEndPoint(IPAddress.Any, 0);
                    var lastPingByIp = new Dictionary<string, DateTime>(StringComparer.Ordinal);
                    DateTime lastGlobalPing = DateTime.MinValue;

                    while (running && !localCts.IsCancellationRequested)
                    {
                        try
                        {
                            byte[] buf = localServer.Receive(ref ep);
                            string req = Encoding.UTF8.GetString(buf);
                            if (string.IsNullOrEmpty(req)) continue;

                            if (req.StartsWith("SCCT_PARITY_PING", StringComparison.Ordinal))
                            {
                                DateTime now = DateTime.UtcNow;
                                string srcKey = ep.Address.ToString();
                                if ((now - lastGlobalPing).TotalMilliseconds < 80) continue;
                                DateTime prevIp;
                                if (lastPingByIp.TryGetValue(srcKey, out prevIp) && (now - prevIp).TotalMilliseconds < 150) continue;
                                if (lastPingByIp.Count > 64) lastPingByIp.Clear();
                                lastGlobalPing = now;
                                lastPingByIp[srcKey] = now;

                                int nl = req.IndexOf('\n');
                                if (nl >= 0 && nl + 1 < req.Length && onPeerSnapReceived != null)
                                {
                                    var peerMap = LocalSnapshot.ParseMap(req.Substring(nl + 1));
                                    if (peerMap.Count > 0) onPeerSnapReceived(ep.Address, peerMap);
                                }

                                var fresh = getFreshLocalSnap != null ? getFreshLocalSnap() : new LocalSnapshot();
                                string resp = "SCCT_PARITY_PONG\n" + fresh.Serialize();
                                byte[] rb = Encoding.UTF8.GetBytes(resp);
                                localServer.Send(rb, rb.Length, ep);
                                continue;
                            }

                            if (req.StartsWith("SCCT_ECHO_REQ|", StringComparison.Ordinal))
                            {
                                HandleEchoRequest(localServer, ports[0], req, ep);
                                continue;
                            }

                            if (req.StartsWith("SCCT_PORT_PROBE_OPEN|", StringComparison.Ordinal))
                            {
                                string nonce = req.Substring("SCCT_PORT_PROBE_OPEN|".Length).Trim();
                                if (string.IsNullOrEmpty(nonce) || !IsAllowedFriend(ep.Address, true))
                                    continue;
                                if (isGameOrEnhancerRunning())
                                {
                                    byte[] busy = Encoding.UTF8.GetBytes("SCCT_PORT_PROBE_BUSY|" + nonce);
                                    localServer.Send(busy, busy.Length, ep);
                                    continue;
                                }

                                lock (sessionLock)
                                {
                                    activeProbeNonce = nonce;
                                    activeProbePeerIp = ep.Address;
                                    activeProbeUtc = DateTime.UtcNow;
                                }

                                Dictionary<int, bool> status = OpenTempProbeListeners(15000);
                                var sb = new StringBuilder();
                                sb.Append("SCCT_PORT_PROBE_READY|").Append(nonce);
                                for (int i = 1; i < ports.Length; i++)
                                {
                                    bool ok;
                                    status.TryGetValue(ports[i], out ok);
                                    sb.Append('|').Append(ports[i]).Append('=').Append(ok ? "OK" : "BIND_FAIL");
                                }
                                byte[] ready = Encoding.UTF8.GetBytes(sb.ToString());
                                localServer.Send(ready, ready.Length, ep);
                                continue;
                            }

                            if (req.StartsWith("SCCT_PORT_PROBE_REVERSE|", StringComparison.Ordinal))
                            {
                                string nonce = req.Substring("SCCT_PORT_PROBE_REVERSE|".Length).Trim();
                                if (!IsAllowedFriend(ep.Address, true) || !MatchesActiveProbeSession(nonce, ep.Address))
                                    continue;
                                if (Interlocked.CompareExchange(ref reverseProbeRunning, 1, 0) != 0)
                                    continue;
                                IPEndPoint replyEp = new IPEndPoint(ep.Address, ep.Port);
                                IPAddress targetIp = ep.Address;
                                Task.Run(() =>
                                {
                                    try
                                    {
                                        string resultLine = RunReverseProbes(targetIp, nonce);
                                        byte[] rb = Encoding.UTF8.GetBytes(resultLine);
                                        if (running && !localCts.IsCancellationRequested)
                                            localServer.Send(rb, rb.Length, replyEp);
                                    }
                                    catch { }
                                    finally { Interlocked.Exchange(ref reverseProbeRunning, 0); }
                                });
                                continue;
                            }

                            if (req.StartsWith("SCCT_PORT_PROBE_COMMIT|", StringComparison.Ordinal))
                            {
                                string[] parts = req.Split(new[] { '|' }, 4);
                                if (parts.Length >= 3 && onCommittedReport != null)
                                {
                                    string nonce = parts[1];
                                    if (!IsAllowedFriend(ep.Address, true) || !MatchesActiveProbeSession(nonce, ep.Address))
                                        continue;
                                    bool allOk = (parts[2] == "1");
                                    string summary = parts.Length >= 4 ? parts[3] : "";
                                    lock (sessionLock) { activeProbeNonce = ""; activeProbePeerIp = null; }
                                    if (allOk) onCommittedReport(nonce, ep.Address, summary);
                                }
                                continue;
                            }

                            if (req.StartsWith("SCCT_PORT_PROBE_CLOSE|", StringComparison.Ordinal))
                            {
                                string nonce = req.Substring("SCCT_PORT_PROBE_CLOSE|".Length).Trim();
                                if (!IsAllowedFriend(ep.Address, true) || !MatchesActiveProbeSession(nonce, ep.Address))
                                    continue;
                                lock (sessionLock) { activeProbeNonce = ""; activeProbePeerIp = null; }
                                StopTempProbeListeners();
                                continue;
                            }
                        }
                        catch
                        {
                            if (!running || localCts.IsCancellationRequested) break;
                        }
                    }
                });
                return true;
            }
            catch (Exception ex)
            {
                running = false;
                error = ex.Message;
                return false;
            }
        }

        void HandleEchoRequest(UdpClient listener, int listenPort, string req, IPEndPoint ep)
        {
            if (IsPortDropped(listenPort)) return;
            string[] parts = req.Split('|');
            if (parts.Length < 4) return;
            int claimedPort;
            if (!int.TryParse(parts[1], out claimedPort)) return;
            if (!allowedPortsSet.Contains(claimedPort) || claimedPort != listenPort) return;
            string ack = "SCCT_ECHO_ACK|" + listenPort + "|" + parts[2] + "|" + parts[3];
            byte[] ab = Encoding.UTF8.GetBytes(ack);
            listener.Send(ab, ab.Length, ep);
        }

        public Dictionary<int, bool> OpenTempProbeListeners(int autoExpireMs)
        {
            StopTempProbeListeners();
            var result = new Dictionary<int, bool>();
            lock (tempLock)
            {
                tempExpiryUtc = DateTime.UtcNow.AddMilliseconds(Math.Max(1500, autoExpireMs));
                for (int i = 1; i < ports.Length; i++)
                {
                    int p = ports[i];
                    try
                    {
                        var cli = CreateBoundUdp(bindAddress, p, 0);
                        var cts = new CancellationTokenSource();
                        tempListeners[p] = cli;
                        tempCts[p] = cts;
                        result[p] = true;

                        int localPort = p;
                        Task.Run(() =>
                        {
                            var ep = new IPEndPoint(IPAddress.Any, 0);
                            while (!cts.IsCancellationRequested && running)
                            {
                                try
                                {
                                    byte[] buf = cli.Receive(ref ep);
                                    string req = Encoding.UTF8.GetString(buf);
                                    if (req.StartsWith("SCCT_ECHO_REQ|", StringComparison.Ordinal))
                                        HandleEchoRequest(cli, localPort, req, ep);
                                }
                                catch
                                {
                                    if (cts.IsCancellationRequested || !running) break;
                                }
                            }
                        });
                    }
                    catch
                    {
                        result[p] = false;
                    }
                }

                // Auto-fermeture securisee apres expiration (libere 9100/9103/9104 meme si l'ami se deconnecte)
                DateTime myExpiry = tempExpiryUtc;
                Task.Run(() =>
                {
                    int waitMs = (int)Math.Max(500, (myExpiry - DateTime.UtcNow).TotalMilliseconds);
                    Thread.Sleep(waitMs);
                    bool shouldClose = false;
                    lock (tempLock)
                    {
                        if (tempExpiryUtc == myExpiry && tempListeners.Count > 0) shouldClose = true;
                    }
                    if (shouldClose) StopTempProbeListeners();
                });
            }
            return result;
        }

        public void StopTempProbeListeners()
        {
            lock (tempLock)
            {
                tempExpiryUtc = DateTime.MinValue;
                foreach (var kv in tempCts)
                {
                    try { kv.Value.Cancel(); kv.Value.Dispose(); } catch { }
                }
                tempCts.Clear();
                foreach (var kv in tempListeners)
                {
                    try { kv.Value.Close(); } catch { }
                }
                tempListeners.Clear();
            }
        }

        PortDirectionStats ProbeSinglePort(IPAddress localBindIp, IPAddress targetIp, int targetPort, string nonce, int attempts, int timeoutMs, CancellationToken ct)
        {
            var stats = new PortDirectionStats { Sent = attempts };
            if (IsPortDropped(targetPort) && localBindIp != null && localBindIp.Equals(bindAddress) && targetIp.Equals(bindAddress))
                return stats;

            long sumRtt = 0;
            long minRtt = long.MaxValue;
            long maxRtt = 0;

            using (var cli = CreateBoundUdp(localBindIp ?? IPAddress.Any, 0, timeoutMs))
            {
                var targetEp = new IPEndPoint(targetIp, targetPort);
                for (int seq = 1; seq <= attempts; seq++)
                {
                    if (ct.IsCancellationRequested) break;
                    string expectedPrefix = "SCCT_ECHO_ACK|" + targetPort + "|" + seq + "|" + nonce;
                    byte[] req = Encoding.UTF8.GetBytes("SCCT_ECHO_REQ|" + targetPort + "|" + seq + "|" + nonce);
                    var sw = Stopwatch.StartNew();
                    try
                    {
                        cli.Send(req, req.Length, targetEp);
                        var rem = new IPEndPoint(IPAddress.Any, 0);
                        while (sw.ElapsedMilliseconds < timeoutMs && !ct.IsCancellationRequested)
                        {
                            int remain = Math.Max(50, timeoutMs - (int)sw.ElapsedMilliseconds);
                            cli.Client.ReceiveTimeout = remain;
                            byte[] pkt = cli.Receive(ref rem);
                            string txt = Encoding.UTF8.GetString(pkt).Trim();
                            if (rem.Address.Equals(targetIp) && rem.Port == targetPort && txt == expectedPrefix)
                            {
                                sw.Stop();
                                long ms = sw.ElapsedMilliseconds;
                                stats.Received++;
                                sumRtt += ms;
                                if (ms < minRtt) minRtt = ms;
                                if (ms > maxRtt) maxRtt = ms;
                                break;
                            }
                        }
                    }
                    catch { }
                }
            }

            if (stats.Received > 0)
            {
                stats.MinRttMs = minRtt == long.MaxValue ? 0 : minRtt;
                stats.MaxRttMs = maxRtt;
                stats.AvgRttMs = (long)Math.Round((double)sumRtt / stats.Received);
            }
            return stats;
        }

        string RunReverseProbes(IPAddress targetIp, string nonce)
        {
            IPAddress sourceIp = bindAddress.Equals(IPAddress.Any) ? null : bindAddress;
            var results = new PortDirectionStats[ports.Length];
            var tasks = new Task[ports.Length];
            for (int i = 0; i < ports.Length; i++)
            {
                int idx = i;
                int p = ports[idx];
                tasks[idx] = Task.Run(() =>
                {
                    results[idx] = ProbeSinglePort(sourceIp, targetIp, p, nonce, 3, 450, CancellationToken.None);
                });
            }
            Task.WaitAll(tasks);

            var sb = new StringBuilder();
            sb.Append("SCCT_PORT_PROBE_REV_RESULT|").Append(nonce);
            for (int i = 0; i < ports.Length; i++)
            {
                var st = results[i] ?? new PortDirectionStats { Sent = 3 };
                sb.Append('|').Append(ports[i]).Append('=').Append(st.Received).Append('/').Append(st.Sent).Append(':').Append(st.AvgRttMs);
            }
            return sb.ToString();
        }

        public async Task<ParitySyncResult> SendParitySyncAsync(IPAddress localBindIp, IPAddress peerIp, LocalSnapshot localSnap, int timeoutMs, CancellationToken ct)
        {
            return await Task.Run(() =>
            {
                var res = new ParitySyncResult();
                try
                {
                    using (var cli = CreateBoundUdp(localBindIp ?? IPAddress.Any, 0, Math.Min(timeoutMs, 1000)))
                    {
                        string payload = "SCCT_PARITY_PING\n" + (localSnap != null ? localSnap.Serialize() : "");
                        byte[] req = Encoding.UTF8.GetBytes(payload);
                        var targetEp = new IPEndPoint(peerIp, ports[0]);
                        var sw = Stopwatch.StartNew();
                        int sentCount = 1;
                        long lastSendMs = 0;
                        cli.Send(req, req.Length, targetEp);

                        var rem = new IPEndPoint(IPAddress.Any, 0);
                        while (sw.ElapsedMilliseconds < timeoutMs && !ct.IsCancellationRequested)
                        {
                            if (sentCount < 3 && (sw.ElapsedMilliseconds - lastSendMs) >= 900)
                            {
                                try { cli.Send(req, req.Length, targetEp); } catch { }
                                lastSendMs = sw.ElapsedMilliseconds;
                                sentCount++;
                            }
                            int remain = Math.Max(50, timeoutMs - (int)sw.ElapsedMilliseconds);
                            cli.Client.ReceiveTimeout = Math.Min(remain, 450);
                            try
                            {
                                byte[] pkt = cli.Receive(ref rem);
                                if (rem.Address.Equals(peerIp) && rem.Port == ports[0])
                                {
                                    string text = Encoding.UTF8.GetString(pkt);
                                    if (text.StartsWith("SCCT_PARITY_PONG", StringComparison.Ordinal))
                                    {
                                        sw.Stop();
                                        res.Ok = true;
                                        res.RttMs = sw.ElapsedMilliseconds;
                                        res.RemoteMap = LocalSnapshot.ParseMap(text);
                                        return res;
                                    }
                                }
                            }
                            catch (SocketException se)
                            {
                                if (se.SocketErrorCode != SocketError.TimedOut) throw;
                            }
                        }
                        res.Error = "Aucune reponse sur UDP " + ports[0] + " (timeout " + timeoutMs + " ms).";
                    }
                }
                catch (Exception ex) { res.Error = ex.Message; }
                return res;
            }, ct);
        }

        public async Task<PortProbeReport> RunBidirectionalPortProbeAsync(IPAddress localBindIp, IPAddress peerIp, bool localPublicProfile, CancellationToken ct)
        {
            return await Task.Run(() =>
            {
                var report = new PortProbeReport
                {
                    LocalIp = localBindIp != null ? localBindIp.ToString() : "",
                    PeerIp = peerIp != null ? peerIp.ToString() : "",
                    TimestampUtc = DateTime.UtcNow
                };

                if (peerIp == null)
                {
                    report.Error = "IP ami invalide.";
                    return report;
                }

                if (isGameOrEnhancerRunning())
                {
                    report.BusyGameRunning = true;
                    report.Error = "Ferme le jeu et l'enhancer avant de lancer le test des ports UDP 9100/9103/9104.";
                    return report;
                }

                string nonce = Guid.NewGuid().ToString("N").Substring(0, 10);
                var localBindStatus = OpenTempProbeListeners(15000);
                var remoteBindStatus = new Dictionary<int, bool>();
                remoteBindStatus[ports[0]] = true;

                try
                {
                    using (var ctrl = CreateBoundUdp(localBindIp ?? IPAddress.Any, 0, 1500))
                    {
                        var peerCtrlEp = new IPEndPoint(peerIp, ports[0]);

                        // 1. Demander a l'ami d'ouvrir ses listeners temporaires (9100, 9103, 9104)
                        string readyMsg = null;
                        byte[] openReq = Encoding.UTF8.GetBytes("SCCT_PORT_PROBE_OPEN|" + nonce);
                        for (int tries = 0; tries < 2 && readyMsg == null && !ct.IsCancellationRequested; tries++)
                        {
                            ctrl.Send(openReq, openReq.Length, peerCtrlEp);
                            var sw = Stopwatch.StartNew();
                            var rem = new IPEndPoint(IPAddress.Any, 0);
                            while (sw.ElapsedMilliseconds < 1500 && !ct.IsCancellationRequested)
                            {
                                try
                                {
                                    ctrl.Client.ReceiveTimeout = Math.Max(100, 1500 - (int)sw.ElapsedMilliseconds);
                                    byte[] pkt = ctrl.Receive(ref rem);
                                    if (!rem.Address.Equals(peerIp) || rem.Port != ports[0]) continue;
                                    string txt = Encoding.UTF8.GetString(pkt).Trim();
                                    if (txt == "SCCT_PORT_PROBE_BUSY|" + nonce)
                                    {
                                        report.BusyGameRunning = true;
                                        report.Error = "L'ami a deja le jeu/enhancer ouvert : test des ports 9100/9103/9104 impossible maintenant.";
                                        return report;
                                    }
                                    if (txt.StartsWith("SCCT_PORT_PROBE_READY|" + nonce, StringComparison.Ordinal))
                                    {
                                        readyMsg = txt;
                                        break;
                                    }
                                }
                                catch (SocketException se)
                                {
                                    if (se.SocketErrorCode != SocketError.TimedOut) throw;
                                    break;
                                }
                            }
                        }

                        if (readyMsg == null)
                        {
                            report.Error = "Aucune reponse de l'ami sur UDP " + ports[0] + " (SCCTFirstTry.exe v3.2.0 ouvert des 2 cotes ? Pare-feu ?).";
                            return report;
                        }

                        string[] rParts = readyMsg.Split('|');
                        for (int i = 2; i < rParts.Length; i++)
                        {
                            int eq = rParts[i].IndexOf('=');
                            if (eq > 0)
                            {
                                int rp;
                                if (int.TryParse(rParts[i].Substring(0, eq), out rp))
                                    remoteBindStatus[rp] = rParts[i].Substring(eq + 1).Equals("OK", StringComparison.OrdinalIgnoreCase);
                            }
                        }

                        // 2. Sondes forward (moi -> ami) en parallele sur les 4 ports
                        var fwdMap = new Dictionary<int, PortDirectionStats>();
                        var fwdResults = new PortDirectionStats[ports.Length];
                        var fwdTasks = new Task[ports.Length];
                        for (int i = 0; i < ports.Length; i++)
                        {
                            int idx = i;
                            int p = ports[idx];
                            bool rBind = true;
                            if (p != ports[0]) remoteBindStatus.TryGetValue(p, out rBind);
                            fwdTasks[idx] = Task.Run(() =>
                            {
                                fwdResults[idx] = rBind
                                    ? ProbeSinglePort(localBindIp, peerIp, p, nonce, 3, 450, ct)
                                    : new PortDirectionStats { Sent = 3 };
                            });
                        }
                        Task.WaitAll(fwdTasks);
                        for (int i = 0; i < ports.Length; i++) fwdMap[ports[i]] = fwdResults[i];

                        // 3. Sondes reverse (ami -> moi) via le port de controle 9106
                        var revMap = new Dictionary<int, PortDirectionStats>();
                        byte[] revReq = Encoding.UTF8.GetBytes("SCCT_PORT_PROBE_REVERSE|" + nonce);
                        ctrl.Send(revReq, revReq.Length, peerCtrlEp);

                        string revResp = null;
                        var revSw = Stopwatch.StartNew();
                        var revRem = new IPEndPoint(IPAddress.Any, 0);
                        while (revSw.ElapsedMilliseconds < 9000 && !ct.IsCancellationRequested)
                        {
                            try
                            {
                                ctrl.Client.ReceiveTimeout = Math.Max(100, Math.Min(1000, 9000 - (int)revSw.ElapsedMilliseconds));
                                byte[] pkt = ctrl.Receive(ref revRem);
                                if (!revRem.Address.Equals(peerIp) || revRem.Port != ports[0]) continue;
                                string txt = Encoding.UTF8.GetString(pkt).Trim();
                                if (txt.StartsWith("SCCT_PORT_PROBE_REV_RESULT|" + nonce, StringComparison.Ordinal))
                                {
                                    revResp = txt;
                                    break;
                                }
                            }
                            catch (SocketException se)
                            {
                                if (se.SocketErrorCode != SocketError.TimedOut) throw;
                            }
                        }

                        if (!string.IsNullOrEmpty(revResp))
                        {
                            string[] rp = revResp.Split('|');
                            for (int i = 2; i < rp.Length; i++)
                            {
                                int eq = rp[i].IndexOf('=');
                                if (eq <= 0) continue;
                                int pNum;
                                if (!int.TryParse(rp[i].Substring(0, eq), out pNum)) continue;
                                string val = rp[i].Substring(eq + 1); // recv/sent:avg
                                int colon = val.IndexOf(':');
                                string frac = colon >= 0 ? val.Substring(0, colon) : val;
                                string avgS = colon >= 0 ? val.Substring(colon + 1) : "0";
                                int slash = frac.IndexOf('/');
                                int recv = 0, sent = 3;
                                long avg = 0;
                                if (slash > 0)
                                {
                                    int.TryParse(frac.Substring(0, slash), out recv);
                                    int.TryParse(frac.Substring(slash + 1), out sent);
                                }
                                long.TryParse(avgS, out avg);
                                revMap[pNum] = new PortDirectionStats { Sent = sent, Received = recv, AvgRttMs = avg, MinRttMs = avg, MaxRttMs = avg };
                            }
                        }

                        // 4. Construire le rapport detaille et diagnostic exact par port / cote
                        var summaryParts = new List<string>();
                        var blockedParts = new List<string>();
                        bool allOk = true;

                        foreach (var p in ports)
                        {
                            bool lBind = true;
                            if (p != ports[0]) localBindStatus.TryGetValue(p, out lBind);
                            bool rBind = true;
                            if (p != ports[0]) remoteBindStatus.TryGetValue(p, out rBind);

                            PortDirectionStats fwd = fwdMap.ContainsKey(p) ? fwdMap[p] : new PortDirectionStats { Sent = 3 };
                            PortDirectionStats rev = revMap.ContainsKey(p) ? revMap[p] : new PortDirectionStats { Sent = 3 };

                            var entry = new PortProbeEntry
                            {
                                Port = p,
                                Label = Constants.PortLabel(p),
                                LocalBindOk = lBind,
                                RemoteBindOk = rBind,
                                Forward = fwd,
                                Reverse = rev
                            };

                            if (!entry.Ok)
                            {
                                allOk = false;
                                string reason;
                                if (!lBind && !rBind) reason = "Port occupe des 2 cotes";
                                else if (!lBind) reason = "Port occupe sur TON PC";
                                else if (!rBind) reason = "Port occupe chez l'AMI";
                                else if (!fwd.Ok && !rev.Ok) reason = "Bloque des 2 cotes (pare-feu / profil Public / antivirus)";
                                else if (!fwd.Ok) reason = fwd.Received == 0
                                    ? "Bloque cote AMI (entree UDP " + p + " : pare-feu/antivirus)"
                                    : "Perte paquets moi->ami (" + fwd.LossPct + "%)";
                                else reason = rev.Received == 0
                                    ? "Bloque sur TON PC (entree UDP " + p + (localPublicProfile ? ", profil reseau PUBLIC !" : ", pare-feu/antivirus") + ")"
                                    : "Perte paquets ami->moi (" + rev.LossPct + "%)";
                                entry.DiagnosticText = reason;
                                blockedParts.Add("UDP " + p + " (" + entry.Label + "): " + reason);
                            }
                            else
                            {
                                long avgBoth = (long)Math.Round((fwd.AvgRttMs + rev.AvgRttMs) / 2.0);
                                summaryParts.Add(p + ":" + avgBoth + "ms(0%)");
                            }

                            if (!entry.Ok)
                                summaryParts.Add(p + ":KO");
                            report.Entries.Add(entry);
                        }

                        report.Tested = true;
                        report.AllOk = allOk;
                        report.Summary = string.Join(",", summaryParts.ToArray());
                        report.BlockedDetails = string.Join(" | ", blockedParts.ToArray());

                        // 5. Commit cote ami si 4/4 OK dans les 2 sens, puis fermeture propre des listeners
                        if (allOk)
                        {
                            byte[] commit = Encoding.UTF8.GetBytes("SCCT_PORT_PROBE_COMMIT|" + nonce + "|1|" + report.Summary);
                            ctrl.Send(commit, commit.Length, peerCtrlEp);
                        }
                        byte[] closeReq = Encoding.UTF8.GetBytes("SCCT_PORT_PROBE_CLOSE|" + nonce);
                        ctrl.Send(closeReq, closeReq.Length, peerCtrlEp);
                    }
                }
                catch (Exception ex)
                {
                    report.Error = "Erreur sonde ports : " + ex.Message;
                }
                finally
                {
                    StopTempProbeListeners();
                }

                return report;
            }, ct);
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            running = false;
            try { if (serverCts != null) { serverCts.Cancel(); serverCts.Dispose(); } } catch { }
            StopTempProbeListeners();
            try { if (parityServer != null) parityServer.Close(); } catch { }
        }
    }

    class ParityResult
    {
        public bool PeerConnected = true;
        public List<string> LocalBlockers = new List<string>();
        public List<string> RemoteBlockers = new List<string>();
        public List<string> CrossBlockers = new List<string>();
        public List<string> Infos = new List<string>();

        public List<string> AllDiffs
        {
            get
            {
                var all = new List<string>();
                all.AddRange(LocalBlockers);
                all.AddRange(RemoteBlockers);
                all.AddRange(CrossBlockers);
                return all;
            }
        }

        public bool Player1Ok { get { return LocalBlockers.Count == 0; } }
        public bool Player2Ok { get { return PeerConnected && RemoteBlockers.Count == 0; } }
        public bool Parity2Of2Ready
        {
            get { return PeerConnected && LocalBlockers.Count == 0 && RemoteBlockers.Count == 0 && CrossBlockers.Count == 0; }
        }

        public string BannerText
        {
            get
            {
                string j1 = Player1Ok ? "OK" : ("KO (" + LocalBlockers.Count + ")");
                string j2 = !PeerConnected ? "EN ATTENTE" : (Player2Ok ? "OK" : ("KO (" + RemoteBlockers.Count + ")"));
                string state = Parity2Of2Ready
                    ? "PARITE 2/2 PRETE"
                    : (!PeerConnected ? "EN ATTENTE DU JOUEUR 2" : ("BLOQUEE (" + AllDiffs.Count + " ecart(s))"));
                return "Joueur 1 (Toi) : " + j1 + "  |  Joueur 2 (Ami) : " + j2 + "  |  " + state;
            }
        }
    }

    static class ParityEvaluator
    {
        public static void Evaluate(LocalSnapshot l, Dictionary<string, string> r, out List<string> diffs, out List<string> infos)
        {
            var res = EvaluateDetailed(l, r);
            diffs = res.AllDiffs;
            infos = res.Infos;
        }

        public static ParityResult EvaluateDetailed(LocalSnapshot l, Dictionary<string, string> r)
        {
            var res = new ParityResult();
            if (r == null || r.Count == 0)
            {
                res.PeerConnected = false;
                if (l == null || !l.GameFound) res.LocalBlockers.Add("Dossier du jeu introuvable de ton cote !");
                else
                {
                    if (!l.RadminOk) res.LocalBlockers.Add(string.IsNullOrEmpty(l.RadminDetail) ? "Radmin VPN non pret sur ton PC !" : l.RadminDetail);
                    if (l.EnhancedActive || l.EnhancedScanIncomplete) res.LocalBlockers.Add("EnhancedSCCT/conflit ACTIF sur ton PC !");
                    if (l.RemasterActive) res.LocalBlockers.Add("Remaster AVIFIL32 actif sur ton PC !");
                    if (l.AudioLeftoversActive) res.LocalBlockers.Add("Restes audio dsound/alsoft sur ton PC !");
                    if (!(l.EnhancerPresent && l.EnhancerHashOk)) res.LocalBlockers.Add("Enhancer v1.3.0 absent/invalide sur ton PC !");
                    if (l.ModVersion != Constants.EnhancerVersion || l.CoopMapCount < 11) res.LocalBlockers.Add("Patch coop / cartes incomplet sur ton PC !");
                    if (l.ExeLaaEnabled) res.LocalBlockers.Add("Flag LAA actif sur ton PC !");
                    if (!l.IniAuditOk) res.LocalBlockers.Add("Config INI jeu non normalisee sur ton PC !");
                    if (!l.SteamRunning) res.LocalBlockers.Add("Steam ferme sur ton PC !");
                    if (!l.FirewallGameOk || !l.FirewallEnhancerOk) res.LocalBlockers.Add("Pare-feu Windows jeu/enhancer incomplet sur ton PC !");
                    if (!l.FirewallSelfOk) res.Infos.Add("Regle pare-feu SCCTFirstTry.exe absente (non bloquant si Ports UDP 4/4 OK).");
                }
                return res;
            }

            if (l == null || !l.GameFound)
                res.LocalBlockers.Add("Dossier du jeu introuvable de ton cote !");

            string rGameFound = Get(r, "game_found");
            if (string.IsNullOrEmpty(rGameFound))
                res.RemoteBlockers.Add("Champ game_found absent chez l'ami !");
            else if (rGameFound != "1")
                res.RemoteBlockers.Add("Dossier du jeu introuvable chez l'ami !");

            string rVer = Get(r, "client_ver");
            if (string.IsNullOrEmpty(rVer) || rVer != Constants.ClientVersion)
                res.CrossBlockers.Add("Version client incompatible (toi=v" + Constants.ClientVersion + ", ami=v" + (string.IsNullOrEmpty(rVer) ? "?" : rVer) + ") — mettez a jour SCCTFirstTry.exe en v" + Constants.ClientVersion + " des 2 cotes !");

            // 1. Verrouillage Radmin VPN (obligatoire des 2 cotes, comparaison canonique IPv4)
            string lAdRaw = l != null ? (l.AdapterIp ?? "").Trim() : "";
            string lFrRaw = l != null ? (l.FriendIp ?? "").Trim() : "";
            string rAdRaw = Get(r, "adapter_ip").Trim();
            string rFrRaw = Get(r, "friend_ip").Trim();
            string lAdIp = RadminHelper.CanonicalIp(lAdRaw);
            if (string.IsNullOrEmpty(lAdIp)) lAdIp = lAdRaw;
            string lFrIp = RadminHelper.CanonicalIp(lFrRaw);
            if (string.IsNullOrEmpty(lFrIp)) lFrIp = lFrRaw;
            string rAdIp = RadminHelper.CanonicalIp(rAdRaw);
            if (string.IsNullOrEmpty(rAdIp)) rAdIp = rAdRaw;
            string rFrIp = RadminHelper.CanonicalIp(rFrRaw);
            if (string.IsNullOrEmpty(rFrIp)) rFrIp = rFrRaw;

            if (l != null)
            {
                if (RadminHelper.IsPrivateLanIp(lAdIp))
                    res.LocalBlockers.Add("Carte LAN/Wi-Fi (" + lAdIp + ") selectionnee sur ton PC au lieu de Radmin VPN (26.x.x.x) !");
                else if (!l.RadminOk || !RadminHelper.IsRadminIp(lAdIp))
                    res.LocalBlockers.Add(string.IsNullOrEmpty(l.RadminDetail) ? "Radmin VPN inactif/invalide sur ton PC (26.x.x.x requis) !" : l.RadminDetail);
            }

            if (RadminHelper.IsPrivateLanIp(rAdIp))
                res.RemoteBlockers.Add("Carte LAN/Wi-Fi (" + rAdIp + ") selectionnee chez l'ami au lieu de Radmin VPN (26.x.x.x) !");
            else if (Get(r, "radmin_ok") != "1" || !RadminHelper.IsRadminIp(rAdIp))
                res.RemoteBlockers.Add("Radmin VPN inactif/invalide chez l'ami (IP=" + (string.IsNullOrEmpty(rAdIp) ? "absente" : rAdIp) + ", svc=" + Get(r, "radmin_svc") + ") !");

            // 2. Croisement reseau exact
            if (!string.IsNullOrEmpty(lAdIp) && !string.IsNullOrEmpty(rAdIp) && lAdIp == rAdIp)
                res.CrossBlockers.Add("IP Radmin identique des 2 cotes (" + lAdIp + ") !");
            if (!string.IsNullOrEmpty(lAdIp) && !string.IsNullOrEmpty(rFrIp) && lAdIp != rFrIp)
                res.CrossBlockers.Add("Faute de frappe IP cote AMI : il vise " + rFrIp + " mais ton IP Radmin est " + lAdIp + " !");
            else if (string.IsNullOrEmpty(rFrIp))
                res.CrossBlockers.Add("L'ami n'a pas saisi ton IP Radmin (" + lAdIp + ") dans son client !");

            if (!string.IsNullOrEmpty(rAdIp) && !string.IsNullOrEmpty(lFrIp) && lFrIp != rAdIp)
                res.CrossBlockers.Add("Faute de frappe IP sur TON PC : tu vises " + lFrIp + " mais l'IP Radmin de l'ami est " + rAdIp + " !");
            else if (string.IsNullOrEmpty(lFrIp))
                res.CrossBlockers.Add("Tu n'as pas saisi l'IP Radmin de l'ami (" + rAdIp + ") !");

            bool rUnicast = (Get(r, "inject_unicast") == "1");
            if (l != null)
            {
                if (!r.ContainsKey("inject_unicast"))
                    res.CrossBlockers.Add("Champ inject_unicast absent chez l'ami (mets a jour en v3.2.0) !");
                else if (l.InjectUnicast != rUnicast)
                    res.CrossBlockers.Add("Config inject_unicast differente (toi=" + (l.InjectUnicast ? "ON" : "OFF") + ", ami=" + (rUnicast ? "ON" : "OFF") + ") !");
                else if (!l.InjectUnicast)
                    res.Infos.Add("inject_unicast est OFF des 2 cotes (recommande ON sur Radmin VPN).");
            }

            // 3. Sondes reelles des 4 ports UDP (9106 / 9100 / 9103 / 9104)
            if (l != null)
            {
                if (!l.PortsTested)
                    res.LocalBlockers.Add("Ports UDP 9106/9100/9103/9104 non testes — clique '2. Tester parite & ports' !");
                else if (!l.PortsOk)
                    res.CrossBlockers.Add("Ports UDP bloques : " + (string.IsNullOrEmpty(l.PortsDetail) ? l.PortsSummary : l.PortsDetail));
            }
            if (Get(r, "ports_ok") != "1")
            {
                if (Get(r, "ports_tested") != "1")
                    res.RemoteBlockers.Add("Ports UDP non valides cote ami — lancez '2. Tester parite & ports' !");
                else
                    res.CrossBlockers.Add("Sonde ports KO cote ami (" + Get(r, "ports_summary") + ") !");
            }

            // 4. Role Hote / Client synchronise
            string lRole = l != null ? Constants.NormalizeRole(l.Role) : Constants.RoleHost;
            string rRoleRaw = Get(r, "role").Trim().ToLowerInvariant();
            if (rRoleRaw != Constants.RoleHost && rRoleRaw != Constants.RoleClient)
            {
                res.CrossBlockers.Add("Role Hote/Client absent chez l'ami (mets a jour en v3.2.0) !");
            }
            else if (lRole == rRoleRaw)
            {
                string label = lRole == Constants.RoleHost ? "HOTE" : "CLIENT";
                res.CrossBlockers.Add("Conflit de role : les 2 joueurs sont en mode " + label + " ! Un joueur doit etre Hote et l'autre Client.");
            }

            // 5. Mod, conflits disque, enhancer & cartes
            if (l != null && Get(r, "mod_ver") != l.ModVersion)
                res.CrossBlockers.Add("Mod different (toi=v" + l.ModVersion + " / ami=v" + Get(r, "mod_ver") + ")");

            if (l != null && (l.EnhancedActive || l.EnhancedScanIncomplete))
                res.LocalBlockers.Add("EnhancedSCCT/conflit ACTIF sur ton PC" + (l.EnhancedScanIncomplete ? " (scan incomplet)" : "") + " — clique 1. Preparer !");
            if (Get(r, "enhanced_active") == "1")
                res.RemoteBlockers.Add("EnhancedSCCT/conflit ACTIF chez l'ami" + (Get(r, "enhanced_incomplete") == "1" ? " (scan incomplet)" : "") + " — il doit cliquer 1. Preparer !");

            if (l != null && l.RemasterActive)
                res.LocalBlockers.Add("Remaster AVIFIL32 actif sur ton PC — clique 1. Preparer !");
            if (Get(r, "remaster_on") == "1")
                res.RemoteBlockers.Add("Remaster AVIFIL32 actif chez l'ami — il doit cliquer 1. Preparer !");

            if (l != null && l.AudioLeftoversActive)
                res.LocalBlockers.Add("Restes audio dsound/alsoft presents sur ton PC — clique 1. Preparer !");
            if (Get(r, "audio_leftovers") == "1")
                res.RemoteBlockers.Add("Restes audio dsound/alsoft presents chez l'ami — il doit cliquer 1. Preparer !");

            if (l != null && !(l.EnhancerPresent && l.EnhancerHashOk))
                res.LocalBlockers.Add("scct_coop_enhancer-1.3.0.exe absent/invalide sur ton PC !");
            if (Get(r, "enhancer_ok") != "1")
                res.RemoteBlockers.Add("scct_coop_enhancer-1.3.0.exe absent/invalide chez l'ami !");

            string rMapsCountStr;
            if (r.TryGetValue("coop_maps", out rMapsCountStr))
            {
                int rMaps = 0; int.TryParse(rMapsCountStr, out rMaps);
                if (rMaps < 11) res.RemoteBlockers.Add("Cartes *_COOP.scl insuffisantes chez l'ami (" + rMaps + ").");
            }
            if (l != null && l.CoopMapCount < 11)
                res.LocalBlockers.Add("Cartes *_COOP.scl insuffisantes sur ton PC (" + l.CoopMapCount + ").");

            if (l != null)
            {
                CompareHash(res, "maps_hash", "Cartes *_COOP.scl", l.MapsHash, r);
                CompareHash(res, "exe_bak_hash", "splintercell3.exe.bak", l.ExeBakHash, r);
                CompareHash(res, "echelon_hash", "Echelon.u", l.EchelonHash, r);
                CompareHash(res, "engine_hash", "Engine.u", l.EngineHash, r);
                CompareHash(res, "exe_hash", "splintercell3.exe", l.ExeHash, r);
                CompareHash(res, "core_hash", "Core.u", l.CoreHash, r);
                CompareHash(res, "echelon_menus_hash", "EchelonMenus.u", l.EchelonMenusHash, r);
                CompareHash(res, "echelon_char_hash", "EchelonCharacter.u", l.EchelonCharacterHash, r);
                CompareHash(res, "echelon_ingr_hash", "EchelonIngredient.u", l.EchelonIngredientHash, r);
                CompareHash(res, "echelon_pat_hash", "EchelonPattern.u", l.EchelonPatternHash, r);

                if (l.ExeLaaEnabled) res.LocalBlockers.Add("Flag LAA actif sur ton PC — clique 1. Preparer !");
                if (Get(r, "laa") == "1") res.RemoteBlockers.Add("Flag LAA actif chez l'ami — il doit cliquer 1. Preparer !");

                if (!l.IniAuditOk) res.LocalBlockers.Add("Config INI jeu non normalisee sur ton PC (" + (string.IsNullOrEmpty(l.IniIssues) ? "voir check" : l.IniIssues) + ") — clique 1. Preparer !");
                if (!r.ContainsKey("ini_ok"))
                    res.RemoteBlockers.Add("Champ ini_ok absent chez l'ami (v3.2.0 requis) !");
                else if (Get(r, "ini_ok") != "1")
                    res.RemoteBlockers.Add("Config INI jeu non normalisee chez l'ami (" + Get(r, "ini_issues") + ") — il doit cliquer 1. Preparer !");

                if (!l.SteamRunning) res.LocalBlockers.Add("Steam ferme sur ton PC !");
                if (Get(r, "steam") != "1") res.RemoteBlockers.Add("Steam ferme chez l'ami !");

                if (!l.FirewallGameOk) res.LocalBlockers.Add("Pare-feu jeu KO sur ton PC !");
                if (!l.FirewallEnhancerOk) res.LocalBlockers.Add("Pare-feu enhancer KO sur ton PC !");
                if (Get(r, "fw_game") != "1") res.RemoteBlockers.Add("Pare-feu jeu KO chez l'ami !");
                if (Get(r, "fw_enh") != "1") res.RemoteBlockers.Add("Pare-feu enhancer KO chez l'ami !");
                if (!l.FirewallSelfOk) res.Infos.Add("Regle pare-feu SCCTFirstTry.exe absente sur ton PC (non bloquant si Ports UDP 4/4 OK).");
                if (r.ContainsKey("fw_self") && Get(r, "fw_self") != "1")
                    res.Infos.Add("Regle pare-feu SCCTFirstTry.exe absente chez l'ami (non bloquant si Ports UDP 4/4 OK).");

                if (l.FirewallPublicActive)
                    res.Infos.Add("Profil reseau Windows 'Public' actif sur ton PC : verifie que les ports Radmin passent.");

                string rTick60 = Get(r, "tick60");
                if (rTick60 != (l.Tick60Desired ? "1" : "0"))
                    res.CrossBlockers.Add("Option 60 Hz differente (toi=" + (l.Tick60Desired ? "60Hz" : "35Hz") + ", ami=" + (rTick60 == "1" ? "60Hz" : "35Hz") + ")");

                // 6. WidescreenFix (recommande sur Win10/11, doit matcher des 2 cotes)
                string rWsfOk;
                if (r.TryGetValue("wsf_ok", out rWsfOk))
                {
                    bool remoteWsf = (rWsfOk == "1");
                    if (l.WidescreenFixInstalled != remoteWsf)
                        res.CrossBlockers.Add("Fix Focus (WidescreenFix) asymetrique (toi=" + (l.WidescreenFixInstalled ? "ON" : "OFF") + ", ami=" + (remoteWsf ? "ON" : "OFF") + ")");
                    else if (l.WidescreenFixInstalled)
                    {
                        string rWsfHash;
                        bool hasWsfHash = r.TryGetValue("wsf_hash", out rWsfHash);
                        if (!hasWsfHash || string.IsNullOrEmpty(rWsfHash) || string.IsNullOrEmpty(l.WidescreenFixHash))
                            res.CrossBlockers.Add("Hash WidescreenFix.asi absent/illisible !");
                        else if (!rWsfHash.Equals(l.WidescreenFixHash, StringComparison.OrdinalIgnoreCase))
                            res.CrossBlockers.Add("Version WidescreenFix.asi differente (toi=" + l.WidescreenFixHash + ", ami=" + rWsfHash + ")");

                        string rWsfBorder;
                        if (r.TryGetValue("wsf_borderless", out rWsfBorder))
                        {
                            bool remoteBorder = (rWsfBorder == "1");
                            if (l.WidescreenFixBorderless != remoteBorder)
                                res.CrossBlockers.Add("Config borderless WidescreenFix differente (toi=" + (l.WidescreenFixBorderless ? "ON" : "OFF") + ", ami=" + (remoteBorder ? "ON" : "OFF") + ")");
                        }
                    }
                    else
                    {
                        res.Infos.Add("Fix Focus (Borderless) non installe : recommande des 2 cotes sur Windows 10/11 pour eviter les crashs Alt-Tab.");
                    }
                }

                // 7. Verification live croisee (fail-closed sur game_running)
                if (!r.ContainsKey("game_running"))
                {
                    res.RemoteBlockers.Add("Champ game_running absent chez l'ami (v3.2.0 requis) !");
                    return res;
                }
                bool rRunning = (Get(r, "game_running") == "1");
                if (l.GameRunning || rRunning)
                {
                    if (l.GameRunning)
                    {
                        if (l.LiveGameProcCount > 1)
                            res.LocalBlockers.Add("Plusieurs instances de splintercell3.exe ouvertes sur ton PC (" + l.LiveGameProcCount + ") !");
                        if (l.LiveEnhancedLoaded || l.LiveNetVerPatchedByEnhanced)
                            res.LocalBlockers.Add("EnhancedSCCT CHARGE EN MEMOIRE sur ton PC (lobby grise !) — ferme le jeu et relance via 1 + 3 !");
                        else if (l.LiveNetVerReadOk && !l.LiveNetVerOk)
                            res.LocalBlockers.Add("NetVersion non stock sur ton PC (" + l.LiveNetVerStr + ") — attendu 1.05.157 !");
                        if (l.LiveRemasterLoaded)
                            res.LocalBlockers.Add("Remaster AVIFIL32 charge en memoire sur ton PC — ferme le jeu et clique 1. Preparer !");
                        if (!l.LiveModulesScanned)
                            res.LocalBlockers.Add("Scan des modules charges impossible sur ton PC !");
                        if (!l.LiveValid)
                            res.LocalBlockers.Add("Telemetrie live invalide sur ton PC !");
                        else
                        {
                            if (!l.LiveAllHooksOk)
                                res.LocalBlockers.Add("Tes hooks enhancer sont INACTIFS (" + l.LiveHooksCount + "/3) — clique bouton 3 !");
                            if (string.IsNullOrEmpty(l.LiveBindIp) || l.LiveBindIp == "0.0.0.0")
                                res.LocalBlockers.Add("Ton BindIP live est 0.0.0.0 — relance via bouton 3 !");
                            else if (!RadminHelper.IsRadminIp(l.LiveBindIp))
                                res.LocalBlockers.Add("Ton BindIP live (" + l.LiveBindIp + ") n'est PAS une IP Radmin 26.x.x.x !");
                            else if (!string.IsNullOrEmpty(lAdIp) && l.LiveBindIp != lAdIp)
                                res.LocalBlockers.Add("Ton BindIP live (" + l.LiveBindIp + ") != adapter_ip (" + lAdIp + ") !");

                            if (l.InjectUnicast)
                            {
                                if (!l.LiveCaveEnabled)
                                    res.LocalBlockers.Add("Cave unicast OFF sur ton PC alors que inject_unicast=ON — relance via bouton 3 !");
                                else if (!string.IsNullOrEmpty(rAdIp) && l.LiveCaveIp != rAdIp)
                                    res.CrossBlockers.Add("Ton live_cave_ip (" + l.LiveCaveIp + ") != IP Radmin ami (" + rAdIp + ") !");
                            }
                            else if (l.LiveCaveEnabled)
                            {
                                res.LocalBlockers.Add("Cave unicast ON sur ton PC alors que inject_unicast=OFF — reclique bouton 3 !");
                            }

                            if (l.WidescreenFixInstalled && !l.LiveWsfLoaded)
                                res.LocalBlockers.Add("WidescreenFix.asi non charge en memoire sur ton PC !");
                        }
                    }

                    if (rRunning)
                    {
                        if (!r.ContainsKey("live_mods_ok") || Get(r, "live_mods_ok") != "1")
                            res.RemoteBlockers.Add("Scan des modules charges impossible/absent chez l'ami !");

                        string rProcsStr;
                        int rProcs = 1;
                        if (r.TryGetValue("live_procs", out rProcsStr) && int.TryParse(rProcsStr, out rProcs) && rProcs > 1)
                            res.RemoteBlockers.Add("Plusieurs instances de splintercell3.exe ouvertes chez l'ami (" + rProcs + ") !");

                        string rEnh, rNvEnh;
                        bool rHasEnh = (r.TryGetValue("live_enhanced", out rEnh) && rEnh == "1")
                            || (r.TryGetValue("live_netver_enh", out rNvEnh) && rNvEnh == "1");
                        if (rHasEnh)
                            res.RemoteBlockers.Add("EnhancedSCCT CHARGE EN MEMOIRE chez l'ami (lobby grise !) — il doit fermer le jeu et relancer via 1 + 3 !");
                        else if (!r.ContainsKey("live_netver_read") || Get(r, "live_netver_read") != "1")
                            res.RemoteBlockers.Add("NetVersion non lue/absente chez l'ami !");
                        else if (Get(r, "live_netver_ok") != "1")
                            res.RemoteBlockers.Add("NetVersion non stock chez l'ami (" + Get(r, "live_netver") + ") — attendu 1.05.157 !");

                        string rRemLive;
                        if (r.TryGetValue("live_remaster", out rRemLive) && rRemLive == "1")
                            res.RemoteBlockers.Add("Remaster AVIFIL32 charge en memoire chez l'ami !");

                        if (!r.ContainsKey("live_valid") || Get(r, "live_valid") != "1")
                            res.RemoteBlockers.Add("Telemetrie live invalide/absente chez l'ami !");

                        if (!r.ContainsKey("live_hook") || Get(r, "live_hook") != "1")
                            res.RemoteBlockers.Add("Hooks enhancer INACTIFS/absents chez l'ami (" + Get(r, "live_hooks") + "/3) — il doit cliquer bouton 3 !");

                        string rBindRaw = Get(r, "live_bind").Trim();
                        string rBind = RadminHelper.CanonicalIp(rBindRaw);
                        if (string.IsNullOrEmpty(rBind)) rBind = rBindRaw;
                        if (string.IsNullOrEmpty(rBind) || rBind == "0.0.0.0")
                            res.RemoteBlockers.Add("BindIP live de l'ami = 0.0.0.0 — il doit relancer via bouton 3 !");
                        else if (!RadminHelper.IsRadminIp(rBind))
                            res.RemoteBlockers.Add("BindIP live de l'ami (" + rBind + ") n'est PAS une IP Radmin 26.x.x.x !");
                        else if (!string.IsNullOrEmpty(rAdIp) && rBind != rAdIp)
                            res.RemoteBlockers.Add("BindIP live de l'ami (" + rBind + ") != adapter_ip ami (" + rAdIp + ") !");

                        string rCave = Get(r, "live_cave");
                        string rCaveIpRaw = Get(r, "live_cave_ip").Trim();
                        string rCaveIp = RadminHelper.CanonicalIp(rCaveIpRaw);
                        if (string.IsNullOrEmpty(rCaveIp)) rCaveIp = rCaveIpRaw;
                        if (rUnicast)
                        {
                            if (rCave != "1")
                                res.RemoteBlockers.Add("Cave unicast OFF chez l'ami alors que inject_unicast=ON !");
                            else if (!string.IsNullOrEmpty(lAdIp) && rCaveIp != lAdIp)
                                res.CrossBlockers.Add("live_cave_ip de l'ami (" + rCaveIp + ") != ton IP Radmin (" + lAdIp + ") !");
                        }
                        else if (rCave == "1")
                        {
                            res.RemoteBlockers.Add("Cave unicast ON chez l'ami alors que inject_unicast=OFF !");
                        }

                        if (Get(r, "wsf_ok") == "1" && (!r.ContainsKey("live_wsf") || Get(r, "live_wsf") != "1"))
                            res.RemoteBlockers.Add("WidescreenFix.asi non charge/absent en memoire chez l'ami !");
                    }

                    string rTickStr;
                    int rTick = 0;
                    bool hasRTick = r.TryGetValue("live_tick", out rTickStr) && int.TryParse(rTickStr, out rTick) && rTick > 0;
                    if (l.GameRunning && rRunning && l.LiveValid && hasRTick)
                    {
                        if (l.LiveTickHz != 0 && l.LiveTickHz != rTick)
                            res.CrossBlockers.Add("TickHz LIVE different (toi=" + l.LiveTickHz + "Hz, ami=" + rTick + "Hz)");
                        string rDelta;
                        if (r.TryGetValue("live_delta", out rDelta) && rDelta != (l.LiveDeltaPatched ? "1" : "0"))
                            res.CrossBlockers.Add("PeriodDelta LIVE different !");
                    }
                    else if (rRunning && hasRTick)
                    {
                        int expected = (rTick60 == "1") ? 60 : 35;
                        if (rTick != expected)
                            res.RemoteBlockers.Add("TickHz LIVE incoherent chez l'ami (" + rTick + "Hz alors que case 60Hz=" + (rTick60 == "1" ? "ON" : "OFF") + ") !");
                    }
                    else if (l.GameRunning && l.LiveValid && l.LiveTickHz > 0)
                    {
                        int expected = l.Tick60Desired ? 60 : 35;
                        if (l.LiveTickHz != expected)
                            res.LocalBlockers.Add("Ton TickHz LIVE (" + l.LiveTickHz + "Hz) ne correspond pas a ta case 60Hz=" + (l.Tick60Desired ? "ON" : "OFF") + " !");
                    }

                    if (l.GameRunning != rRunning)
                    {
                        res.Infos.Add(l.GameRunning
                            ? "Jeu ferme chez l'ami : lance aussi de son cote pour valider la parite live complete."
                            : "Ton jeu est ferme : lance aussi de ton cote pour valider la parite live complete.");
                    }
                }

                string rLang = Get(r, "audio_lang");
                if (!string.IsNullOrEmpty(rLang) && !string.IsNullOrEmpty(l.AudioLanguage) && !rLang.Equals(l.AudioLanguage, StringComparison.OrdinalIgnoreCase))
                    res.Infos.Add("Langue audio Settings.ini differente (toi=" + l.AudioLanguage + ", ami=" + rLang + ") — geree par les hooks SOUND/SPEECH WAIT.");
            }

            return res;
        }

        static void CompareHash(ParityResult res, string key, string label, string localHash, Dictionary<string, string> r)
        {
            string remoteHash;
            bool hasKey = r.TryGetValue(key, out remoteHash);
            if (string.IsNullOrEmpty(localHash))
            {
                res.LocalBlockers.Add(label + " absent/illisible sur ton PC");
                return;
            }
            if (!hasKey || string.IsNullOrEmpty(remoteHash))
            {
                res.RemoteBlockers.Add(label + " absent/illisible chez l'ami");
                return;
            }
            if (!localHash.Equals(remoteHash, StringComparison.OrdinalIgnoreCase))
                res.CrossBlockers.Add(label + " different (toi=" + localHash + ", ami=" + remoteHash + ")");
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
            bool nvStock = (nv[0] == 0x8B && nv[1] == 0x0D);
            if (!nvStock) { error = "signature NetVersion non stock (EnhancedSCCT ?) — ecriture refusee"; return false; }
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
            if (pre.LiveEnhancedLoaded || pre.NetVerPatchedByEnhanced || !pre.NetVerReadOk || !pre.NetVerOk)
            {
                error = "EnhancedSCCT/NetVersion non stock ou illisible en memoire — patch 60 Hz refuse.";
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
            if (pre.LiveEnhancedLoaded || pre.NetVerPatchedByEnhanced || !pre.NetVerReadOk || !pre.NetVerOk)
            {
                error = "EnhancedSCCT/NetVersion non stock ou illisible en memoire — restauration 35 Hz refusee.";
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

                bool okCave = ReadExact(hProc, (uint)(Constants.OnlineCaveEnabledVa + d), b1);
                if (okCave) s.CaveEnabled = (b1[0] == 1);

                bool okTick = ReadExact(hProc, (uint)(Constants.CoopSettersVa + Constants.CoopMaxTickRateOffset + d), b1);
                if (okTick) s.TickHz = b1[0];

                byte[] b4 = new byte[4];
                bool okBind = ReadExact(hProc, (uint)(Constants.LocalBindIpVa + d), b4);
                if (okBind) s.BindIp = new IPAddress(b4).ToString();

                bool okCaveIp = ReadExact(hProc, (uint)(Constants.OnlineCaveIpVa + d), b4);
                if (okCaveIp) s.CaveIp = new IPAddress(b4).ToString();
                if (ReadExact(hProc, (uint)(Constants.LanPeerVa + d), b4)) s.LanPeerIp = new IPAddress(b4).ToString();

                byte[] pd = BuildPeriodDelta(Constants.GetNetDeltaOrig);
                byte[] dl = new byte[pd.Length];
                bool okDelta = ReadExact(hProc, (uint)(Constants.GetNetDeltaTimeVa + d), dl);
                if (okDelta) s.DeltaPatched = dl.SequenceEqual(pd);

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

                s.Valid = okTrace && okSound && okSpeech && okBind && okTick && okCave && okCaveIp && okDelta && s.NetVerReadOk;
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
        RadioButton rbRoleHost;
        RadioButton rbRoleClient;
        CheckBox chkInjectUnicast;
        CheckBox chkTick60;
        CheckBox chkForceLaunch;
        CheckBox chkLiveLog;
        Button btnBrowse;
        Button btnPrepare;
        Button btnStartSteam;
        Button btnInstallWsf;
        Button btnCopyReport;
        Button btnRestore;
        Button btnTestPeer;
        Button btnLaunchOrAttach;
        Button btnHostCode;
        Button btnJoinCode;
        ListView lvChecks;
        RichTextBox rtbLog;
        Label lblStatus;
        Label lblReadyBanner;
        Label lblRadminBadge;
        Label lblPortsBadge;
        Label lblRoleGuide;
        Label lblLiveTelemetry;

        readonly object snapLock = new object();
        readonly object peerLock = new object();
        readonly object probeLock = new object();
        readonly object enhancerLock = new object();
        readonly object logFileLock = new object();
        readonly object logRingLock = new object();
        readonly List<string> recentLogs = new List<string>();
        readonly HashSet<string> detectedDesyncDumps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        CancellationTokenSource cts = new CancellationTokenSource();

        ClientConfig config = new ClientConfig();
        LocalSnapshot currentSnap = new LocalSnapshot();
        ParityAndProbeNode parityNode;
        PortProbeReport lastProbeReport;
        Dictionary<string, string> lastPeerSnap;
        DateTime lastPeerSeenUtc = DateTime.MinValue;
        long lastPeerRttMs = -1;
        string lastPeerIpStr = "";
        int consecutivePeerFails = 0;
        bool hadPeerContact = false;
        volatile bool radminAlertActive = false;
        volatile bool launchingOrAttaching = false;

        volatile bool serverRunning = true;
        bool initializing = true;
        int busyFlag = 0;
        volatile bool tick60Desired = false;
        volatile bool liveLogActive = true;
        volatile string selectedAdapterIp = "";
        volatile string selectedAdapterName = "";
        volatile string currentFriendIp = "";
        volatile bool currentInjectUnicast = true;
        volatile string currentRole = Constants.RoleHost;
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
            Text = "SCCT Chaos Theory — Co-op First Try v" + Constants.ClientVersion + " (Radmin VPN)";
            Size = new Size(1000, 900);
            MinimumSize = new Size(960, 860);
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
                    currentFriendIp = (config.FriendIp ?? "").Trim();
                    chkInjectUnicast.Checked = config.InjectUnicast;
                    currentInjectUnicast = config.InjectUnicast;
                    chkTick60.Checked = config.Tick60;
                    tick60Desired = config.Tick60;
                    currentRole = Constants.NormalizeRole(config.Role);
                    if (currentRole == Constants.RoleClient) rbRoleClient.Checked = true;
                    else rbRoleHost.Checked = true;

                    RefreshAdapters(config.AdapterIp, true);
                    ResetLiveLogFile(detected);
                    StartParityListener();
                    StartContinuousParitySync();
                    StartLiveStatsMonitor();
                    UpdateRoleGuideAndBanner();

                    Log("SCCT Co-op First Try v" + Constants.ClientVersion + " (Radmin VPN 2/2) pret.");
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
                try { if (parityNode != null) parityNode.Dispose(); } catch { }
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

        PortProbeReport GetProbeReport()
        {
            lock (probeLock)
            {
                if (lastProbeReport != null && lastProbeReport.Tested && !GameChecker.IsProcessRunning("splintercell3"))
                {
                    if ((DateTime.UtcNow - lastProbeReport.TimestampUtc).TotalMinutes > 15.0)
                        lastProbeReport = null;
                }
                return lastProbeReport;
            }
        }

        void SetProbeReport(PortProbeReport report)
        {
            lock (probeLock) lastProbeReport = report;
        }

        void InvalidatePortProbe(string reason)
        {
            bool had = false;
            lock (probeLock)
            {
                if (lastProbeReport != null && lastProbeReport.Tested)
                {
                    had = true;
                    lastProbeReport = null;
                }
            }
            if (had)
            {
                Log("[INFO] Resultat sondes ports invalide (" + reason + ") : relance '2. Tester parite & ports'.");
                SafeUi(() =>
                {
                    if (lblPortsBadge != null && !lblPortsBadge.IsDisposed)
                    {
                        lblPortsBadge.Text = "Ports UDP : non testes";
                        lblPortsBadge.ForeColor = TextMuted;
                    }
                });
            }
        }

        LocalSnapshot BuildContextualSnap(bool refreshLive)
        {
            var probe = GetProbeReport();
            var baseSnap = GetSnap();
            if (refreshLive)
                return baseSnap.CloneWithFreshLive(tick60Desired, selectedAdapterIp, selectedAdapterName, currentFriendIp, currentInjectUnicast, currentRole, probe, true);
            return baseSnap.WithRuntimeContext(selectedAdapterIp, selectedAdapterName, currentFriendIp, currentInjectUnicast, tick60Desired, currentRole, probe);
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
            var header = new Panel { Dock = DockStyle.Top, Height = 86, BackColor = PanelDark, Padding = new Padding(16, 8, 16, 8) };
            var lblTitle = new Label
            {
                Text = "SPLINTER CELL: CHAOS THEORY — CO-OP FIRST TRY v" + Constants.ClientVersion + " (RADMIN VPN)",
                Font = new Font("Segoe UI", 12.2f, FontStyle.Bold),
                ForeColor = AccentGreen,
                AutoSize = true,
                Location = new Point(16, 7)
            };
            lblReadyBanner = new Label
            {
                Text = "Joueur 1 (Toi) : EN COURS  |  Joueur 2 (Ami) : EN ATTENTE  |  VERIFICATION...",
                Font = new Font("Segoe UI", 9.6f, FontStyle.Bold),
                ForeColor = WarnAmber,
                AutoSize = true,
                Location = new Point(17, 33)
            };
            lblStatus = new Label
            {
                Text = "Initialisation...",
                Font = new Font("Segoe UI", 8.9f),
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(17, 58)
            };
            header.Controls.Add(lblTitle);
            header.Controls.Add(lblReadyBanner);
            header.Controls.Add(lblStatus);

            var body = new Panel { Dock = DockStyle.Fill };
            Controls.Add(body);
            Controls.Add(header);

            var lblDir = new Label { Text = "Dossier du jeu :", Location = new Point(14, 14), AutoSize = true, ForeColor = TextMuted };
            txtGameDir = new TextBox { Location = new Point(120, 11), Width = 740, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            btnBrowse = MakeButton("Parcourir...", 870, 10, 100, 25, Color.FromArgb(45, 55, 60));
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
                Location = new Point(14, 42),
                Width = 956,
                Height = 250,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                BackColor = PanelDark,
                ForeColor = TextLight,
                BorderStyle = BorderStyle.FixedSingle,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            lvChecks.Columns.Add("Verification locale (etat propre coop)", 265);
            lvChecks.Columns.Add("Statut", 115);
            lvChecks.Columns.Add("Detail", 552);
            lvChecks.UseCompatibleStateImageBehavior = false;
            body.Controls.Add(lvChecks);

            btnPrepare = MakeButton("1. Preparer / Reparer (Clean + INI)", 14, 300, 248, 34, AccentGreen, Color.FromArgb(12, 20, 14));
            btnPrepare.Font = new Font("Segoe UI", 9.3f, FontStyle.Bold);
            btnPrepare.Click += async (s, e) => await RunLocalCheckAsync(true);

            btnStartSteam = MakeButton("Ouvrir Steam", 270, 300, 112, 34, Color.FromArgb(45, 70, 95));
            btnStartSteam.Click += (s, e) =>
            {
                try { Process.Start("steam://open/main"); Log("Ouverture de Steam (ne clique PAS Jouer dans Steam : utilise le bouton 3 ici)."); }
                catch (Exception ex) { Log("Erreur Steam : " + ex.Message); }
            };

            btnInstallWsf = MakeButton("Fix Focus (Borderless) [Rec.]", 390, 300, 204, 34, Color.FromArgb(55, 80, 95));
            btnInstallWsf.Click += async (s, e) => await InstallWsfAsync();

            btnCopyReport = MakeButton("Copier rapport (2 joueurs)", 602, 300, 204, 34, Color.FromArgb(65, 72, 96));
            btnCopyReport.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnCopyReport.Click += (s, e) => CopyDiagnosticReport();

            btnRestore = MakeButton("Restaurer backups", 814, 300, 156, 34, Color.FromArgb(85, 50, 50));
            btnRestore.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnRestore.Click += async (s, e) => await RestoreAsync();

            body.Controls.AddRange(new Control[] { btnPrepare, btnStartSteam, btnInstallWsf, btnCopyReport, btnRestore });

            var grpNet = new GroupBox
            {
                Text = " Reseau Radmin VPN && Lancement Coop (UDP 9106 / 9100 / 9103 / 9104) ",
                Location = new Point(14, 342),
                Width = 956,
                Height = 236,
                ForeColor = AccentGreen,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            body.Controls.Add(grpNet);

            var lblAd = new Label { Text = "Carte reseau (bind) :", Location = new Point(14, 28), AutoSize = true, ForeColor = TextLight };
            cmbAdapter = new ComboBox { Location = new Point(148, 24), Width = 445, DropDownStyle = ComboBoxStyle.DropDownList, BackColor = PanelDark, ForeColor = TextLight };
            cmbAdapter.SelectedIndexChanged += (s, e) =>
            {
                var sel = cmbAdapter.SelectedItem as AdapterChoice;
                string newIp = sel != null ? sel.Ip : "";
                string newName = sel != null ? sel.Name : "";
                bool changed = !string.Equals(newIp, selectedAdapterIp, StringComparison.Ordinal);
                selectedAdapterIp = newIp;
                selectedAdapterName = newName;
                if (changed && !initializing) InvalidatePortProbe("carte reseau modifiee");
                SaveConfigFromUi();
                UpdateRadminBadge();
                UpdateRoleGuideAndBanner();
            };
            var btnRefreshNet = MakeButton("Actualiser", 601, 23, 88, 26, Color.FromArgb(45, 55, 60));
            btnRefreshNet.Click += (s, e) =>
            {
                RefreshAdapters("", true);
                UpdateRadminBadge();
                UpdateRoleGuideAndBanner();
            };
            lblRadminBadge = new Label
            {
                Text = "Radmin : verification...",
                Location = new Point(698, 28),
                Width = 246,
                AutoEllipsis = true,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.6f, FontStyle.Bold),
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };

            var lblFriend = new Label { Text = "IP Radmin ami :", Location = new Point(14, 62), AutoSize = true, ForeColor = TextLight };
            txtFriendIp = new TextBox { Location = new Point(148, 59), Width = 158, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            txtFriendIp.TextChanged += (s, e) =>
            {
                string val = txtFriendIp.Text.Trim();
                if (!string.Equals(val, currentFriendIp, StringComparison.Ordinal))
                {
                    currentFriendIp = val;
                    if (!initializing)
                    {
                        InvalidatePortProbe("IP ami modifiee");
                        lock (peerLock)
                        {
                            hadPeerContact = false;
                            consecutivePeerFails = 0;
                        }
                    }
                    UpdateRoleGuideAndBanner();
                }
            };
            txtFriendIp.Leave += (s, e) => SaveConfigFromUi();

            btnTestPeer = MakeButton("2. Tester parite && ports", 314, 57, 205, 28, Color.FromArgb(45, 95, 80));
            btnTestPeer.Click += async (s, e) => await TestPeerAsync();

            btnLaunchOrAttach = MakeButton("3. LANCER / ATTACHER LE COOP", 542, 56, 398, 46, AccentGreen, Color.FromArgb(12, 20, 14));
            btnLaunchOrAttach.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
            btnLaunchOrAttach.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnLaunchOrAttach.Click += async (s, e) => await LaunchOrAttachAsync();

            var lblRole = new Label { Text = "Role :", Location = new Point(14, 94), AutoSize = true, ForeColor = TextLight };
            rbRoleHost = new RadioButton { Text = "Hote (Cree)", Location = new Point(70, 92), AutoSize = true, Checked = true, ForeColor = TextLight };
            rbRoleClient = new RadioButton { Text = "Client (Rejoint)", Location = new Point(178, 92), AutoSize = true, ForeColor = TextLight };
            EventHandler roleChanged = (s, e) =>
            {
                currentRole = rbRoleClient.Checked ? Constants.RoleClient : Constants.RoleHost;
                SaveConfigFromUi();
                UpdateRoleGuideAndBanner();
            };
            rbRoleHost.CheckedChanged += roleChanged;
            rbRoleClient.CheckedChanged += roleChanged;

            lblPortsBadge = new Label
            {
                Text = "Ports UDP : non testes",
                Location = new Point(314, 94),
                Width = 220,
                AutoEllipsis = true,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold)
            };

            lblRoleGuide = new Label
            {
                Text = "Hote : Coop -> Enhanced Coop -> Creer une partie",
                Location = new Point(14, 118),
                Width = 926,
                Height = 20,
                ForeColor = AccentGreen,
                Font = new Font("Segoe UI", 8.9f, FontStyle.Bold),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };

            chkInjectUnicast = new CheckBox
            {
                Text = "Forcer decouverte unicast vers IP ami (recommande ON)",
                Location = new Point(14, 141),
                AutoSize = true,
                Checked = true,
                ForeColor = TextLight
            };
            chkInjectUnicast.CheckedChanged += (s, e) =>
            {
                currentInjectUnicast = chkInjectUnicast.Checked;
                SaveConfigFromUi();
                UpdateRoleGuideAndBanner();
            };

            chkForceLaunch = new CheckBox
            {
                Text = "Forcer lancement sans parite 2/2 (debug)",
                Location = new Point(610, 141),
                AutoSize = true,
                Checked = false,
                ForeColor = WarnAmber,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };

            chkTick60 = new CheckBox
            {
                Text = "Optionnel : debrider Coop 60 Hz (OFF = 35 Hz vanilla stable ; les 2 joueurs doivent matcher)",
                Location = new Point(14, 165),
                AutoSize = true,
                Checked = false,
                ForeColor = WarnAmber
            };
            chkTick60.CheckedChanged += (s, e) =>
            {
                tick60Desired = chkTick60.Checked;
                SetSnap(GetSnap().WithTick60Desired(tick60Desired));
                SaveConfigFromUi();
                UpdateRoleGuideAndBanner();
            };

            var lblFallback = new Label { Text = "Secours Code ami :", Location = new Point(14, 196), AutoSize = true, ForeColor = TextMuted };
            btnHostCode = MakeButton("Host (Code)", 148, 192, 108, 25, Color.FromArgb(50, 62, 70));
            btnHostCode.Click += async (s, e) => await LaunchOnlineModeAsync(true);
            txtFriendCode = new TextBox { Location = new Point(264, 194), Width = 80, CharacterCasing = CharacterCasing.Upper, MaxLength = 5, BackColor = PanelDark, ForeColor = TextLight, BorderStyle = BorderStyle.FixedSingle };
            btnJoinCode = MakeButton("Join Code", 352, 192, 92, 25, Color.FromArgb(50, 62, 70));
            btnJoinCode.Click += async (s, e) => await LaunchOnlineModeAsync(false);

            chkLiveLog = new CheckBox
            {
                Text = "Log stats live (scct_live_stats.log)",
                Location = new Point(610, 195),
                AutoSize = true,
                Checked = true,
                ForeColor = TextMuted,
                Anchor = AnchorStyles.Top | AnchorStyles.Right
            };
            chkLiveLog.CheckedChanged += (s, e) => { liveLogActive = chkLiveLog.Checked; };

            grpNet.Controls.AddRange(new Control[] {
                lblAd, cmbAdapter, btnRefreshNet, lblRadminBadge,
                lblFriend, txtFriendIp, btnTestPeer, btnLaunchOrAttach,
                lblRole, rbRoleHost, rbRoleClient, lblPortsBadge,
                lblRoleGuide,
                chkInjectUnicast, chkForceLaunch, chkTick60,
                lblFallback, btnHostCode, txtFriendCode, btnJoinCode, chkLiveLog
            });

            lblLiveTelemetry = new Label
            {
                Text = "Live : jeu ferme | Radmin RTT : -",
                Location = new Point(14, 584),
                Width = 956,
                Height = 20,
                ForeColor = TextMuted,
                BackColor = PanelDark,
                Font = new Font("Consolas", 8.6f),
                Padding = new Padding(6, 2, 0, 0),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right
            };
            body.Controls.Add(lblLiveTelemetry);

            rtbLog = new RichTextBox
            {
                Location = new Point(14, 609),
                Width = 956,
                Height = 160,
                ReadOnly = true,
                BackColor = Color.FromArgb(12, 15, 17),
                ForeColor = Color.FromArgb(190, 215, 200),
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.7f),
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
                config.Role = rbRoleClient.Checked ? Constants.RoleClient : Constants.RoleHost;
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
            string line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg;
            lock (logRingLock)
            {
                recentLogs.Add(line);
                if (recentLogs.Count > 60) recentLogs.RemoveAt(0);
            }
            SafeUi(() =>
            {
                if (rtbLog == null || rtbLog.IsDisposed) return;
                rtbLog.AppendText(line + Environment.NewLine);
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

        void RefreshAdapters(string preferredIp, bool forceRadmin)
        {
            var prev = cmbAdapter.SelectedItem as AdapterChoice;
            string wantIp = !string.IsNullOrEmpty(preferredIp) ? preferredIp : (prev != null ? prev.Ip : "");
            var adapters = GameChecker.ListNetworkAdapters();
            cmbAdapter.Items.Clear();

            int radminIdx = -1;
            int prefIdx = -1;
            for (int i = 0; i < adapters.Count; i++)
            {
                cmbAdapter.Items.Add(adapters[i]);
                if (radminIdx < 0 && adapters[i].IsRadmin && RadminHelper.IsRadminIp(adapters[i].Ip)) radminIdx = i;
                if (prefIdx < 0 && !string.IsNullOrEmpty(wantIp) && adapters[i].Ip == wantIp) prefIdx = i;
            }

            int selIdx = 0;
            if (forceRadmin && radminIdx >= 0)
            {
                selIdx = radminIdx;
                if (prefIdx >= 0 && prefIdx != radminIdx && !RadminHelper.IsRadminIp(wantIp))
                    Log("[RADMIN] Bascule automatique depuis " + wantIp + " vers Radmin VPN " + adapters[radminIdx].Ip + ".");
            }
            else if (prefIdx >= 0) selIdx = prefIdx;
            else if (radminIdx >= 0) selIdx = radminIdx;

            if (cmbAdapter.Items.Count > 0)
            {
                cmbAdapter.SelectedIndex = selIdx;
                selectedAdapterIp = adapters[selIdx].Ip;
                selectedAdapterName = adapters[selIdx].Name;
                Log("Carte reseau : " + adapters[selIdx].ToString());
            }
            else
            {
                selectedAdapterIp = "";
                selectedAdapterName = "";
            }
            UpdateRadminBadge();
        }

        void UpdateRadminBadge()
        {
            var rad = RadminHelper.InspectCurrentHost(selectedAdapterIp);
            SafeUi(() =>
            {
                if (lblRadminBadge == null || lblRadminBadge.IsDisposed) return;
                if (rad.Ok)
                {
                    lblRadminBadge.Text = "Radmin OK (" + rad.ServiceState + ")";
                    lblRadminBadge.ForeColor = AccentGreen;
                }
                else
                {
                    lblRadminBadge.Text = "Radmin KO (" + rad.ServiceState + ")";
                    lblRadminBadge.ForeColor = BadRed;
                }
            });
        }

        void UpdatePortsBadge(PortProbeReport report)
        {
            SafeUi(() =>
            {
                if (lblPortsBadge == null || lblPortsBadge.IsDisposed) return;
                if (report == null || !report.Tested)
                {
                    lblPortsBadge.Text = "Ports UDP : non testes";
                    lblPortsBadge.ForeColor = TextMuted;
                }
                else if (report.AllOk)
                {
                    lblPortsBadge.Text = "Ports 4/4 OK (" + report.Summary + ")";
                    lblPortsBadge.ForeColor = AccentGreen;
                }
                else
                {
                    lblPortsBadge.Text = "Ports KO : " + report.Summary;
                    lblPortsBadge.ForeColor = BadRed;
                }
            });
        }

        void UpdateRoleGuideAndBanner()
        {
            Dictionary<string, string> peer;
            DateTime seen;
            long rtt;
            lock (peerLock)
            {
                peer = lastPeerSnap != null ? new Dictionary<string, string>(lastPeerSnap, StringComparer.OrdinalIgnoreCase) : null;
                seen = lastPeerSeenUtc;
                rtt = lastPeerRttMs;
            }
            bool peerFresh = (peer != null && (DateTime.UtcNow - seen).TotalSeconds <= 15.0);
            var local = BuildContextualSnap(false);
            var eval = ParityEvaluator.EvaluateDetailed(local, peerFresh ? peer : null);

            string role = Constants.NormalizeRole(currentRole);
            string guide;
            Color guideCol = AccentGreen;
            if (role == Constants.RoleHost)
            {
                guide = "HOTE : une fois pret live (hooks 3/3), va dans Coop -> Enhanced Coop -> Creer.";
                if (peerFresh && Get(peer, "role") == Constants.RoleHost)
                {
                    guide = "CONFLIT ROLE : l'ami est aussi HOTE ! Passe l'un des deux en Client.";
                    guideCol = BadRed;
                }
            }
            else
            {
                bool hostReadyLive = peerFresh
                    && Get(peer, "role") == Constants.RoleHost
                    && Get(peer, "game_running") == "1"
                    && Get(peer, "live_hook") == "1";
                if (hostReadyLive)
                {
                    guide = "CLIENT : Hote pret live ! Coop -> Enhanced Coop -> Rejoindre.";
                    guideCol = AccentGreen;
                }
                else
                {
                    guide = "CLIENT : attendre que l'Hote soit pret live (hooks 3/3), puis Coop -> Enhanced Coop -> Rejoindre.";
                    guideCol = WarnAmber;
                }
            }

            SafeUi(() =>
            {
                if (lblReadyBanner != null && !lblReadyBanner.IsDisposed)
                {
                    string rttTag = (peerFresh && rtt >= 0) ? ("  (" + rtt + " ms)") : "";
                    lblReadyBanner.Text = eval.BannerText + rttTag;
                    if (eval.Parity2Of2Ready) lblReadyBanner.ForeColor = AccentGreen;
                    else if (!eval.PeerConnected) lblReadyBanner.ForeColor = WarnAmber;
                    else lblReadyBanner.ForeColor = BadRed;
                }
                if (lblRoleGuide != null && !lblRoleGuide.IsDisposed)
                {
                    lblRoleGuide.Text = guide;
                    lblRoleGuide.ForeColor = guideCol;
                }
                if (eval.Parity2Of2Ready && lblStatus != null && !lblStatus.IsDisposed && lblStatus.Text != null && lblStatus.Text.StartsWith("PARITE BLOQUEE"))
                {
                    lblStatus.Text = "PARITE 2/2 PRETE — passe a l'etape 3 !";
                    lblStatus.ForeColor = AccentGreen;
                }
            });
        }

        void UpdatePeerCache(IPAddress srcIp, Dictionary<string, string> peerMap, long rttMs)
        {
            if (peerMap == null || peerMap.Count == 0) return;
            lock (peerLock)
            {
                lastPeerSnap = peerMap;
                lastPeerSeenUtc = DateTime.UtcNow;
                if (rttMs >= 0) lastPeerRttMs = rttMs;
                lastPeerIpStr = srcIp != null ? srcIp.ToString() : "";
                consecutivePeerFails = 0;
                hadPeerContact = true;
            }
            if (radminAlertActive)
            {
                radminAlertActive = false;
                Log("[RADMIN] Contact UDP 9106 retabli avec " + (srcIp != null ? srcIp.ToString() : "ami") + ".");
            }
            UpdateRoleGuideAndBanner();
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

        bool IsGameOrEnhancerActiveNow()
        {
            return GameChecker.IsProcessRunning("splintercell3") || IsAnyEnhancerRunning();
        }

        void StartParityListener()
        {
            parityNode = new ParityAndProbeNode(
                IPAddress.Any,
                Constants.CoopUdpPorts,
                () => BuildContextualSnap(true),
                () => launchingOrAttaching || IsGameOrEnhancerActiveNow(),
                (srcIp, peerMap) =>
                {
                    string wantFriend = RadminHelper.CanonicalIp(currentFriendIp);
                    if (string.IsNullOrEmpty(wantFriend) || srcIp.ToString() == wantFriend)
                        UpdatePeerCache(srcIp, peerMap, -1);
                },
                (nonce, srcIp, summary) =>
                {
                    string wantFriend = RadminHelper.CanonicalIp(currentFriendIp);
                    if (string.IsNullOrEmpty(wantFriend) || srcIp.ToString() != wantFriend) return;
                    var committed = new PortProbeReport
                    {
                        Tested = true,
                        AllOk = true,
                        LocalIp = selectedAdapterIp,
                        PeerIp = srcIp.ToString(),
                        TimestampUtc = DateTime.UtcNow,
                        Summary = summary,
                        BlockedDetails = ""
                    };
                    SetProbeReport(committed);
                    UpdatePortsBadge(committed);
                    UpdateRoleGuideAndBanner();
                    Log("[PORTS] Validation bidirectionnelle recue depuis " + srcIp + " : 4/4 OK (" + summary + ").");
                },
                Log,
                () => RadminHelper.CanonicalIp(currentFriendIp));

            string err;
            if (parityNode.Start(out err))
                Log("Ecoute parite/sondes UDP " + Constants.ParityPort + " active (9100/9103/9104 ouverts uniquement pendant le test).");
            else
                Log("Avertissement UDP " + Constants.ParityPort + " : " + err);
        }

        void StartContinuousParitySync()
        {
            Task.Run(async () =>
            {
                while (serverRunning && !cts.IsCancellationRequested)
                {
                    if (cts.Token.WaitHandle.WaitOne(3000)) break;
                    if (Interlocked.CompareExchange(ref busyFlag, 0, 0) != 0) continue;
                    try
                    {
                        string fIpStr = (currentFriendIp ?? "").Trim();
                        IPAddress fIp;
                        if (string.IsNullOrEmpty(fIpStr) || !RadminHelper.TryParseStrictIpv4(fIpStr, out fIp))
                        {
                            UpdateRoleGuideAndBanner();
                            continue;
                        }
                        if (parityNode == null) continue;

                        IPAddress bindIp = null;
                        if (!string.IsNullOrEmpty(selectedAdapterIp)) RadminHelper.TryParseStrictIpv4(selectedAdapterIp, out bindIp);
                        if (bindIp != null && !RadminHelper.IsRadminIp(selectedAdapterIp) && GameChecker.IsProcessRunning("splintercell3"))
                        {
                            if (!radminAlertActive)
                            {
                                radminAlertActive = true;
                                AppendLiveLog("[ALERTE RADMIN] Adaptateur actif non-Radmin (" + selectedAdapterIp + ") !");
                                SetStatus("ALERTE RADMIN : adaptateur actif non-Radmin (" + selectedAdapterIp + ") !", BadRed);
                            }
                        }

                        var local = BuildContextualSnap(true);
                        var res = await parityNode.SendParitySyncAsync(bindIp, fIp, local, 1800, cts.Token);
                        if (res.Ok && res.RemoteMap != null)
                        {
                            UpdatePeerCache(fIp, res.RemoteMap, res.RttMs);
                        }
                        else
                        {
                            int failsNow = 0;
                            bool hadContact;
                            lock (peerLock)
                            {
                                hadContact = hadPeerContact;
                                if (hadContact)
                                {
                                    consecutivePeerFails++;
                                    failsNow = consecutivePeerFails;
                                }
                            }
                            if (hadContact)
                            {
                                if (failsNow >= 3 && !radminAlertActive)
                                {
                                    radminAlertActive = true;
                                    AppendLiveLog("[ALERTE RADMIN] Perte contact UDP 9106 avec " + fIpStr + " (" + failsNow + " echecs).");
                                    SetStatus("ALERTE RADMIN : perte de connexion UDP avec " + fIpStr + " !", BadRed);
                                }
                                UpdateRoleGuideAndBanner();
                            }
                        }
                    }
                    catch { }
                }
            });
        }

        void StartLiveStatsMonitor()
        {
            Task.Run(() =>
            {
                int lastPid = 0;
                int lastHooks = -1;
                uint lastFc = 0;
                DateTime lastFcTime = DateTime.UtcNow;
                string lastSig = "";
                int tickCount = 0;

                while (serverRunning && !cts.IsCancellationRequested)
                {
                    if (cts.Token.WaitHandle.WaitOne(1000)) break;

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
                                    bool isNew;
                                    lock (detectedDesyncDumps) { isNew = detectedDesyncDumps.Add(f); }
                                    if (isNew)
                                    {
                                        AppendLiveLog("[DESYNC DUMP DETECTE] " + f + " — clique 'Copier rapport (2 joueurs)' !");
                                        SetStatus("DESYNC DETECTEE (" + Path.GetFileName(f) + ") — clique 'Copier rapport (2 joueurs)' !", BadRed);
                                    }
                                }
                            }
                        }
                    }
                    catch { }

                    long rttSnapshot;
                    bool peerFresh;
                    lock (peerLock)
                    {
                        rttSnapshot = lastPeerRttMs;
                        peerFresh = (lastPeerSnap != null && (DateTime.UtcNow - lastPeerSeenUtc).TotalSeconds <= 15.0);
                    }
                    string rttTxt = (peerFresh && rttSnapshot >= 0) ? (rttSnapshot + " ms") : "-";

                    var procs = Process.GetProcessesByName("splintercell3");
                    if (procs.Length == 0)
                    {
                        if (lastPid != 0)
                        {
                            AppendLiveLog("[LIVE] Jeu ferme (ancien PID=" + lastPid + ").");
                            lastPid = 0; lastHooks = -1; lastSig = ""; lastFc = 0;
                        }
                        SafeUi(() =>
                        {
                            if (lblLiveTelemetry != null && !lblLiveTelemetry.IsDisposed)
                            {
                                lblLiveTelemetry.Text = "Live : jeu ferme  |  Radmin RTT : " + rttTxt;
                                lblLiveTelemetry.ForeColor = TextMuted;
                            }
                        });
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

                    // Alertes live critiques
                    if (lastHooks == 3 && st.HooksCount < 3)
                    {
                        AppendLiveLog("[ALERTE LIVE] Chute des hooks enhancer : 3/3 -> " + st.HooksCount + "/3 !");
                        SetStatus("ALERTE LIVE : hooks tombes a " + st.HooksCount + "/3 — relance via bouton 3 !", BadRed);
                    }
                    lastHooks = st.HooksCount;

                    string wantBind = selectedAdapterIp;
                    string wantFriend = currentFriendIp;
                    bool driftBind = (!string.IsNullOrEmpty(wantBind) && st.Valid && st.BindIp != "0.0.0.0" && st.BindIp != wantBind);
                    bool driftCave = (currentInjectUnicast && st.Valid && st.CaveEnabled && !string.IsNullOrEmpty(wantFriend) && st.CaveIp != wantFriend);

                    SafeUi(() =>
                    {
                        if (lblLiveTelemetry != null && !lblLiveTelemetry.IsDisposed)
                        {
                            string line = "PID=" + st.Pid
                                + " | hooks=" + st.HooksCount + "/3"
                                + " | bind=" + st.BindIp
                                + " | cave=" + (st.CaveEnabled ? st.CaveIp : "OFF")
                                + " | s38=" + (st.SessionPtr != 0 ? st.SessionState38.ToString() : "-")
                                + " | se=" + st.SyncEnginePtr.ToString("X") + "(r=" + st.NegotiatedRate80 + ")"
                                + " | wf=" + st.WarmupFlag
                                + " | chk=" + st.UserChk0.ToString("X") + "/" + st.UserChk1.ToString("X")
                                + " | RTT=" + rttTxt;
                            lblLiveTelemetry.Text = line;
                            lblLiveTelemetry.ForeColor = (!st.AllHooksOk || st.LiveEnhancedLoaded || st.LiveRemasterLoaded || driftBind || driftCave)
                                ? BadRed : AccentGreen;
                        }
                    });

                    if (liveLogActive)
                    {
                        string sig = st.StateSignature();
                        tickCount++;
                        if (sig != lastSig || (st.SyncEnginePtr != 0 && (tickCount % 3 == 0)) || (tickCount % 15 == 0))
                        {
                            AppendLiveLog((sig != lastSig ? "[LIVE CHG] " : "[LIVE] ") + st.ToShortLine(fps));
                            lastSig = sig;
                        }
                    }
                }
            });
        }

        void CopyDiagnosticReport()
        {
            try
            {
                var local = BuildContextualSnap(true);
                Dictionary<string, string> peer;
                DateTime seen;
                long rtt;
                string peerIpCopy;
                lock (peerLock)
                {
                    peer = lastPeerSnap != null ? new Dictionary<string, string>(lastPeerSnap, StringComparer.OrdinalIgnoreCase) : null;
                    seen = lastPeerSeenUtc;
                    rtt = lastPeerRttMs;
                    peerIpCopy = lastPeerIpStr;
                }
                bool peerFresh = (peer != null && (DateTime.UtcNow - seen).TotalSeconds <= 60.0);
                var eval = ParityEvaluator.EvaluateDetailed(local, peerFresh ? peer : null);
                var probe = GetProbeReport();

                var sb = new StringBuilder();
                sb.AppendLine("=== RAPPORT DIAGNOSTIC 2 JOUEURS — SCCT FIRST TRY v" + Constants.ClientVersion + " ===");
                sb.AppendLine("Genere le : " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                sb.AppendLine("Verdict   : " + eval.BannerText);
                if (peer != null)
                    sb.AppendLine("Contact P2: " + peerIpCopy + " | il y a " + (int)(DateTime.UtcNow - seen).TotalSeconds + " s | RTT=" + (rtt >= 0 ? (rtt + " ms") : "n/a"));
                sb.AppendLine();

                sb.AppendLine("--- RADMIN & PARE-FEU ---");
                sb.AppendLine("P1 (Toi)  : IP=" + local.AdapterIp + " | RadminOk=" + local.RadminOk + " | Svc=" + local.RadminServiceState + " | FwProfile=" + local.FirewallProfile + " | Public=" + local.FirewallPublicActive);
                if (peer != null)
                    sb.AppendLine("P2 (Ami)  : IP=" + Get(peer, "adapter_ip") + " | RadminOk=" + Get(peer, "radmin_ok") + " | Svc=" + Get(peer, "radmin_svc") + " | FwProfile=" + Get(peer, "fw_profile"));
                sb.AppendLine();

                sb.AppendLine("--- SONDES PORTS UDP (9106 / 9100 / 9103 / 9104) ---");
                if (probe != null && probe.Tested)
                {
                    sb.AppendLine("AllOk=" + probe.AllOk + " | " + probe.LocalIp + " <-> " + probe.PeerIp + " | Summary=" + probe.Summary);
                    if (probe.Entries.Count > 0) sb.Append(probe.FormatTable());
                    if (!string.IsNullOrEmpty(probe.BlockedDetails)) sb.AppendLine("Blocages : " + probe.BlockedDetails);
                }
                else
                {
                    sb.AppendLine("Non executees ou invalidees.");
                }
                sb.AppendLine();

                sb.AppendLine("--- BLOCAGES & INFOS ---");
                foreach (var b in eval.LocalBlockers) sb.AppendLine("  [P1] " + b);
                foreach (var b in eval.RemoteBlockers) sb.AppendLine("  [P2] " + b);
                foreach (var b in eval.CrossBlockers) sb.AppendLine("  [CROISE] " + b);
                foreach (var i in eval.Infos) sb.AppendLine("  [INFO] " + i);
                if (eval.AllDiffs.Count == 0 && eval.PeerConnected) sb.AppendLine("  Aucun blocage.");
                sb.AppendLine();

                sb.AppendLine("--- DUMPS DESYNC ---");
                lock (detectedDesyncDumps)
                {
                    if (detectedDesyncDumps.Count == 0) sb.AppendLine("  Aucun scct_desync_dump*.txt detecte.");
                    else foreach (var d in detectedDesyncDumps) sb.AppendLine("  " + d);
                }
                sb.AppendLine();

                sb.AppendLine("--- SNAPSHOT JOUEUR 1 (LOCAL) ---");
                sb.Append(local.ToSummaryText());
                sb.AppendLine();

                sb.AppendLine("--- SNAPSHOT JOUEUR 2 (AMI) ---");
                if (peer != null)
                {
                    foreach (var kv in peer.OrderBy(k => k.Key))
                        sb.AppendLine(kv.Key + "=" + kv.Value);
                }
                else sb.AppendLine("  (aucune donnee recue)");
                sb.AppendLine();

                sb.AppendLine("--- DERNIERES LIGNES DU JOURNAL ---");
                lock (logRingLock)
                {
                    int start = Math.Max(0, recentLogs.Count - 30);
                    for (int i = start; i < recentLogs.Count; i++) sb.AppendLine(recentLogs[i]);
                }

                Clipboard.SetText(sb.ToString());
                Log("[RAPPORT] Rapport diagnostic 2 joueurs copie dans le presse-papiers.");
                SetStatus("Rapport diagnostic 2 joueurs copie dans le presse-papiers !", AccentGreen);
            }
            catch (Exception ex)
            {
                Log("[ERR] Copie rapport : " + ex.Message);
            }
        }

        async Task InstallWsfAsync()
        {
            if (!TryBeginBusy()) return;
            string gameDir = txtGameDir.Text.Trim();
            string err = "";
            bool ok = false;
            try
            {
                ok = await Task.Run(() =>
                {
                    bool instOk = WidescreenFixHelper.InstallMinimalBorderless(gameDir, null, Log, out err);
                    if (!instOk) return false;
                    string iniErr;
                    if (!IniAuditHelper.Normalize(gameDir, true, true, Log, out iniErr))
                    {
                        err = "Fix Focus installe, mais normalisation INI incomplete : " + iniErr;
                        return false;
                    }
                    return true;
                });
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
                SetStatus("Fix Focus (Borderless) + INI alignes — installe-le aussi chez ton ami !", AccentGreen);
            else
                SetStatus("Echec Fix Focus / INI : " + err, BadRed);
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

                        // 6. Normalisation INI Win10/11 (MAXFPS=60, UseFullscreen=False, StartupFullscreen coherent WSF)
                        bool wsfNow = File.Exists(Path.Combine(sys, Constants.WsfDllRelPath))
                            && File.Exists(Path.Combine(sys, Constants.WsfAsiRelPath))
                            && File.Exists(Path.Combine(sys, Constants.WsfIniRelPath));
                        string iniErr;
                        bool iniOk = IniAuditHelper.Normalize(gameDir, wsfNow, true, Log, out iniErr);
                        if (!iniOk) Log("[WARN] Normalisation INI : " + iniErr);

                        // 7. Regles pare-feu Windows (jeu, enhancer) + elevation UAC uniquement si jeu/enhancer/INI manquent
                        var fw = GameChecker.CollectSnapshot(gameDir, true);
                        bool needElev = (!fw.FirewallGameOk && File.Exists(exePath)) || !fw.FirewallEnhancerOk || !iniOk;
                        if (needElev)
                        {
                            Log("Configuration du pare-feu Windows / INI admin...");
                            if (FirewallHelper.IsAdmin())
                            {
                                bool o1 = File.Exists(exePath) && FirewallHelper.AddAllowRules(exePath, "SCCT FirstTry - Game");
                                bool o2 = FirewallHelper.AddAllowRules(enhExe, "SCCT FirstTry - Enhancer");
                                bool o3 = FirewallHelper.AddAllowRules(Application.ExecutablePath, "SCCT FirstTry - Parity");
                                Log((o1 && o2 && o3) ? "Regles pare-feu ajoutees." : "Echec partiel pare-feu.");
                            }
                            else
                            {
                                try
                                {
                                    var psi = new ProcessStartInfo(Application.ExecutablePath, "--fix-firewall \"" + gameDir + "\"") { Verb = "runas", UseShellExecute = true };
                                    using (var p = Process.Start(psi))
                                    {
                                        if (p != null && p.WaitForExit(30000) && p.ExitCode == 0) Log("Regles pare-feu + INI appliques via UAC.");
                                        else Log("UAC refuse ou echoue.");
                                    }
                                }
                                catch (System.ComponentModel.Win32Exception)
                                {
                                    Log("UAC annule par l'utilisateur — les regles pare-feu jeu/enhancer existantes sont conservees.");
                                }
                            }
                        }
                    }

                    var snap = GameChecker.CollectSnapshot(gameDir, true);
                    snap = snap.WithRuntimeContext(selectedAdapterIp, selectedAdapterName, currentFriendIp, currentInjectUnicast, tick60Desired, currentRole, GetProbeReport());
                    SetSnap(snap);

                    bool allPkgsOk = !string.IsNullOrEmpty(snap.EchelonHash) && !string.IsNullOrEmpty(snap.EngineHash)
                        && !string.IsNullOrEmpty(snap.CoreHash) && !string.IsNullOrEmpty(snap.EchelonMenusHash)
                        && !string.IsNullOrEmpty(snap.EchelonCharacterHash) && !string.IsNullOrEmpty(snap.EchelonIngredientHash)
                        && !string.IsNullOrEmpty(snap.EchelonPatternHash);

                    AddCheckRow("Radmin VPN (obligatoire)",
                        snap.RadminOk ? "OK" : "BLOQUE",
                        snap.RadminDetail,
                        snap.RadminOk ? AccentGreen : BadRed);
                    AddCheckRow("Dossier du jeu", snap.GameFound ? "OK" : "ERREUR", snap.GameDir, snap.GameFound ? AccentGreen : BadRed);
                    AddCheckRow("Enhancer v" + Constants.EnhancerVersion,
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "OK" : "ERREUR",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? "Officiel v1.3.0 (SHA-256 OK)" : "Absent/invalide — clique 1. Preparer",
                        (snap.EnhancerPresent && snap.EnhancerHashOk) ? AccentGreen : BadRed);
                    AddCheckRow("Patch coop + cartes solo",
                        (snap.ModVersion == Constants.EnhancerVersion && snap.CoopMapCount >= 11) ? "OK" : "ERREUR",
                        "v" + snap.ModVersion + " | " + snap.CoopMapCount + " cartes *_COOP.scl (SHA " + snap.MapsHash + ")",
                        (snap.ModVersion == Constants.EnhancerVersion && snap.CoopMapCount >= 11) ? AccentGreen : BadRed);
                    AddCheckRow("Packages coop (7 .u)",
                        allPkgsOk ? "OK" : "ERREUR",
                        "Core=" + snap.CoreHash + " Echelon=" + snap.EchelonHash + " Engine=" + snap.EngineHash + " Menus=" + snap.EchelonMenusHash + " Char=" + snap.EchelonCharacterHash + " Ingr=" + snap.EchelonIngredientHash + " Pat=" + snap.EchelonPatternHash,
                        allPkgsOk ? AccentGreen : BadRed);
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
                    AddCheckRow("Config INI jeu (Win10/11 + 60 FPS)",
                        snap.IniAuditOk ? "OK" : "A NORMALISER",
                        snap.IniAuditOk ? "MAXFPS=60, UseFullscreen=False, mode fenetre/WSF coherent" : snap.IniIssues,
                        snap.IniAuditOk ? AccentGreen : WarnAmber);
                    AddCheckRow("Anti-Crash Focus (WidescreenFix)",
                        snap.WidescreenFixInstalled ? (snap.WidescreenFixBorderless ? "OK (Borderless)" : "PARTIEL") : "RECOMMANDE",
                        snap.WidescreenFixInstalled
                            ? ("3 fichiers OK (SHA " + snap.WidescreenFixHash + (snap.WidescreenFixBorderless ? ", borderless)" : ", ini non borderless)"))
                            : "Recommande sur Win10/11 — clique 'Fix Focus (Borderless) [Rec.]'",
                        snap.WidescreenFixInstalled ? (snap.WidescreenFixBorderless ? AccentGreen : WarnAmber) : WarnAmber);
                    AddCheckRow("Pare-feu Windows (3/3)",
                        (snap.FirewallGameOk && snap.FirewallEnhancerOk && snap.FirewallSelfOk) ? "OK" : "A REPARER",
                        "jeu=" + (snap.FirewallGameOk ? "OK" : "KO") + " | enhancer=" + (snap.FirewallEnhancerOk ? "OK" : "KO") + " | parite9106=" + (snap.FirewallSelfOk ? "OK" : "KO") + " | profil=" + snap.FirewallProfile,
                        (snap.FirewallGameOk && snap.FirewallEnhancerOk && snap.FirewallSelfOk) ? (snap.FirewallPublicActive ? WarnAmber : AccentGreen) : BadRed);
                    AddCheckRow("Steam ouvert",
                        snap.SteamRunning ? "OK" : "OUVRIR",
                        snap.SteamRunning ? "Steam est ouvert (lance le jeu via le bouton 3 ici)" : "Clique 'Ouvrir Steam' AVANT le bouton 3",
                        snap.SteamRunning ? AccentGreen : WarnAmber);

                    UpdateRadminBadge();
                    UpdateRoleGuideAndBanner();

                    if (snap.AllLocalOk)
                    {
                        SetStatus("Installation 100% CLEAN + Radmin OK — clique '2. Tester parite & ports' !", AccentGreen);
                        Log("Verification locale : 100% PROPRE.");
                    }
                    else
                    {
                        SetStatus("Clique sur '1. Preparer / Reparer (Clean + INI)' et verifie Radmin VPN.", WarnAmber);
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
            if (!RadminHelper.TryParseStrictIpv4(ipStr, out ip))
            {
                Log("Entre d'abord l'IP Radmin VPN de ton ami (26.x.x.x).");
                SetStatus("IP ami manquante ou invalide.", WarnAmber);
                EndBusy();
                return;
            }
            if (!RadminHelper.IsRadminIp(ipStr))
                Log("[ATTENTION] L'IP ami (" + ipStr + ") n'est pas une IP Radmin VPN (26.x.x.x) !");

            IPAddress bindIp = null;
            if (!string.IsNullOrEmpty(selectedAdapterIp)) RadminHelper.TryParseStrictIpv4(selectedAdapterIp, out bindIp);
            if (bindIp == null || !RadminHelper.IsRadminIp(selectedAdapterIp))
                Log("[ATTENTION] Ta carte selectionnee (" + selectedAdapterIp + ") n'est pas Radmin VPN (26.x.x.x) !");

            string gameDir = txtGameDir.Text.Trim();
            Log("Test complet parite + sondes UDP 9106/9100/9103/9104 vers " + ipStr + "...");

            try
            {
                var local = await Task.Run(() =>
                {
                    var s = GameChecker.CollectSnapshot(gameDir, true);
                    return s.WithRuntimeContext(selectedAdapterIp, selectedAdapterName, ipStr, currentInjectUnicast, tick60Desired, currentRole, GetProbeReport());
                });
                SetSnap(local);

                if (parityNode == null)
                {
                    Log("[ERR] Listener UDP 9106 inactif.");
                    SetStatus("Erreur listener UDP 9106.", BadRed);
                    return;
                }

                // 1. Ping ICMP informatif
                await Task.Run(() =>
                {
                    try
                    {
                        using (var pinger = new Ping())
                        {
                            var pr = pinger.Send(ip, 1500);
                            Log(pr.Status == IPStatus.Success
                                ? ("  [PING] ICMP OK en " + pr.RoundtripTime + " ms")
                                : ("  [PING] Pas de reponse ICMP (" + pr.Status + " — normal si pare-feu bloque ICMP)."));
                        }
                    }
                    catch { }
                });

                // 2. Sondes UDP bidirectionnelles sur les 4 ports (seulement si jeu/enhancer fermes)
                if (!IsGameOrEnhancerActiveNow())
                {
                    Log("  [PORTS] Test bidirectionnel UDP 9106 / 9100 / 9103 / 9104 en cours...");
                    var report = await parityNode.RunBidirectionalPortProbeAsync(bindIp, ip, local.FirewallPublicActive, cts.Token);
                    if (report.BusyGameRunning)
                    {
                        Log("  [PORTS] Ignore : " + report.Error);
                    }
                    else if (!report.Tested)
                    {
                        Log("  [PORTS] Echec : " + report.Error);
                        SetProbeReport(null);
                        UpdatePortsBadge(null);
                    }
                    else
                    {
                        SetProbeReport(report);
                        UpdatePortsBadge(report);
                        foreach (var line in report.FormatTable().Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                            Log(line);
                        if (report.AllOk)
                            Log("  [PORTS] 4/4 ports UDP OUVERTS dans les 2 sens (" + report.Summary + ") !");
                        else
                            Log("  [PORTS BLOQUES] " + report.BlockedDetails);
                    }
                }
                else
                {
                    Log("  [PORTS] Jeu/enhancer deja ouvert : sondes 9100/9103/9104 sautees (echange parite live 9106 uniquement).");
                }

                // 3. Synchronisation parite complete avec le dernier resultat de ports
                local = BuildContextualSnap(true);
                SetSnap(local);
                var sync = await parityNode.SendParitySyncAsync(bindIp, ip, local, 3000, cts.Token);
                if (!sync.Ok || sync.RemoteMap == null)
                {
                    Log("  [PARITE] " + sync.Error + " Verifie que ton ami a ouvert SCCTFirstTry.exe v" + Constants.ClientVersion + " sur Radmin VPN.");
                    SetStatus("Ami injoignable sur UDP " + Constants.ParityPort + ".", WarnAmber);
                    UpdateRoleGuideAndBanner();
                    return;
                }

                UpdatePeerCache(ip, sync.RemoteMap, sync.RttMs);
                var eval = ParityEvaluator.EvaluateDetailed(local, sync.RemoteMap);
                foreach (var info in eval.Infos) Log("  [INFO] " + info);

                string rHost = Get(sync.RemoteMap, "host");
                string rVer = Get(sync.RemoteMap, "client_ver");
                if (eval.Parity2Of2Ready)
                {
                    Log("  [PARITE 2/2 PRETE] " + rHost + " (v" + rVer + ") en " + sync.RttMs + " ms !");
                    SetStatus("PARITE 2/2 PRETE avec " + rHost + " (" + sync.RttMs + " ms) — passe a l'etape 3 !", AccentGreen);
                }
                else
                {
                    Log("  [ECARTS DETECTES] avec " + rHost + " :");
                    foreach (var d in eval.LocalBlockers) Log("    - [TOI] " + d);
                    foreach (var d in eval.RemoteBlockers) Log("    - [AMI] " + d);
                    foreach (var d in eval.CrossBlockers) Log("    - [CROISE] " + d);
                    SetStatus("PARITE BLOQUEE : " + eval.AllDiffs.Count + " ecart(s) — voir journal.", BadRed);
                }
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
            launchingOrAttaching = true;
            try
            {
                SaveConfigFromUi();

                // Liberer immediatement tout listener de sonde 9100/9103/9104 avant de lancer l'enhancer
                if (parityNode != null) parityNode.StopTempProbeListeners();

                string gameDir = txtGameDir.Text.Trim();
                string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
                if (!File.Exists(enhExe))
                {
                    Log("Clique d'abord sur '1. Preparer / Reparer (Clean + INI)'.");
                    SetStatus("Lance d'abord l'etape 1 (Preparer / Reparer).", WarnAmber);
                    return;
                }
                if (!GameChecker.IsProcessRunning("steam"))
                {
                    Log("Steam n'est pas ouvert ! Clique 'Ouvrir Steam' d'abord (sinon exit code 53).");
                    SetStatus("Ouvre Steam avant de lancer le coop.", BadRed);
                    return;
                }

                // Garde-fou parite 2/2 avant lancement (contournable avec chkForceLaunch pour debug)
                Dictionary<string, string> peer;
                DateTime seen;
                lock (peerLock)
                {
                    peer = lastPeerSnap != null ? new Dictionary<string, string>(lastPeerSnap, StringComparer.OrdinalIgnoreCase) : null;
                    seen = lastPeerSeenUtc;
                }
                bool peerFresh = (peer != null && (DateTime.UtcNow - seen).TotalSeconds <= 30.0);
                var preLocal = BuildContextualSnap(false);
                var preEval = ParityEvaluator.EvaluateDetailed(preLocal, peerFresh ? peer : null);
                if (!preEval.Parity2Of2Ready && !chkForceLaunch.Checked)
                {
                    var msgSb = new StringBuilder();
                    msgSb.AppendLine("La parite 2/2 n'est pas prete :");
                    msgSb.AppendLine();
                    if (!preEval.PeerConnected)
                        msgSb.AppendLine("- Aucun contact recent avec l'ami sur UDP 9106.");
                    foreach (var b in preEval.AllDiffs.Take(8))
                        msgSb.AppendLine("- " + b);
                    if (preEval.AllDiffs.Count > 8)
                        msgSb.AppendLine("- ... et " + (preEval.AllDiffs.Count - 8) + " autre(s) ecart(s).");
                    msgSb.AppendLine();
                    msgSb.AppendLine("Lancer quand meme ? (Recommande : Non)");

                    var choice = MessageBox.Show(msgSb.ToString(), "Parite 2/2 non prete", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                    if (choice != DialogResult.Yes)
                    {
                        Log("Lancement annule (parite 2/2 non prete).");
                        SetStatus("Lancement annule — corrige les ecarts puis clique '2. Tester parite & ports'.", WarnAmber);
                        return;
                    }
                }

                var sel = cmbAdapter.SelectedItem as AdapterChoice;
                string bindIpStr = RadminHelper.CanonicalIp(sel != null ? sel.Ip : "");
                IPAddress bindIp = null;
                RadminHelper.TryParseStrictIpv4(bindIpStr, out bindIp);

                string friendIpStr = RadminHelper.CanonicalIp(txtFriendIp.Text.Trim());
                IPAddress friendIp = null;
                bool injectUnicast = chkInjectUnicast.Checked && RadminHelper.TryParseStrictIpv4(friendIpStr, out friendIp);
                if (injectUnicast && bindIp != null && !GameChecker.SameVpnFamily(bindIp, friendIp))
                {
                    Log("[ATTENTION] IP ami (" + friendIpStr + ") != reseau de ta carte (" + bindIpStr + ") -> injection unicast ignoree !");
                    injectUnicast = false;
                    friendIp = null;
                }
                bool tick60 = chkTick60.Checked;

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
                    bool bindOk = !string.IsNullOrEmpty(bindIpStr) ? (post.BindIp == bindIpStr) : (post.BindIp != "0.0.0.0");
                    bool caveOk = injectUnicast ? (post.CaveEnabled && post.CaveIp == friendIpStr) : !post.CaveEnabled;
                    bool allGood = post.Valid
                        && post.AllHooksOk
                        && post.ModulesScanned
                        && post.NetVerReadOk
                        && post.NetVerOk
                        && !post.LiveEnhancedLoaded
                        && !post.LiveRemasterLoaded
                        && bindOk
                        && caveOk
                        && (tick60 ? (post.TickHz == 60 && post.DeltaPatched) : (post.TickHz == 35 && !post.DeltaPatched));

                    if (allGood)
                    {
                        string mode = tick60 ? "60 Hz (PeriodDelta)" : "35 Hz vanilla";
                        string roleAct = (Constants.NormalizeRole(currentRole) == Constants.RoleHost)
                            ? "Coop -> Enhanced Coop -> Creer"
                            : "attendre Hote puis Coop -> Enhanced Coop -> Rejoindre";
                        SetStatus("PRET LIVE (PID " + stablePid + " | hooks 3/3 OK | bind=" + post.BindIp + " | " + mode + ") — " + roleAct, AccentGreen);
                    }
                    else
                    {
                        SetStatus("Verification live incomplete (" + post.HooksCount + "/3 hooks, bind=" + post.BindIp + ", nv=" + post.NetVerStr + ") — voir journal.", BadRed);
                    }
                });
            }
            catch (Exception ex)
            {
                Log("Erreur lancement/attachement : " + ex.Message);
                SetStatus("Erreur : " + ex.Message, BadRed);
            }
            finally
            {
                launchingOrAttaching = false;
                EndBusy();
            }
        }

        async Task LaunchOnlineModeAsync(bool isHost)
        {
            if (!TryBeginBusy()) return;
            launchingOrAttaching = true;
            try
            {
                if (parityNode != null) parityNode.StopTempProbeListeners();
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
            finally { launchingOrAttaching = false; EndBusy(); }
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
                "Desinstaller scct_enhanced_coop v1.3.0 (--restore) et restaurer _EnhancedSCCT_backup / _Remaster_backup / _Ini_backup (WidescreenFix preserve) ?",
                "Restaurer les backups", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes) { EndBusy(); return; }

            try
            {
                await Task.Run(() =>
                {
                    string enhExe = Path.Combine(gameDir, Constants.EnhancerFileName);
                    if (File.Exists(enhExe))
                    {
                        long enhSize = new FileInfo(enhExe).Length;
                        string enhHash = GameChecker.FullSha256File(enhExe);
                        if (enhSize != Constants.EnhancerExpectedSize || !enhHash.Equals(Constants.EnhancerExpectedSha256, StringComparison.OrdinalIgnoreCase))
                        {
                            SetStatus("Restauration annulee : scct_coop_enhancer-1.3.0.exe corrompu/modifie !", BadRed);
                            Log("[ERR] SHA-256 ou taille enhancer invalide avant --restore.");
                            return;
                        }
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
                    bool ok3 = RestoreFolder(Path.Combine(gameDir, "_Ini_backup", "System"), sys, "");
                    bool ok4 = true;
                    string pdBackup = Path.Combine(gameDir, "_Ini_backup", "ProgramData");
                    if (Directory.Exists(pdBackup))
                    {
                        string pdIni = IniAuditHelper.GetProgramDataIniPath();
                        if (!string.IsNullOrEmpty(pdIni))
                            ok4 = RestoreFolder(pdBackup, Path.GetDirectoryName(pdIni), "");
                        else ok4 = false;
                    }
                    if (ok1 && ok2 && ok3 && ok4) SetStatus("Restauration terminee.", AccentGreen);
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
                    string tmp = dst + ".restore_tmp";
                    File.Copy(f, tmp, true);
                    GameChecker.SafeReplaceFile(tmp, dst);
                    File.Delete(f);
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

    static class SelfTestRunner
    {
        static int passed = 0;
        static int failed = 0;

        static void Check(string name, bool cond, string detail)
        {
            if (cond)
            {
                passed++;
                Console.WriteLine("[PASS] " + name);
            }
            else
            {
                failed++;
                Console.WriteLine("[FAIL] " + name + (string.IsNullOrEmpty(detail) ? "" : (" :: " + detail)));
            }
        }

        static LocalSnapshot MakeAlignedSnap(string adapterIp, string friendIp, string role, bool live)
        {
            var s = new LocalSnapshot
            {
                ClientVersion = Constants.ClientVersion,
                HostName = role == Constants.RoleHost ? "PC-HOST" : "PC-CLIENT",
                GameFound = true,
                ModVersion = Constants.EnhancerVersion,
                EnhancerPresent = true,
                EnhancerHashOk = true,
                EnhancerSize = Constants.EnhancerExpectedSize,
                EnhancedActive = false,
                EnhancedScanIncomplete = false,
                AudioLeftoversActive = false,
                RemasterActive = false,
                WidescreenFixInstalled = true,
                WidescreenFixBorderless = true,
                WidescreenFixHash = "531c6c64d8ee",
                CoopMapCount = 12,
                MapsHash = "ac0fc1e429af",
                ExeHash = "6080889813d3",
                ExeBakHash = "54df25b23835",
                EchelonHash = "a3fe9820e4eb",
                EngineHash = "eb665e5e4308",
                CoreHash = "111111111111",
                EchelonMenusHash = "222222222222",
                EchelonCharacterHash = "333333333333",
                EchelonIngredientHash = "444444444444",
                EchelonPatternHash = "555555555555",
                ExeLaaEnabled = false,
                AudioLanguage = "fra",
                SteamRunning = true,
                FirewallGameOk = true,
                FirewallEnhancerOk = true,
                FirewallSelfOk = true,
                FirewallProfile = "Prive",
                FirewallPublicActive = false,
                Tick60Desired = false,
                AdapterIp = adapterIp,
                FriendIp = friendIp,
                InjectUnicast = true,
                RadminOk = true,
                RadminServiceState = "Running",
                RadminDetail = "Radmin VPN OK",
                PortsTested = true,
                PortsOk = true,
                PortsSummary = "9106:2ms(0%),9100:2ms(0%),9103:2ms(0%),9104:2ms(0%)",
                Role = role,
                IniAuditOk = true,
                IniIssues = "",
                GameRunning = live
            };

            if (live)
            {
                s.LiveGameProcCount = 1;
                s.LiveValid = true;
                s.LiveHooksCount = 3;
                s.LiveAllHooksOk = true;
                s.LiveBindIp = adapterIp;
                s.LiveCaveEnabled = true;
                s.LiveCaveIp = friendIp;
                s.LiveTickHz = 35;
                s.LiveDeltaPatched = false;
                s.LiveModulesScanned = true;
                s.LiveNetVerReadOk = true;
                s.LiveNetVerOk = true;
                s.LiveNetVerPatchedByEnhanced = false;
                s.LiveNetVerStr = Constants.ExpectedStockNetVersion;
                s.LiveEnhancedLoaded = false;
                s.LiveRemasterLoaded = false;
                s.LiveWsfLoaded = true;
            }
            return s;
        }

        public static bool RunAll()
        {
            passed = 0;
            failed = 0;
            Console.WriteLine("=== SCCT First Try v" + Constants.ClientVersion + " Self-Test ===");

            TestRadminHelpers();
            TestParityMatrix();
            TestIniAuditAndNormalize();
            TestUdpLoopbackAndPorts();

            Console.WriteLine("=== RESULTAT : " + passed + " PASS / " + failed + " FAIL ===");
            return failed == 0;
        }

        static void TestRadminHelpers()
        {
            Check("Radmin IP 26.249.126.111 reconnue", RadminHelper.IsRadminIp("26.249.126.111"), "");
            Check("Radmin IP 192.168.1.10 rejetee", !RadminHelper.IsRadminIp("192.168.1.10"), "");
            Check("Radmin IP 10.8.0.2 rejetee", !RadminHelper.IsRadminIp("10.8.0.2"), "");
            Check("Radmin IP 127.0.0.1 rejetee", !RadminHelper.IsRadminIp("127.0.0.1"), "");
            Check("Radmin IP 0.0.0.0 rejetee", !RadminHelper.IsRadminIp("0.0.0.0"), "");
            Check("LAN prive 192.168.1.147 detecte", RadminHelper.IsPrivateLanIp("192.168.1.147"), "");
            Check("LAN prive 10.0.0.5 detecte", RadminHelper.IsPrivateLanIp("10.0.0.5"), "");
            Check("Radmin 26.10.0.1 != LAN prive", !RadminHelper.IsPrivateLanIp("26.10.0.1"), "");

            var rad = RadminHelper.InspectCurrentHost("");
            Check("InspectCurrentHost sans exception", rad != null && !string.IsNullOrEmpty(rad.ServiceState), "svc=" + (rad != null ? rad.ServiceState : "null"));

            var adapters = GameChecker.ListNetworkAdapters();
            if (adapters.Count > 0 && adapters.Any(a => a.IsRadmin && RadminHelper.IsRadminIp(a.Ip)))
                Check("Adaptateur Radmin VPN prioritaire en index 0", adapters[0].IsRadmin && RadminHelper.IsRadminIp(adapters[0].Ip), "idx0=" + adapters[0].ToString());
        }

        static void TestParityMatrix()
        {
            // Alignes pre-lancement
            var aPre = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, false);
            var bPre = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, false);
            var eOk = ParityEvaluator.EvaluateDetailed(aPre, LocalSnapshot.ParseMap(bPre.Serialize()));
            Check("Parite pre-lancement alignee => READY 2/2", eOk.Parity2Of2Ready, string.Join(" | ", eOk.AllDiffs.ToArray()));

            // Alignes LIVE
            var aLive = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, true);
            var bLive = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, true);
            var eLiveOk = ParityEvaluator.EvaluateDetailed(aLive, LocalSnapshot.ParseMap(bLive.Serialize()));
            Check("Parite LIVE alignee => READY 2/2", eLiveOk.Parity2Of2Ready, string.Join(" | ", eLiveOk.AllDiffs.ToArray()));

            // IP ami inversee/fausse (cote local)
            var badFr1 = MakeAlignedSnap("26.10.0.1", "26.10.0.99", Constants.RoleHost, false);
            var eBadFr1 = ParityEvaluator.EvaluateDetailed(badFr1, LocalSnapshot.ParseMap(bPre.Serialize()));
            Check("Rejet IP ami fausse (local)", !eBadFr1.Parity2Of2Ready && eBadFr1.CrossBlockers.Any(x => x.Contains("TON PC")), "");

            // IP ami inversee/fausse (cote ami)
            var badFr2 = MakeAlignedSnap("26.10.0.2", "26.10.0.99", Constants.RoleClient, false);
            var eBadFr2 = ParityEvaluator.EvaluateDetailed(aPre, LocalSnapshot.ParseMap(badFr2.Serialize()));
            Check("Rejet IP ami fausse (ami)", !eBadFr2.Parity2Of2Ready && eBadFr2.CrossBlockers.Any(x => x.Contains("AMI")), "");

            // Adaptateur LAN 192.168 / 10.x
            var badLan = MakeAlignedSnap("192.168.1.50", "26.10.0.2", Constants.RoleHost, false);
            var eBadLan = ParityEvaluator.EvaluateDetailed(badLan, LocalSnapshot.ParseMap(bPre.Serialize()));
            Check("Rejet adaptateur LAN 192.168.x.x", !eBadLan.Parity2Of2Ready && eBadLan.LocalBlockers.Any(x => x.Contains("LAN/Wi-Fi")), "");

            var badLanRemote = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, false);
            badLanRemote.AdapterIp = "10.0.0.20"; badLanRemote.RadminOk = false;
            var eBadLanR = ParityEvaluator.EvaluateDetailed(aPre, LocalSnapshot.ParseMap(badLanRemote.Serialize()));
            Check("Rejet adaptateur LAN 10.x.x.x (ami)", !eBadLanR.Parity2Of2Ready && eBadLanR.RemoteBlockers.Any(x => x.Contains("LAN/Wi-Fi")), "");

            // live_bind != Radmin / == 0.0.0.0
            var badBind0 = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, true);
            badBind0.LiveBindIp = "0.0.0.0";
            var eBadBind0 = ParityEvaluator.EvaluateDetailed(badBind0, LocalSnapshot.ParseMap(bLive.Serialize()));
            Check("Rejet live_bind == 0.0.0.0", !eBadBind0.Parity2Of2Ready && eBadBind0.LocalBlockers.Any(x => x.Contains("BindIP")), "");

            var badBindLan = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, true);
            badBindLan.LiveBindIp = "192.168.1.50";
            var eBadBindLan = ParityEvaluator.EvaluateDetailed(badBindLan, LocalSnapshot.ParseMap(bLive.Serialize()));
            Check("Rejet live_bind LAN 192.168.x.x", !eBadBindLan.Parity2Of2Ready && eBadBindLan.LocalBlockers.Any(x => x.Contains("26.x.x.x")), "");

            // live_cave_ip != peer adapter_ip (2 cotes)
            var badCaveL = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, true);
            badCaveL.LiveCaveIp = "26.10.0.99";
            var eBadCaveL = ParityEvaluator.EvaluateDetailed(badCaveL, LocalSnapshot.ParseMap(bLive.Serialize()));
            Check("Rejet live_cave_ip != IP ami (local)", !eBadCaveL.Parity2Of2Ready && eBadCaveL.CrossBlockers.Any(x => x.Contains("live_cave_ip")), "");

            var badCaveR = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, true);
            badCaveR.LiveCaveIp = "26.10.0.88";
            var eBadCaveR = ParityEvaluator.EvaluateDetailed(aLive, LocalSnapshot.ParseMap(badCaveR.Serialize()));
            Check("Rejet live_cave_ip != IP local (ami)", !eBadCaveR.Parity2Of2Ready && eBadCaveR.CrossBlockers.Any(x => x.Contains("live_cave_ip")), "");

            // EnhancedSCCT disque + live + NetVersion
            var badEnhD = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, false);
            badEnhD.EnhancedActive = true;
            Check("Rejet EnhancedSCCT disque", !ParityEvaluator.EvaluateDetailed(badEnhD, LocalSnapshot.ParseMap(bPre.Serialize())).Parity2Of2Ready, "");

            var badEnhM = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, true);
            badEnhM.LiveEnhancedLoaded = true; badEnhM.LiveNetVerPatchedByEnhanced = true; badEnhM.LiveNetVerOk = false; badEnhM.LiveNetVerStr = "1.05.158";
            var eBadEnhM = ParityEvaluator.EvaluateDetailed(aLive, LocalSnapshot.ParseMap(badEnhM.Serialize()));
            Check("Rejet EnhancedSCCT memoire / NetVersion", !eBadEnhM.Parity2Of2Ready && eBadEnhM.RemoteBlockers.Any(x => x.Contains("EnhancedSCCT")), "");

            // Mismatch TickHz / PeriodDelta
            var badTick = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, true);
            badTick.LiveTickHz = 60; badTick.LiveDeltaPatched = true;
            var eBadTick = ParityEvaluator.EvaluateDetailed(aLive, LocalSnapshot.ParseMap(badTick.Serialize()));
            Check("Rejet mismatch TickHz/PeriodDelta", !eBadTick.Parity2Of2Ready && eBadTick.CrossBlockers.Any(x => x.Contains("TickHz")), "");

            // Mismatch WidescreenFix (presence & hash)
            var badWsfOff = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, false);
            badWsfOff.WidescreenFixInstalled = false; badWsfOff.WidescreenFixBorderless = false; badWsfOff.WidescreenFixHash = "";
            Check("Rejet mismatch WidescreenFix ON/OFF", !ParityEvaluator.EvaluateDetailed(aPre, LocalSnapshot.ParseMap(badWsfOff.Serialize())).Parity2Of2Ready, "");

            var badWsfHash = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, false);
            badWsfHash.WidescreenFixHash = "deadbeefcafe";
            Check("Rejet mismatch hash WidescreenFix", !ParityEvaluator.EvaluateDetailed(aPre, LocalSnapshot.ParseMap(badWsfHash.Serialize())).Parity2Of2Ready, "");

            // 2 hotes / 2 clients
            var twoHostsB = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleHost, false);
            var eTwoHosts = ParityEvaluator.EvaluateDetailed(aPre, LocalSnapshot.ParseMap(twoHostsB.Serialize()));
            Check("Rejet 2 Hotes simultanes", !eTwoHosts.Parity2Of2Ready && eTwoHosts.CrossBlockers.Any(x => x.Contains("HOTE")), "");

            var twoClientsA = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleClient, false);
            var eTwoClients = ParityEvaluator.EvaluateDetailed(twoClientsA, LocalSnapshot.ParseMap(bPre.Serialize()));
            Check("Rejet 2 Clients simultanes", !eTwoClients.Parity2Of2Ready && eTwoClients.CrossBlockers.Any(x => x.Contains("CLIENT")), "");

            // Mismatch sur chacun des 5 nouveaux packages .u
            string[] uKeys = { "core_hash", "echelon_menus_hash", "echelon_char_hash", "echelon_ingr_hash", "echelon_pat_hash" };
            foreach (var k in uKeys)
            {
                var rMap = LocalSnapshot.ParseMap(bPre.Serialize());
                rMap[k] = "ffffffffffff";
                var ePkg = ParityEvaluator.EvaluateDetailed(aPre, rMap);
                Check("Rejet mismatch package " + k, !ePkg.Parity2Of2Ready, "");
            }

            // Mismatch inject_unicast, ports_ok=0, version v3.1.0 incompatible
            var badUni = LocalSnapshot.ParseMap(bPre.Serialize());
            badUni["inject_unicast"] = "0";
            Check("Rejet mismatch inject_unicast", !ParityEvaluator.EvaluateDetailed(aPre, badUni).Parity2Of2Ready, "");

            var badPorts = LocalSnapshot.ParseMap(bPre.Serialize());
            badPorts["ports_ok"] = "0";
            Check("Rejet ports_ok=0 cote ami", !ParityEvaluator.EvaluateDetailed(aPre, badPorts).Parity2Of2Ready, "");

            var oldVer = LocalSnapshot.ParseMap(bPre.Serialize());
            oldVer["client_ver"] = "3.1.0";
            var eOldVer = ParityEvaluator.EvaluateDetailed(aPre, oldVer);
            Check("Rejet version client incompatible v3.1.0", !eOldVer.Parity2Of2Ready && eOldVer.CrossBlockers.Any(x => x.Contains("3.1.0")), "");

            // Regression audit : IP Radmin non assignee, canonisation IP, fail-closed cles manquantes
            var radFake = RadminHelper.InspectCurrentHost("26.10.0.99");
            Check("Rejet IP Radmin non assignee (26.10.0.99)", !radFake.Ok, radFake.Detail);

            var canonA = MakeAlignedSnap("26.10.0.01", "26.10.0.02", Constants.RoleHost, false);
            var canonB = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, false);
            var eCanon = ParityEvaluator.EvaluateDetailed(canonA, LocalSnapshot.ParseMap(canonB.Serialize()));
            Check("Canonisation IPv4 (26.10.0.01 == 26.10.0.1)", eCanon.Parity2Of2Ready, string.Join(" | ", eCanon.AllDiffs.ToArray()));

            var missIni = LocalSnapshot.ParseMap(bPre.Serialize());
            missIni.Remove("ini_ok");
            Check("Fail-closed si ini_ok absent", !ParityEvaluator.EvaluateDetailed(aPre, missIni).Parity2Of2Ready, "");

            var missRun = LocalSnapshot.ParseMap(bPre.Serialize());
            missRun.Remove("game_running");
            Check("Fail-closed si game_running absent", !ParityEvaluator.EvaluateDetailed(aPre, missRun).Parity2Of2Ready, "");

            var missHook = LocalSnapshot.ParseMap(bLive.Serialize());
            missHook.Remove("live_hook");
            Check("Fail-closed si live_hook absent", !ParityEvaluator.EvaluateDetailed(aLive, missHook).Parity2Of2Ready, "");
        }

        static void TestIniAuditAndNormalize()
        {
            string tmpRoot = Path.Combine(Path.GetTempPath(), "scct_selftest_ini_" + Guid.NewGuid().ToString("N"));
            try
            {
                string sys = Path.Combine(tmpRoot, "System");
                string scripts = Path.Combine(sys, "scripts");
                Directory.CreateDirectory(scripts);

                string sampleGameIni =
                    "[WinDrv.WindowsClient]\r\n" +
                    "TextureDetail=High\r\n" +
                    "StartupFullscreen=True\r\n" +
                    "TextureDetail=Medium\r\n" +
                    "[D3DDrv.D3DRenderDevice]\r\n" +
                    "UseFullscreen=True\r\n" +
                    "UseTripleBuffering=True\r\n" +
                    "UseTripleBuffering=False\r\n" +
                    "[TRANSPORT_INBOUND]\r\n" +
                    "USE_EMULATOR=true\r\n" +
                    "[TRANSPORT_OUTBOUND]\r\n" +
                    "USE_EMULATOR=false\r\n" +
                    "[SIMULATION]\r\n" +
                    "MAXFPS=144\r\n";
                File.WriteAllText(Path.Combine(sys, "SplinterCell3.ini"), sampleGameIni, Encoding.UTF8);
                File.WriteAllText(Path.Combine(sys, "Settings.ini"), "[Localization]\r\nLanguage=fra\r\n", Encoding.UTF8);

                string sampleWsfIni =
                    "[MAIN]\r\n" +
                    "ResX = 1920\r\n" +
                    "ResY = 1080\r\n" +
                    "DisableAltTabFix = 1 // test comment\r\n" +
                    "SkipIntro = 0\r\n" +
                    "[WINDOWEDMODE]\r\n" +
                    "ForceWindowedMode = 0\r\n" +
                    "UsePrimaryMonitor = 0\r\n" +
                    "CenterWindow = 0\r\n" +
                    "ForceWindowStyle = 0\r\n" +
                    "DoNotNotifyOnTaskSwitch = 0\r\n" +
                    "[MISC]\r\n" +
                    "FPSLimit = 120\r\n" +
                    "[BONUS]\r\n" +
                    "LightSyncRGB = 1\r\n";
                File.WriteAllText(Path.Combine(scripts, "SplinterCellChaosTheory.WidescreenFix.ini"), sampleWsfIni, Encoding.UTF8);

                var auditBefore = IniAuditHelper.Audit(tmpRoot, true, false, false);
                Check("Audit INI detecte anomalies (MAXFPS/USE_EMULATOR/Fullscreen/WSF)", !auditBefore.Ok && auditBefore.Issues.Count >= 4, auditBefore.Summary);

                string normErr;
                bool normOk = IniAuditHelper.NormalizeInternal(tmpRoot, true, false, false, null, out normErr);
                Check("Normalisation INI (avec WSF) reussie", normOk, normErr);

                string afterRaw = File.ReadAllText(Path.Combine(sys, "SplinterCell3.ini"), Encoding.UTF8);
                Check("Normalisation INI preserve cles dupliquees stock",
                    afterRaw.Contains("TextureDetail=High") && afterRaw.Contains("TextureDetail=Medium")
                    && afterRaw.Contains("UseTripleBuffering=True") && afterRaw.Contains("UseTripleBuffering=False"), "");
                Check("Backup INI cree dans _Ini_backup", Directory.Exists(Path.Combine(tmpRoot, "_Ini_backup", "System")), "");

                bool wsfBorderAfter = WidescreenFixHelper.IsBorderlessIniConfigured(Path.Combine(scripts, "SplinterCellChaosTheory.WidescreenFix.ini"));
                var auditAfter = IniAuditHelper.Audit(tmpRoot, true, wsfBorderAfter, false);
                Check("Re-audit INI apres normalisation (avec WSF) => OK", wsfBorderAfter && auditAfter.Ok, auditAfter.Summary);

                // Cas sans WSF : StartupFullscreen doit devenir True
                bool normNoWsf = IniAuditHelper.NormalizeInternal(tmpRoot, false, false, false, null, out normErr);
                var auditNoWsf = IniAuditHelper.Audit(tmpRoot, false, false, false);
                Check("Normalisation INI sans WSF => StartupFullscreen=True & OK", normNoWsf && auditNoWsf.Ok, auditNoWsf.Summary);

                // Cas ProgramData apres lancement du jeu avec WSF : StartupFullscreen=True est ignore (non bloquant)
                string pdSimPath = Path.Combine(sys, "ProgramDataSim.ini");
                File.WriteAllText(pdSimPath,
                    "[WinDrv.WindowsClient]\r\nStartupFullscreen=True\r\n" +
                    "[D3DDrv.D3DRenderDevice]\r\nUseFullscreen=False\r\n" +
                    "[SIMULATION]\r\nMAXFPS=60\r\n", Encoding.UTF8);
                var pdIssues = new List<string>();
                IniAuditHelper.AuditSingleGameIni(pdSimPath, "ProgramData\\SplinterCell3.ini", true, false, pdIssues);
                Check("Audit ProgramData avec WSF ignore StartupFullscreen=True", pdIssues.Count == 0, string.Join(" ; ", pdIssues.ToArray()));

                // IPv4 stricte (rejet des saisies partielles type '2' -> 0.0.0.2)
                Check("StrictIPv4 rejette '2'", RadminHelper.CanonicalIp("2") == "", RadminHelper.CanonicalIp("2"));
                Check("StrictIPv4 rejette '26.249'", RadminHelper.CanonicalIp("26.249") == "", RadminHelper.CanonicalIp("26.249"));
                Check("StrictIPv4 canonicalise '26.10.0.02'", RadminHelper.CanonicalIp("26.10.0.02") == "26.10.0.2", RadminHelper.CanonicalIp("26.10.0.02"));
                Check("StrictIPv4 IsRadminIp('26') == false", !RadminHelper.IsRadminIp("26"), "");
            }
            finally
            {
                try { if (Directory.Exists(tmpRoot)) Directory.Delete(tmpRoot, true); } catch { }
            }
        }

        static void TestUdpLoopbackAndPorts()
        {
            int[] testPorts = { 19106, 19100, 19103, 19104 };
            IPAddress ipA = IPAddress.Parse("127.0.0.1");
            IPAddress ipB = IPAddress.Parse("127.0.0.2");

            Dictionary<string, string> snapSeenByA = null;
            Dictionary<string, string> snapSeenByB = null;
            bool committedOnB = false;
            bool busyFlagB = false;

            var snapA = MakeAlignedSnap("26.10.0.1", "26.10.0.2", Constants.RoleHost, false);
            var snapB = MakeAlignedSnap("26.10.0.2", "26.10.0.1", Constants.RoleClient, false);

            using (var nodeA = new ParityAndProbeNode(ipA, testPorts, () => snapA, () => false, (ep, m) => snapSeenByA = m, null, null))
            using (var nodeB = new ParityAndProbeNode(ipB, testPorts, () => snapB, () => busyFlagB, (ep, m) => snapSeenByB = m, (n, ep, sum) => committedOnB = true, null))
            {
                string errA, errB;
                Check("Demarrage nodeA (127.0.0.1:19106)", nodeA.Start(out errA), errA);
                Check("Demarrage nodeB (127.0.0.2:19106)", nodeB.Start(out errB), errB);

                // 1. Parite bidirectionnelle PING/PONG avec snapshot integre
                var syncRes = nodeA.SendParitySyncAsync(ipA, ipB, snapA, 2000, CancellationToken.None).GetAwaiter().GetResult();
                Check("Echange parite bidirectionnel A <-> B", syncRes.Ok && syncRes.RemoteMap != null && snapSeenByB != null && snapSeenByB.ContainsKey("adapter_ip"), syncRes.Error);

                // 2. 4/4 ports ouverts
                var rAllOk = nodeA.RunBidirectionalPortProbeAsync(ipA, ipB, false, CancellationToken.None).GetAwaiter().GetResult();
                Thread.Sleep(150);
                Check("Sonde UDP 4/4 ports OK (fwd 3/3 + rev 3/3, 0% perte)",
                    rAllOk.Tested && rAllOk.AllOk && rAllOk.Entries.Count == 4 && rAllOk.Entries.All(e => e.Ok && e.Forward.LossPct == 0 && e.Reverse.LossPct == 0),
                    rAllOk.Error + " " + rAllOk.BlockedDetails);
                Check("Commit port probe recu par nodeB", committedOnB, "");

                // 3. Port jeu 19103 bloque cote ami (nodeB)
                nodeB.SetSimulatedDropPorts(new[] { 19103 });
                var rDropB = nodeA.RunBidirectionalPortProbeAsync(ipA, ipB, false, CancellationToken.None).GetAwaiter().GetResult();
                var e19103 = rDropB.Entries.FirstOrDefault(e => e.Port == 19103);
                Check("Detection port jeu 19103 bloque cote AMI",
                    rDropB.Tested && !rDropB.AllOk && e19103 != null && !e19103.Ok && e19103.DiagnosticText.Contains("AMI"),
                    e19103 != null ? e19103.DiagnosticText : rDropB.Error);
                nodeB.SetSimulatedDropPorts(null);

                // 4. Port resync 19104 bloque cote local (nodeA)
                nodeA.SetSimulatedDropPorts(new[] { 19104 });
                var rDropA = nodeA.RunBidirectionalPortProbeAsync(ipA, ipB, false, CancellationToken.None).GetAwaiter().GetResult();
                var e19104 = rDropA.Entries.FirstOrDefault(e => e.Port == 19104);
                Check("Detection port resync 19104 bloque cote LOCAL",
                    rDropA.Tested && !rDropA.AllOk && e19104 != null && !e19104.Ok && e19104.DiagnosticText.Contains("TON PC"),
                    e19104 != null ? e19104.DiagnosticText : rDropA.Error);
                nodeA.SetSimulatedDropPorts(null);

                // 5. Garde jeu ouvert (nodeB busy)
                busyFlagB = true;
                var rBusy = nodeA.RunBidirectionalPortProbeAsync(ipA, ipB, false, CancellationToken.None).GetAwaiter().GetResult();
                Check("Garde jeu ouvert => BusyGameRunning", rBusy.BusyGameRunning && !rBusy.Tested, rBusy.Error);
                busyFlagB = false;

                // 6. Rejet SCCT_PORT_PROBE_COMMIT forge sans session active / mauvais nonce
                bool forgedCommitted = false;
                using (var nodeSec = new ParityAndProbeNode(IPAddress.Parse("127.0.0.3"), testPorts, () => snapB, () => false, null, (n, ep, sum) => forgedCommitted = true, null, () => "127.0.0.1"))
                {
                    string errSec;
                    nodeSec.Start(out errSec);
                    using (var spoof = new UdpClient())
                    {
                        byte[] fakeCommit = Encoding.UTF8.GetBytes("SCCT_PORT_PROBE_COMMIT|badnonce|1|fake");
                        spoof.Send(fakeCommit, fakeCommit.Length, new IPEndPoint(IPAddress.Parse("127.0.0.3"), testPorts[0]));
                        Thread.Sleep(150);
                    }
                    Check("Rejet COMMIT forge (mauvais nonce / sans session)", !forgedCommitted, "");
                }
            }
        }
    }
}
