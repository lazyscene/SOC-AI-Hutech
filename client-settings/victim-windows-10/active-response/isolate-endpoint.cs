using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace WazuhActiveResponse
{
    internal static class IsolateEndpoint
    {
        private static readonly string DefaultLogPath = @"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log";
        private static readonly string DefaultOssecConf = @"C:\Program Files (x86)\ossec-agent\ossec.conf";
        private static readonly string DefaultStateFile = @"C:\Program Files (x86)\ossec-agent\active-response\iso_state.json";
        private const string FallbackManagerIp = "192.168.171.34";

        private static readonly string[] RuleNames = new string[]
        {
            "WazuhIso_Allow_Wazuh_Out",
            "WazuhIso_Allow_SSH_In",
            "WazuhIso_Allow_SSH_Out",
            "WazuhIso_Allow_Loopback_In",
            "WazuhIso_Allow_Loopback_Out",
        };

        private static readonly string[] ProfileKeys = new string[]
        {
            "domainprofile",
            "privateprofile",
            "publicprofile",
        };

        private static readonly Regex ValidPolicyRegex = new Regex(
            @"^(blockinbound|blockinboundalways|allowinbound),(allowoutbound|blockoutbound)$",
            RegexOptions.IgnoreCase
        );

        private static string GetLogPath()
        {
            string env = Environment.GetEnvironmentVariable("WAZUH_AR_LOG");
            return string.IsNullOrWhiteSpace(env) ? DefaultLogPath : env.Trim();
        }

        private static string GetStateFile()
        {
            string env = Environment.GetEnvironmentVariable("WAZUH_ISO_STATE_FILE");
            return string.IsNullOrWhiteSpace(env) ? DefaultStateFile : env.Trim();
        }

        private static string GetNetshBin()
        {
            string env = Environment.GetEnvironmentVariable("WAZUH_NETSH_BIN");
            if (!string.IsNullOrWhiteSpace(env)) return env.Trim();
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        }

        private static void LogAr(string message)
        {
            string line = string.Format(
                "{0:yyyy/MM/dd HH:mm:ss} active-response/bin/isolate-endpoint.exe: {1}{2}",
                DateTime.Now, message, Environment.NewLine);
            try
            {
                string logPath = GetLogPath();
                string dir = Path.GetDirectoryName(logPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.AppendAllText(logPath, line, new UTF8Encoding(false));
            }
            catch { }
        }

        private static string DiscoverManagerIp()
        {
            string envIp = Environment.GetEnvironmentVariable("WAZUH_MANAGER_IP");
            if (!string.IsNullOrWhiteSpace(envIp)) return envIp.Trim();

            string confPath = Environment.GetEnvironmentVariable("WAZUH_OSSEC_CONF");
            if (string.IsNullOrWhiteSpace(confPath)) confPath = DefaultOssecConf;

            try
            {
                if (File.Exists(confPath))
                {
                    string content = File.ReadAllText(confPath, Encoding.UTF8);
                    Match clientMatch = Regex.Match(content, @"<client>.*?</client>", RegexOptions.Singleline | RegexOptions.IgnoreCase);
                    if (clientMatch.Success)
                    {
                        Match addrMatch = Regex.Match(clientMatch.Value, @"<address>\s*([^<\s]+)\s*</address>", RegexOptions.IgnoreCase);
                        if (addrMatch.Success) return addrMatch.Groups[1].Value.Trim();
                    }
                }
            }
            catch { }
            return FallbackManagerIp;
        }

        private static int RunNetshCapture(string arguments, out string stdout)
        {
            var psi = new ProcessStartInfo
            {
                FileName = GetNetshBin(),
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using (var proc = Process.Start(psi))
            {
                if (proc == null)
                {
                    stdout = "";
                    return 1;
                }
                stdout = proc.StandardOutput.ReadToEnd();
                proc.StandardError.ReadToEnd();
                proc.WaitForExit(10000);
                return proc.ExitCode;
            }
        }

        private static int RunNetsh(string arguments)
        {
            string ignored;
            return RunNetshCapture(arguments, out ignored);
        }

        private static int EnsureAllowRule(string ruleName, string addArgs, string setArgs)
        {
            string showOut;
            int showRc = RunNetshCapture(string.Format("advfirewall firewall show rule name=\"{0}\"", ruleName), out showOut);
            if (showRc == 0)
            {
                int setRc = RunNetsh(string.Format("advfirewall firewall set rule name=\"{0}\" new {1}", ruleName, setArgs));
                if (setRc == 0)
                {
                    return 0;
                }
            }
            return RunNetsh(string.Format("advfirewall firewall add rule name=\"{0}\" {1}", ruleName, addArgs));
        }

        private static string SanitizePolicy(string rawPolicy)
        {
            string clean = (rawPolicy ?? "").Trim().ToLowerInvariant();
            return ValidPolicyRegex.IsMatch(clean) ? clean : "blockinbound,allowoutbound";
        }

        private static string SanitizeState(string rawState)
        {
            string clean = (rawState ?? "").Trim().ToLowerInvariant();
            return (clean == "off") ? "off" : "on";
        }

        private static Dictionary<string, object> CaptureFirewallProfiles()
        {
            var profiles = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in ProfileKeys)
            {
                profiles[key] = new Dictionary<string, object>
                {
                    { "state", "on" },
                    { "policy", "blockinbound,allowoutbound" },
                };
            }

            string output;
            int rc = RunNetshCapture("advfirewall show allprofiles", out output);
            if (rc != 0 || string.IsNullOrWhiteSpace(output))
            {
                return profiles;
            }

            string currentProfile = null;
            string[] lines = output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string rawLine in lines)
            {
                string line = rawLine.Trim();
                if (Regex.IsMatch(line, @"\bDomain\s+Profile\b", RegexOptions.IgnoreCase))
                {
                    currentProfile = "domainprofile";
                    continue;
                }
                if (Regex.IsMatch(line, @"\bPrivate\s+Profile\b", RegexOptions.IgnoreCase))
                {
                    currentProfile = "privateprofile";
                    continue;
                }
                if (Regex.IsMatch(line, @"\bPublic\s+Profile\b", RegexOptions.IgnoreCase))
                {
                    currentProfile = "publicprofile";
                    continue;
                }

                if (currentProfile == null) continue;
                var entry = (Dictionary<string, object>)profiles[currentProfile];

                Match stateMatch = Regex.Match(line, @"^State\s+(ON|OFF)\b", RegexOptions.IgnoreCase);
                if (stateMatch.Success)
                {
                    entry["state"] = SanitizeState(stateMatch.Groups[1].Value);
                    continue;
                }

                Match policyMatch = Regex.Match(line, @"^Firewall\s+Policy\s+([A-Za-z]+,[A-Za-z]+)", RegexOptions.IgnoreCase);
                if (policyMatch.Success)
                {
                    entry["policy"] = SanitizePolicy(policyMatch.Groups[1].Value);
                }
            }
            return profiles;
        }

        private static void RestoreFirewallFromState(string stateFile, JavaScriptSerializer serializer)
        {
            string fallbackPolicy = "blockinbound,allowoutbound";
            Dictionary<string, object> savedProfiles = null;

            if (File.Exists(stateFile))
            {
                try
                {
                    var stateObj = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(stateFile, Encoding.UTF8));
                    if (stateObj != null)
                    {
                        if (stateObj.ContainsKey("previous_policy"))
                            fallbackPolicy = SanitizePolicy(Convert.ToString(stateObj["previous_policy"]));
                        if (stateObj.ContainsKey("profiles") && stateObj["profiles"] is Dictionary<string, object>)
                            savedProfiles = (Dictionary<string, object>)stateObj["profiles"];
                    }
                }
                catch { }
            }

            bool restoredPerProfile = false;
            if (savedProfiles != null)
            {
                foreach (string key in ProfileKeys)
                {
                    object profObj;
                    if (!savedProfiles.TryGetValue(key, out profObj) || !(profObj is Dictionary<string, object>))
                        continue;
                    var prof = (Dictionary<string, object>)profObj;
                    string pPolicy = prof.ContainsKey("policy") ? SanitizePolicy(Convert.ToString(prof["policy"])) : fallbackPolicy;
                    string pState = prof.ContainsKey("state") ? SanitizeState(Convert.ToString(prof["state"])) : "on";
                    RunNetsh(string.Format("advfirewall set {0} firewallpolicy {1}", key, pPolicy));
                    RunNetsh(string.Format("advfirewall set {0} state {1}", key, pState));
                    restoredPerProfile = true;
                }
            }

            if (!restoredPerProfile)
            {
                RunNetsh("advfirewall set allprofiles firewallpolicy " + fallbackPolicy);
            }

            // Delete allow rules AFTER restoring outbound policy so TCP :1514 stays uninterrupted.
            foreach (string name in RuleNames)
                RunNetsh(string.Format("advfirewall firewall delete rule name=\"{0}\"", name));

            try { if (File.Exists(stateFile)) File.Delete(stateFile); } catch { }
        }

        private static string ExtractMode(Dictionary<string, object> payload)
        {
            if (payload == null) return "isolate";
            object paramsObj;
            if (!payload.TryGetValue("parameters", out paramsObj) || !(paramsObj is Dictionary<string, object>))
                return "isolate";
            var parameters = (Dictionary<string, object>)paramsObj;
            object extraObj;
            if (parameters.TryGetValue("extra_args", out extraObj))
            {
                if (extraObj is object[] && ((object[])extraObj).Length > 0)
                    return Convert.ToString(((object[])extraObj)[0]).Trim();
                if (extraObj is System.Collections.ArrayList && ((System.Collections.ArrayList)extraObj).Count > 0)
                    return Convert.ToString(((System.Collections.ArrayList)extraObj)[0]).Trim();
            }
            return "isolate";
        }

        public static int Main(string[] args)
        {
            string raw = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(raw)) return 0;

            var serializer = new JavaScriptSerializer();
            Dictionary<string, object> payload;
            try
            {
                payload = serializer.Deserialize<Dictionary<string, object>>(raw.Trim());
            }
            catch (Exception ex)
            {
                LogAr("ERROR invalid stdin JSON: " + ex.Message);
                return 0;
            }

            string command = payload.ContainsKey("command") ? Convert.ToString(payload["command"]).Trim().ToLowerInvariant() : "add";
            string mgrIp = DiscoverManagerIp();

            string stateFile = GetStateFile();

            if (command == "delete")
            {
                RestoreFirewallFromState(stateFile, serializer);
                LogAr("UNISOLATED endpoint via Wazuh delete command");
                return 0;
            }

            string mode = ExtractMode(payload);
            if (!File.Exists(stateFile))
            {
                Dictionary<string, object> capturedProfiles = CaptureFirewallProfiles();
                string compatPolicy = "blockinbound,allowoutbound";
                if (capturedProfiles.ContainsKey("privateprofile") && capturedProfiles["privateprofile"] is Dictionary<string, object>)
                {
                    var priv = (Dictionary<string, object>)capturedProfiles["privateprofile"];
                    if (priv.ContainsKey("policy"))
                        compatPolicy = SanitizePolicy(Convert.ToString(priv["policy"]));
                }

                var stateObj = new Dictionary<string, object>
                {
                    { "isolated", true },
                    { "mode", mode },
                    { "manager_ip", mgrIp },
                    { "previous_policy", compatPolicy },
                    { "profiles", capturedProfiles },
                    { "timestamp_utc", DateTime.UtcNow.ToString("o") },
                };
                string sDir = Path.GetDirectoryName(stateFile);
                if (!string.IsNullOrEmpty(sDir)) Directory.CreateDirectory(sDir);
                File.WriteAllText(stateFile, serializer.Serialize(stateObj), new UTF8Encoding(false));
            }

            // Create or update WazuhIso_* allow rules in place (no delete gap) before locking default outbound policy.
            int rc = 0;
            rc |= EnsureAllowRule(
                "WazuhIso_Allow_Wazuh_Out",
                string.Format("dir=out action=allow protocol=TCP remoteip={0} remoteport=1514,1515 profile=any", mgrIp),
                string.Format("remoteip={0} enable=yes", mgrIp)
            );
            rc |= EnsureAllowRule(
                "WazuhIso_Allow_SSH_In",
                string.Format("dir=in action=allow protocol=TCP localport=22 remoteip={0} profile=any", mgrIp),
                string.Format("remoteip={0} enable=yes", mgrIp)
            );
            rc |= EnsureAllowRule(
                "WazuhIso_Allow_SSH_Out",
                string.Format("dir=out action=allow protocol=TCP localport=22 remoteip={0} profile=any", mgrIp),
                string.Format("remoteip={0} enable=yes", mgrIp)
            );
            rc |= EnsureAllowRule(
                "WazuhIso_Allow_Loopback_In",
                "dir=in action=allow remoteip=127.0.0.1 profile=any",
                "remoteip=127.0.0.1 enable=yes"
            );
            rc |= EnsureAllowRule(
                "WazuhIso_Allow_Loopback_Out",
                "dir=out action=allow remoteip=127.0.0.1 profile=any",
                "remoteip=127.0.0.1 enable=yes"
            );
            rc |= RunNetsh("advfirewall set allprofiles state on");
            rc |= RunNetsh("advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound");

            if (rc == 0)
                LogAr(string.Format("ISOLATED endpoint (mode={0}, manager_ip={1})", mode, mgrIp));
            else
                LogAr(string.Format("WARNING isolation applied with non-zero netsh exit status (mode={0}, manager_ip={1})", mode, mgrIp));

            return 0;
        }
    }
}
