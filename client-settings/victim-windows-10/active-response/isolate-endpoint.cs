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

        private static int RunNetsh(string arguments)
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
                if (proc == null) return 1;
                proc.StandardOutput.ReadToEnd();
                proc.StandardError.ReadToEnd();
                proc.WaitForExit(10000);
                return proc.ExitCode;
            }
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

            if (command == "delete")
            {
                foreach (string name in RuleNames)
                    RunNetsh(string.Format("advfirewall firewall delete rule name=\"{0}\"", name));
                RunNetsh("advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound");
                try { File.Delete(GetStateFile()); } catch { }
                LogAr("UNISOLATED endpoint via Wazuh delete command");
                return 0;
            }

            string mode = ExtractMode(payload);
            string stateFile = GetStateFile();
            if (!File.Exists(stateFile))
            {
                var stateObj = new Dictionary<string, object>
                {
                    { "isolated", true },
                    { "mode", mode },
                    { "manager_ip", mgrIp },
                    { "previous_policy", "blockinbound,allowoutbound" },
                    { "timestamp_utc", DateTime.UtcNow.ToString("o") },
                };
                string sDir = Path.GetDirectoryName(stateFile);
                if (!string.IsNullOrEmpty(sDir)) Directory.CreateDirectory(sDir);
                File.WriteAllText(stateFile, serializer.Serialize(stateObj), new UTF8Encoding(false));
            }

            // Idempotent reset of WazuhIso_* allow rules before locking default outbound policy
            foreach (string name in RuleNames)
                RunNetsh(string.Format("advfirewall firewall delete rule name=\"{0}\"", name));

            int rc = 0;
            rc |= RunNetsh(string.Format("advfirewall firewall add rule name=\"WazuhIso_Allow_Wazuh_Out\" dir=out action=allow protocol=TCP remoteip={0} remoteport=1514,1515 profile=any", mgrIp));
            rc |= RunNetsh(string.Format("advfirewall firewall add rule name=\"WazuhIso_Allow_SSH_In\" dir=in action=allow protocol=TCP localport=22 remoteip={0} profile=any", mgrIp));
            rc |= RunNetsh(string.Format("advfirewall firewall add rule name=\"WazuhIso_Allow_SSH_Out\" dir=out action=allow protocol=TCP localport=22 remoteip={0} profile=any", mgrIp));
            rc |= RunNetsh("advfirewall firewall add rule name=\"WazuhIso_Allow_Loopback_In\" dir=in action=allow remoteip=127.0.0.1 profile=any");
            rc |= RunNetsh("advfirewall firewall add rule name=\"WazuhIso_Allow_Loopback_Out\" dir=out action=allow remoteip=127.0.0.1 profile=any");
            rc |= RunNetsh("advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound");

            if (rc == 0)
                LogAr(string.Format("ISOLATED endpoint (mode={0}, manager_ip={1})", mode, mgrIp));
            else
                LogAr(string.Format("WARNING isolation applied with non-zero netsh exit status (mode={0}, manager_ip={1})", mode, mgrIp));

            return 0;
        }
    }
}
