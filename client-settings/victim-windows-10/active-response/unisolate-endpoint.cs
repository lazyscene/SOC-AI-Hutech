using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace WazuhActiveResponse
{
    internal static class UnisolateEndpoint
    {
        private static readonly string DefaultLogPath = @"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log";
        private static readonly string DefaultStateFile = @"C:\Program Files (x86)\ossec-agent\active-response\iso_state.json";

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
                "{0:yyyy/MM/dd HH:mm:ss} active-response/bin/unisolate-endpoint.exe: {1}{2}",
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
            if (payload == null) return "unisolate";
            object paramsObj;
            if (!payload.TryGetValue("parameters", out paramsObj) || !(paramsObj is Dictionary<string, object>))
                return "unisolate";
            var parameters = (Dictionary<string, object>)paramsObj;
            object extraObj;
            if (parameters.TryGetValue("extra_args", out extraObj))
            {
                if (extraObj is object[] && ((object[])extraObj).Length > 0)
                    return Convert.ToString(((object[])extraObj)[0]).Trim();
                if (extraObj is System.Collections.ArrayList && ((System.Collections.ArrayList)extraObj).Count > 0)
                    return Convert.ToString(((System.Collections.ArrayList)extraObj)[0]).Trim();
            }
            return "unisolate";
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
            if (command == "delete")
            {
                LogAr("INFO ignoring delete command for unisolate-endpoint");
                return 0;
            }

            string mode = ExtractMode(payload);
            string restorePolicy = "blockinbound,allowoutbound";
            string stateFile = GetStateFile();
            if (File.Exists(stateFile))
            {
                try
                {
                    var stateObj = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(stateFile, Encoding.UTF8));
                    if (stateObj != null && stateObj.ContainsKey("previous_policy"))
                    {
                        string saved = Convert.ToString(stateObj["previous_policy"]).Trim();
                        if (!string.IsNullOrEmpty(saved)) restorePolicy = saved;
                    }
                }
                catch { }
            }

            foreach (string name in RuleNames)
                RunNetsh(string.Format("advfirewall firewall delete rule name=\"{0}\"", name));

            int rc = RunNetsh("advfirewall set allprofiles firewallpolicy " + restorePolicy);
            try { if (File.Exists(stateFile)) File.Delete(stateFile); } catch { }

            if (rc == 0)
                LogAr(string.Format("UNISOLATED endpoint (mode={0}, restored_policy={1})", mode, restorePolicy));
            else
                LogAr(string.Format("WARNING unisolation finished with non-zero netsh exit status (mode={0})", mode));

            return 0;
        }
    }
}
