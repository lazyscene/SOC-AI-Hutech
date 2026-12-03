using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;

namespace WazuhActiveResponse
{
    internal static class KillProcess
    {
        private static readonly string DefaultLogPath = @"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log";

        private static readonly HashSet<string> ProtectedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "system",
            "idle",
            "registry",
            "smss",
            "csrss",
            "wininit",
            "winlogon",
            "services",
            "lsass",
            "lsaiso",
            "svchost",
            "sshd",
            "wazuh-agent",
            "wazuh-execd",
            "ossec-agent",
            "explorer",
            "dwm",
            "conhost",
            "cmd",
            "powershell",
            "pwsh",
            "taskhostw",
            "sihost",
            "runtimebroker",
            "spoolsv",
            "searchindexer",
            "msmpeng",
            "audiodg",
            "fontdrvhost",
            "csrss.exe",
        };

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private struct PROCESSENTRY32
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool Process32First(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool Process32Next(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static string GetLogPath()
        {
            string env = Environment.GetEnvironmentVariable("WAZUH_AR_LOG");
            return string.IsNullOrWhiteSpace(env) ? DefaultLogPath : env.Trim();
        }

        private static void LogAr(string message)
        {
            string line = string.Format(
                "{0:yyyy/MM/dd HH:mm:ss} active-response/bin/kill-process.exe: {1}{2}",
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

        private static Dictionary<int, int> GetParentMap()
        {
            var map = new Dictionary<int, int>();
            IntPtr snap = CreateToolhelp32Snapshot(0x00000002, 0);
            if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return map;
            try
            {
                var pe = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32)) };
                if (Process32First(snap, ref pe))
                {
                    do
                    {
                        map[(int)pe.th32ProcessID] = (int)pe.th32ParentProcessID;
                    }
                    while (Process32Next(snap, ref pe));
                }
            }
            finally
            {
                CloseHandle(snap);
            }
            return map;
        }

        private static HashSet<int> GetProtectedAncestorPids()
        {
            var protectedPids = new HashSet<int> { 0, 4 };
            Dictionary<int, int> parentMap = GetParentMap();
            int cur = Process.GetCurrentProcess().Id;
            while (cur > 4 && !protectedPids.Contains(cur))
            {
                protectedPids.Add(cur);
                int ppid;
                if (!parentMap.TryGetValue(cur, out ppid) || ppid <= 0 || ppid == cur) break;
                cur = ppid;
            }
            return protectedPids;
        }

        private static string NormalizeProcName(string name)
        {
            string clean = (name ?? "").Trim().ToLowerInvariant();
            if (clean.EndsWith(".exe", StringComparison.Ordinal))
                clean = clean.Substring(0, clean.Length - 4);
            return clean;
        }

        private static string ExtractTarget(Dictionary<string, object> payload)
        {
            if (payload == null) return "";
            object paramsObj;
            if (!payload.TryGetValue("parameters", out paramsObj) || !(paramsObj is Dictionary<string, object>))
                return "";
            var parameters = (Dictionary<string, object>)paramsObj;

            object extraObj;
            if (parameters.TryGetValue("extra_args", out extraObj) && extraObj is object[])
            {
                var arr = (object[])extraObj;
                if (arr.Length >= 2 && string.Equals(Convert.ToString(arr[0]).Trim(), "kill", StringComparison.OrdinalIgnoreCase))
                    return Convert.ToString(arr[1]).Trim();
                if (arr.Length >= 1)
                    return Convert.ToString(arr[0]).Trim();
            }
            else if (extraObj is System.Collections.ArrayList)
            {
                var list = (System.Collections.ArrayList)extraObj;
                if (list.Count >= 2 && string.Equals(Convert.ToString(list[0]).Trim(), "kill", StringComparison.OrdinalIgnoreCase))
                    return Convert.ToString(list[1]).Trim();
                if (list.Count >= 1)
                    return Convert.ToString(list[0]).Trim();
            }
            return "";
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

            string command = payload.ContainsKey("command") ? Convert.ToString(payload["command"]).Trim().ToLowerInvariant() : "";
            if (command == "delete")
            {
                LogAr("INFO ignoring delete command (process kill is one-shot)");
                return 0;
            }

            string target = ExtractTarget(payload);
            if (string.IsNullOrWhiteSpace(target))
            {
                LogAr("WARNING missing target PID or process name in payload");
                return 0;
            }

            HashSet<int> ancestors = GetProtectedAncestorPids();
            int pidVal;
            if (int.TryParse(target, out pidVal))
            {
                if (ancestors.Contains(pidVal) || pidVal <= 4)
                {
                    LogAr("REFUSED protected/ancestor PID " + pidVal);
                    return 0;
                }
                try
                {
                    using (Process p = Process.GetProcessById(pidVal))
                    {
                        string pname = p.ProcessName;
                        if (ProtectedNames.Contains(NormalizeProcName(pname)))
                        {
                            LogAr(string.Format("REFUSED protected process '{0}' (PID={1})", pname, pidVal));
                            return 0;
                        }
                        p.Kill();
                        p.WaitForExit(3000);
                        LogAr(string.Format("KILLED TARGET_PID={0} ({1})", pidVal, pname));
                    }
                }
                catch (ArgumentException)
                {
                    LogAr("INFO PID " + pidVal + " already exited");
                }
                catch (Exception ex)
                {
                    LogAr(string.Format("ERROR killing PID={0}: {1}", pidVal, ex.Message));
                }
                return 0;
            }

            string targetName = NormalizeProcName(target);
            if (ProtectedNames.Contains(targetName))
            {
                LogAr(string.Format("REFUSED protected process name '{0}'", target));
                return 0;
            }

            var killedPids = new List<int>();
            foreach (Process p in Process.GetProcessesByName(targetName))
            {
                try
                {
                    if (ancestors.Contains(p.Id) || p.Id <= 4) continue;
                    p.Kill();
                    p.WaitForExit(3000);
                    killedPids.Add(p.Id);
                }
                catch (Exception ex)
                {
                    LogAr(string.Format("ERROR killing PID={0} ({1}): {2}", p.Id, targetName, ex.Message));
                }
                finally
                {
                    p.Dispose();
                }
            }

            if (killedPids.Count > 0)
                LogAr(string.Format("KILLED process '{0}' PIDs=[{1}]", target, string.Join(",", killedPids)));
            else
                LogAr(string.Format("INFO no active non-protected process matched '{0}'", target));

            return 0;
        }
    }
}
