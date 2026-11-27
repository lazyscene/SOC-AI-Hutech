using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace WazuhActiveResponse
{
    internal static class RestoreFile
    {
        private static readonly string DefaultLogPath = @"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log";
        private static readonly string DefaultQuarantineDir = @"C:\Program Files (x86)\ossec-agent\quarantine";

        private static string GetLogPath()
        {
            string env = Environment.GetEnvironmentVariable("WAZUH_AR_LOG");
            return string.IsNullOrWhiteSpace(env) ? DefaultLogPath : env.Trim();
        }

        private static string GetQuarantineDir()
        {
            string env = Environment.GetEnvironmentVariable("WAZUH_QUARANTINE_DIR");
            return string.IsNullOrWhiteSpace(env) ? DefaultQuarantineDir : env.Trim();
        }

        private static void LogAr(string message)
        {
            string line = string.Format(
                "{0:yyyy/MM/dd HH:mm:ss} active-response/bin/restore-file.exe: {1}{2}",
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

        private static bool IsProtectedPath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return true;
            string full;
            try
            {
                full = Path.GetFullPath(rawPath.Trim()).TrimEnd('\\');
            }
            catch
            {
                return true;
            }
            string lower = full.ToLowerInvariant();
            if (lower.Length <= 2 && lower.EndsWith(":")) return true;

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\').ToLowerInvariant();
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\').ToLowerInvariant();
            string pf64 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\').ToLowerInvariant();
            string[] protectedPrefixes = new string[]
            {
                winDir,
                Path.Combine(pf86, "ossec-agent").ToLowerInvariant(),
                @"c:\programdata\microsoft",
                @"c:\boot",
                @"c:\recovery",
                @"c:\$recycle.bin",
                pf64 + @"\windowsapps",
            };

            foreach (string p in protectedPrefixes)
            {
                if (string.IsNullOrEmpty(p)) continue;
                if (lower == p || lower.StartsWith(p + "\\", StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static string ExtractTargetPath(Dictionary<string, object> payload)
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
                if (arr.Length >= 2 && string.Equals(Convert.ToString(arr[0]).Trim(), "restore", StringComparison.OrdinalIgnoreCase))
                    return Convert.ToString(arr[1]).Trim();
                if (arr.Length >= 1)
                    return Convert.ToString(arr[0]).Trim();
            }
            else if (extraObj is System.Collections.ArrayList)
            {
                var list = (System.Collections.ArrayList)extraObj;
                if (list.Count >= 2 && string.Equals(Convert.ToString(list[0]).Trim(), "restore", StringComparison.OrdinalIgnoreCase))
                    return Convert.ToString(list[1]).Trim();
                if (list.Count >= 1)
                    return Convert.ToString(list[0]).Trim();
            }

            object alertObj;
            if (parameters.TryGetValue("alert", out alertObj) && alertObj is Dictionary<string, object>)
            {
                var alert = (Dictionary<string, object>)alertObj;
                object scObj;
                if (alert.TryGetValue("syscheck", out scObj) && scObj is Dictionary<string, object>)
                {
                    object pathObj;
                    if (((Dictionary<string, object>)scObj).TryGetValue("path", out pathObj))
                        return Convert.ToString(pathObj).Trim();
                }
            }
            return "";
        }

        private static string ComputeSha256(string path)
        {
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(path))
            {
                byte[] hash = sha.ComputeHash(stream);
                var sb = new StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.AppendFormat("{0:x2}", b);
                return sb.ToString();
            }
        }

        private static void RunIcacls(string args)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "icacls.exe"),
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                using (var proc = Process.Start(psi))
                {
                    if (proc != null) proc.WaitForExit(5000);
                }
            }
            catch { }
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
                LogAr("INFO ignoring delete command for restore-file");
                return 0;
            }

            string target = ExtractTargetPath(payload);
            if (string.IsNullOrWhiteSpace(target))
            {
                LogAr("WARNING missing target file path in payload");
                return 0;
            }

            if (IsProtectedPath(target))
            {
                LogAr("REFUSED protected path: " + target);
                return 0;
            }

            string qDir = GetQuarantineDir();
            if (!Directory.Exists(qDir))
            {
                LogAr("WARNING quarantine directory not found: " + qDir);
                return 0;
            }

            string normTarget = target;
            try { normTarget = Path.GetFullPath(target); } catch { }

            var metaFiles = new DirectoryInfo(qDir)
                .GetFiles("*.meta.json")
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .ToArray();

            string matchedMetaPath = null;
            Dictionary<string, object> matchedMeta = null;
            foreach (FileInfo fi in metaFiles)
            {
                try
                {
                    var meta = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(fi.FullName, Encoding.UTF8));
                    if (meta == null) continue;
                    string[] candidates = new string[]
                    {
                        meta.ContainsKey("original_path") ? Convert.ToString(meta["original_path"]).Trim() : "",
                        meta.ContainsKey("resolved_path") ? Convert.ToString(meta["resolved_path"]).Trim() : "",
                        meta.ContainsKey("quarantined_path") ? Convert.ToString(meta["quarantined_path"]).Trim() : "",
                    };
                    if (candidates.Any(c => !string.IsNullOrEmpty(c) && (
                        string.Equals(c, target, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(c, normTarget, StringComparison.OrdinalIgnoreCase))))
                    {
                        matchedMetaPath = fi.FullName;
                        matchedMeta = meta;
                        break;
                    }
                }
                catch { }
            }

            if (matchedMeta == null)
            {
                LogAr("WARNING no quarantine metadata found for target: " + target);
                return 0;
            }

            string qPath = matchedMeta.ContainsKey("quarantined_path") ? Convert.ToString(matchedMeta["quarantined_path"]).Trim() : "";
            string dest = matchedMeta.ContainsKey("resolved_path") ? Convert.ToString(matchedMeta["resolved_path"]).Trim() : "";
            if (string.IsNullOrEmpty(dest) && matchedMeta.ContainsKey("original_path"))
                dest = Convert.ToString(matchedMeta["original_path"]).Trim();
            if (string.IsNullOrEmpty(dest)) dest = normTarget;

            if (IsProtectedPath(dest))
            {
                LogAr("REFUSED protected destination path: " + dest);
                return 0;
            }

            if (string.IsNullOrEmpty(qPath) || !File.Exists(qPath))
            {
                LogAr("WARNING quarantined file missing: " + qPath);
                return 0;
            }

            if (File.Exists(dest))
            {
                LogAr("WARNING destination already exists: " + dest);
                return 0;
            }

            string parentDir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(parentDir)) Directory.CreateDirectory(parentDir);

            File.Move(qPath, dest);
            RunIcacls(string.Format("\"{0}\" /reset", dest));

            string restoredHash = ComputeSha256(dest);
            string expectedHash = matchedMeta.ContainsKey("sha256") ? Convert.ToString(matchedMeta["sha256"]).Trim() : "";
            if (!string.IsNullOrEmpty(expectedHash) && !string.Equals(restoredHash, expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                LogAr(string.Format("WARNING sha256 mismatch on restore for {0}: expected={1} actual={2}", dest, expectedHash, restoredHash));
            }

            try { if (!string.IsNullOrEmpty(matchedMetaPath)) File.Delete(matchedMetaPath); } catch { }

            LogAr(string.Format("RESTORED {0} -> {1} (sha256={2})", qPath, dest, restoredHash));
            return 0;
        }
    }
}
