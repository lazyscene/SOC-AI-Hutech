using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace WazuhActiveResponse
{
    internal static class QuarantineFile
    {
        private static readonly string DefaultLogPath = @"C:\Program Files (x86)\ossec-agent\active-response\active-responses.log";
        private static readonly string DefaultQuarantineDir = @"C:\Program Files (x86)\ossec-agent\quarantine";

        private static readonly HashSet<string> ProtectedProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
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
        };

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
                "{0:yyyy/MM/dd HH:mm:ss} active-response/bin/quarantine-file.exe: {1}{2}",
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
            if (lower.Length <= 2 && lower.EndsWith(":")) return true; // Drive root e.g. C:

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
                if (arr.Length >= 2 && string.Equals(Convert.ToString(arr[0]).Trim(), "quarantine", StringComparison.OrdinalIgnoreCase))
                    return Convert.ToString(arr[1]).Trim();
                if (arr.Length >= 1)
                    return Convert.ToString(arr[0]).Trim();
            }
            else if (extraObj is System.Collections.ArrayList)
            {
                var list = (System.Collections.ArrayList)extraObj;
                if (list.Count >= 2 && string.Equals(Convert.ToString(list[0]).Trim(), "quarantine", StringComparison.OrdinalIgnoreCase))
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
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                byte[] hash = sha.ComputeHash(stream);
                var sb = new StringBuilder(hash.Length * 2);
                foreach (byte b in hash) sb.AppendFormat("{0:x2}", b);
                return sb.ToString();
            }
        }

        private static int TerminateLockingProcessesForPath(string resolvedTarget)
        {
            string normTarget;
            try
            {
                normTarget = Path.GetFullPath(resolvedTarget);
            }
            catch
            {
                return 0;
            }

            string procBase = Path.GetFileNameWithoutExtension(normTarget);
            if (string.IsNullOrWhiteSpace(procBase) || ProtectedProcessNames.Contains(procBase))
            {
                return 0;
            }

            int currentPid = Process.GetCurrentProcess().Id;
            int killedCount = 0;
            foreach (Process p in Process.GetProcessesByName(procBase))
            {
                try
                {
                    if (p.Id <= 4 || p.Id == currentPid) continue;
                    string procPath = "";
                    try
                    {
                        if (p.MainModule != null)
                        {
                            procPath = Path.GetFullPath(p.MainModule.FileName);
                        }
                    }
                    catch
                    {
                        procPath = "";
                    }

                    if (!string.IsNullOrEmpty(procPath) && string.Equals(procPath, normTarget, StringComparison.OrdinalIgnoreCase))
                    {
                        p.Kill();
                        p.WaitForExit(2000);
                        killedCount++;
                        LogAr(string.Format("TERMINATED locking process PID={0} ({1}) for {2}", p.Id, procBase, resolvedTarget));
                    }
                }
                catch (Exception ex)
                {
                    LogAr(string.Format("WARNING unable to terminate PID={0} ({1}): {2}", p.Id, procBase, ex.Message));
                }
                finally
                {
                    p.Dispose();
                }
            }
            return killedCount;
        }

        private static void TryClearReadOnlyAttribute(string path)
        {
            try
            {
                if (!File.Exists(path)) return;
                FileAttributes attr = File.GetAttributes(path);
                if ((attr & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(path, attr & ~FileAttributes.ReadOnly);
                    LogAr(string.Format("INFO cleared ReadOnly attribute on '{0}' prior to move", path));
                }
            }
            catch (Exception ex)
            {
                LogAr(string.Format("WARNING unable to clear ReadOnly on '{0}': {1}", path, ex.Message));
            }
        }

        private static bool MoveFileWithLockRecovery(string resolvedTarget, string dest)
        {
            // Terminate processes executing from the target path BEFORE File.Move so intra-volume NTFS moves cannot leave malware running in RAM.
            TerminateLockingProcessesForPath(resolvedTarget);
            TryClearReadOnlyAttribute(resolvedTarget);

            for (int attempt = 1; attempt <= 5; attempt++)
            {
                try
                {
                    File.Move(resolvedTarget, dest);
                    if (File.Exists(dest) && !File.Exists(resolvedTarget))
                    {
                        return true;
                    }
                    LogAr(string.Format(
                        "ERROR File.Move verification failed for '{0}' -> '{1}' (source still present or destination missing)",
                        resolvedTarget,
                        dest
                    ));
                    return false;
                }
                catch (IOException ex)
                {
                    TerminateLockingProcessesForPath(resolvedTarget);
                    TryClearReadOnlyAttribute(resolvedTarget);
                    if (attempt == 5)
                    {
                        LogAr(string.Format("ERROR File.Move locked/failed (IOException) for '{0}': {1}", resolvedTarget, ex.Message));
                        return false;
                    }
                    Thread.Sleep(250);
                }
                catch (UnauthorizedAccessException ex)
                {
                    TerminateLockingProcessesForPath(resolvedTarget);
                    TryClearReadOnlyAttribute(resolvedTarget);
                    if (attempt == 5)
                    {
                        LogAr(string.Format("ERROR File.Move access denied/locked (UnauthorizedAccessException) for '{0}': {1}", resolvedTarget, ex.Message));
                        return false;
                    }
                    Thread.Sleep(250);
                }
                catch (Exception ex)
                {
                    LogAr(string.Format("ERROR File.Move failed for '{0}': {1}", resolvedTarget, ex.Message));
                    return false;
                }
            }
            return false;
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
                LogAr("INFO ignoring delete command (quarantine persists)");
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

            string resolvedTarget;
            try
            {
                resolvedTarget = Path.GetFullPath(target);
            }
            catch (Exception ex)
            {
                LogAr("ERROR invalid path '" + target + "': " + ex.Message);
                return 0;
            }

            if (!File.Exists(resolvedTarget))
            {
                LogAr("INFO target file not found: " + target);
                return 0;
            }

            string qDir = GetQuarantineDir();
            Directory.CreateDirectory(qDir);
            RunIcacls(string.Format("\"{0}\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F", qDir));

            string stamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
            string baseName = Path.GetFileName(resolvedTarget);
            if (string.IsNullOrEmpty(baseName)) baseName = "unknown";
            string dest = Path.Combine(qDir, string.Format("{0}_{1}.quarantined", stamp, baseName));
            if (File.Exists(dest))
            {
                dest = Path.Combine(qDir, string.Format("{0}_{1}_{2}.quarantined", stamp, Process.GetCurrentProcess().Id, baseName));
            }

            string sha256 = ComputeSha256(resolvedTarget);
            FileAttributes origAttr = File.GetAttributes(resolvedTarget);

            if (!MoveFileWithLockRecovery(resolvedTarget, dest))
            {
                return 0;
            }
            RunIcacls(string.Format("\"{0}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F", dest));

            var meta = new Dictionary<string, object>
            {
                { "original_path", target },
                { "resolved_path", resolvedTarget },
                { "quarantined_path", dest },
                { "sha256", sha256 },
                { "original_attributes", ((int)origAttr).ToString() },
                { "timestamp_utc", DateTime.UtcNow.ToString("o") },
            };
            string metaPath = dest + ".meta.json";
            File.WriteAllText(metaPath, serializer.Serialize(meta), new UTF8Encoding(false));
            RunIcacls(string.Format("\"{0}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F", metaPath));

            LogAr(string.Format("QUARANTINED {0} -> {1} (sha256={2})", target, dest, sha256));
            return 0;
        }
    }
}
