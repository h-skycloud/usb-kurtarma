using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;
using System.Text.RegularExpressions;
using static UsbText;

internal static partial class UsbKurtarma
{
    private const int LauncherLimit = 65536;
    private static readonly Regex ScriptHost = new Regex(
        @"\b(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|msiexec)\.exe\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly HashSet<string> DecoyExtensions = Extensions(".exe .scr .com .pif .bat .cmd .vbs .js .hta");

    private static bool CleanAndVerify(UsbVolume volume)
    {
        ConfirmVolume(volume);
        ReportDefenderStatus();
        UsbEntry[] root = UsbNative.ReadEntries(volume, "").ToArray();
        UsbEntry cutLauncher = FindRootEntry(root, Launcher);
        bool cutFailMiner = cutLauncher != null && IsPlainDirectory(FindRootEntry(root, DataFolder))
            && IsPlainDirectory(FindRootEntry(root, ArtifactFolder))
            && ReadLauncher(volume, cutLauncher, IsCutFailMinerShortcut);
        List<StartupEvidence> evidence = InspectStartupFiles(volume, root);

        Console.WriteLine(Text("Microsoft Defender {0} biriminin tamamını tarıyor. Tespitler için Defender karantinası kullanılabilir.",
            "Microsoft Defender is scanning all of {0}. Defender may quarantine detections."), volume.Root);
        int status = RunSelectedScan(volume, false);
        if (status != 0)
        {
            Console.WriteLine(Text("Defender temizliği tamamlanamadı. Kod: {0}. Koruma geçmişini kontrol edin.",
                "Defender cleanup did not complete. Exit code: {0}. Check Protection history."), status);
            return false;
        }

        bool reviewCutFailMiner = false;
        if (cutFailMiner && UsbNative.EntryExists(volume, ArtifactFolder))
        {
            try
            {
                CleanCutFailMiner(volume, true, true);
            }
            catch (Exception error) when (IsOperationError(error))
            {
                ConfirmVolume(volume);
                reviewCutFailMiner = true;
                Console.WriteLine(Text("CutFailMiner kalıntısı incelenmeli. {0}", "A CutFailMiner remnant needs review. {0}"), Display(error.Message));
            }
        }

        var recovered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (cutFailMiner)
            recovered.Add(DataFolder);
        int reviewStartup = CleanVerifiedLaunchers(volume, evidence, recovered);

        Console.WriteLine(Text("Microsoft Defender son kontrolü yapıyor.", "Microsoft Defender is running the verification scan."));
        status = RunSelectedScan(volume, true);
        if (status != 0)
        {
            Console.WriteLine(Text("Son taramada tespit veya tarama hatası var. Kod: {0}. Görünürlük onarımı bekliyor.",
                "The verification scan reported a detection or an error. Exit code: {0}. Visibility repair is pending."), status);
            return false;
        }

        Inspection inspection = Inspect(volume, false);
        ApplyVisibility(volume, inspection, recovered);
        if (reviewStartup > 0 || reviewCutFailMiner)
        {
            Console.WriteLine(Text("Defender son taramada tehdit bulmadı. İnceleme gereken başlangıç dosyası sayısı: {0}.",
                "Defender found no threats in the verification scan. Startup files needing review: {0}."), reviewStartup);
            return true;
        }

        Console.WriteLine(Text("Temizlik tamamlandı. Defender son taramada tehdit bulmadı.",
            "Cleanup complete. Defender found no threats in the verification scan."));
        return true;
    }

    private static int RunSelectedScan(UsbVolume volume, bool detectionOnly)
    {
        ConfirmVolume(volume);
        int status;
        try
        {
            status = RunDefender(volume, requestElevation: false, detectionOnly: detectionOnly);
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 5 || error.NativeErrorCode == 740)
        {
            status = unchecked((int)0x80070005);
        }
        if (status == 5 || status == unchecked((int)0x80070005) || status == unchecked((int)0x800702E4))
        {
            Console.WriteLine(Text("Windows sorarsa Microsoft Defender için yönetici iznini onaylayın.",
                "If Windows prompts you, approve administrator permission for Microsoft Defender."));
            status = RunDefender(volume, detectionOnly: detectionOnly);
        }
        ConfirmVolume(volume);
        return status;
    }

    private static void ReportDefenderStatus()
    {
        try
        {
            using (var query = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT AntivirusEnabled, AntivirusSignatureVersion, DefenderSignaturesOutOfDate FROM MSFT_MpComputerStatus"))
            using (ManagementObjectCollection results = query.Get())
            {
                foreach (ManagementBaseObject status in results)
                {
                    using (status)
                    {
                        if (Equals(status["AntivirusEnabled"], false))
                            throw new IOException(Text("Microsoft Defender Antivirus kapalı.", "Microsoft Defender Antivirus is turned off."));
                        Console.WriteLine(Text("Defender imza sürümü: {0}", "Defender signature version: {0}"),
                            Display(Convert.ToString(status["AntivirusSignatureVersion"])));
                        if (Equals(status["DefenderSignaturesOutOfDate"], true))
                            Console.WriteLine(Text("Defender imzaları eski. Windows Güvenliği’nde koruma güncellemelerini kontrol edin.",
                                "Defender signatures are out of date. Check for protection updates in Windows Security."));
                    }
                }
            }
        }
        catch (ManagementException)
        {
            Console.WriteLine(Text("Defender imza durumu okunamadı.", "Defender signature status could not be read."));
        }
    }

    private static List<StartupEvidence> InspectStartupFiles(UsbVolume volume, UsbEntry[] root)
    {
        var evidence = new List<StartupEvidence>();
        foreach (UsbEntry entry in root.Where(entry => IsRegularFile(entry) && UsbNative.IsOrdinaryName(entry.Name)
            && DecoyExtensions.Contains(Path.GetExtension(entry.Name))))
        {
            string original = FindHiddenOriginal(root, entry.Name, volume.Label);
            if (original != null)
                evidence.Add(new StartupEvidence(entry.Name, original, new string[0]));
        }

        UsbEntry[] startupFiles = root.Where(IsStartupFile).ToArray();
        if (startupFiles.Length == 0)
            return evidence;

        string[] payloads = ListPossiblePayloads(volume, root).ToArray();
        foreach (UsbEntry file in startupFiles)
        {
            string original = FindHiddenOriginal(root, file.Name, volume.Label);
            string[] references = new string[0];
            bool examined = false;
            bool suspicious = ReadLauncher(volume, file, bytes =>
            {
                examined = true;
                bool hasCommandHost;
                references = GetPayloadReferences(bytes, file.Name, volume.Root, payloads, out hasCommandHost);
                return references.Length > 0 || hasCommandHost;
            });
            if (!examined || suspicious || original != null)
                evidence.Add(new StartupEvidence(file.Name, original, references));
        }
        return evidence;
    }

    private static bool IsStartupFile(UsbEntry file)
    {
        return IsRegularFile(file) && UsbNative.IsOrdinaryName(file.Name)
            && (file.Name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)
                || file.Name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase));
    }

    private static IEnumerable<string> ListPossiblePayloads(UsbVolume volume, UsbEntry[] root)
    {
        string[] paths = root.Where(entry => (entry.Attributes & Concealed) != 0 && IsPossiblePayload(entry))
            .Select(entry => entry.Name).ToArray();
        var result = new List<string>(paths);
        foreach (UsbEntry folder in root.Where(entry => IsPlainDirectory(entry) && (entry.Attributes & Concealed) != 0
            && UsbNative.IsOrdinaryName(entry.Name) && !entry.Name.StartsWith(".", StringComparison.Ordinal)
            && (!SystemNames.Contains(entry.Name) || entry.Name.Equals(ArtifactFolder, StringComparison.OrdinalIgnoreCase))))
        {
            string parent = folder.Name + "\\";
            try
            {
                result.AddRange(UsbNative.ReadEntries(volume, parent).Where(IsPossiblePayload).Select(entry => parent + entry.Name));
            }
            catch (Win32Exception error) when (error.NativeErrorCode == 5)
            {
                Console.WriteLine(Text("Başlangıç izleri için klasör okunamadı: {0}", "Could not inspect this folder for startup traces: {0}"), Display(folder.Name));
            }
        }
        return result;
    }

    private static bool IsPossiblePayload(UsbEntry entry)
    {
        if (!IsRegularFile(entry) || !UsbNative.IsOrdinaryName(entry.Name))
            return false;
        string extension = Path.GetExtension(entry.Name);
        return (LaunchExtensions.Contains(extension) || extension.Equals(".dat", StringComparison.OrdinalIgnoreCase))
            && !extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase);
    }

    private static string FindHiddenOriginal(UsbEntry[] root, string launcher, string label)
    {
        if (launcher.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
            return null;
        string alias = Path.GetFileNameWithoutExtension(launcher);
        UsbEntry[] candidates = root.Where(entry => (entry.Attributes & Concealed) != 0 && IsRecoveryEntry(entry)).ToArray();
        UsbEntry exact = FindRootEntry(candidates, alias);
        if (exact != null)
            return exact.Name;
        UsbEntry[] matches = candidates.Where(entry => IsRegularFile(entry)
            && Path.GetFileNameWithoutExtension(entry.Name).Equals(alias, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length == 1)
            return matches[0].Name;
        if (launcher.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)
            && (alias.Equals(DataFolder, StringComparison.OrdinalIgnoreCase) || alias.Equals(label, StringComparison.OrdinalIgnoreCase)))
        {
            UsbEntry zero = FindRootEntry(candidates, "0");
            if (IsPlainDirectory(zero))
                return zero.Name;
        }
        return null;
    }

    private static bool IsRecoveryEntry(UsbEntry entry)
    {
        if (!UsbNative.IsOrdinaryName(entry.Name) || entry.Name.StartsWith(".", StringComparison.Ordinal)
            || SystemNames.Contains(entry.Name))
            return false;
        return IsPlainDirectory(entry) || (IsRegularFile(entry) && DataExtensions.Contains(Path.GetExtension(entry.Name)));
    }

    private static bool ReadLauncher(UsbVolume volume, UsbEntry file, Func<byte[], bool> predicate, bool remove = false)
    {
        if (!IsStartupFile(file))
            return false;
        try
        {
            return UsbNative.CheckSmallFile(volume, file.Name, LauncherLimit, predicate, remove);
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 2 || error.NativeErrorCode == 3
            || error.NativeErrorCode == 225 || error.NativeErrorCode == 226 || error.NativeErrorCode == 5)
        {
            ConfirmVolume(volume);
            return false;
        }
    }

    private static string[] GetPayloadReferences(byte[] bytes, string name, string drive, string[] payloads, out bool hasCommandHost)
    {
        hasCommandHost = false;
        var text = new List<string> { Encoding.UTF8.GetString(bytes), Encoding.Unicode.GetString(bytes) };
        if (name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            if (!HasShellLinkHeader(bytes))
                return new string[0];
            if (bytes.Length > 1)
                text.Add(Encoding.Unicode.GetString(bytes, 1, bytes.Length - 1));
            hasCommandHost = text.Any(value => ScriptHost.IsMatch(value));
        }
        else
        {
            text = text.SelectMany(AutorunCommands).ToList();
            hasCommandHost = text.Count > 0;
        }

        const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        return payloads.Where(path =>
        {
            string escapedPath = string.Join(@"[\\/]", path.Split('\\').Select(Regex.Escape));
            string pattern = "(?:^|[\\x00\\s\"'=])(?:" + Regex.Escape(drive.Substring(0, 2))
                + @"[\\/]|\.[\\/]|[\\/])?" + escapedPath + "(?=$|[\\x00\\s\"'&;,])";
            return text.Any(value => Regex.IsMatch(value, pattern, options));
        }).ToArray();
    }

    private static IEnumerable<string> AutorunCommands(string text)
    {
        bool inAutorun = false;
        foreach (string line in text.Split('\n'))
        {
            string entry = line.Trim().TrimStart('\uFEFF');
            if (entry.StartsWith("[", StringComparison.Ordinal))
                inAutorun = entry.Equals("[autorun]", StringComparison.OrdinalIgnoreCase);
            if (!inAutorun)
                continue;
            int separator = entry.IndexOf('=');
            if (separator < 1)
                continue;
            string key = entry.Substring(0, separator).Trim();
            if (key.Equals("open", StringComparison.OrdinalIgnoreCase) || key.Equals("shellexecute", StringComparison.OrdinalIgnoreCase))
                yield return entry.Substring(separator + 1).Trim();
        }
    }

    private static int CleanVerifiedLaunchers(UsbVolume volume, List<StartupEvidence> evidence, ISet<string> recovered)
    {
        UsbEntry[] present = UsbNative.ReadEntries(volume, "").ToArray();
        int needsReview = 0;
        foreach (StartupEvidence item in evidence)
        {
            UsbEntry startup = FindRootEntry(present, item.Name);
            bool payloadRemoved = item.Payloads.Length > 0 && item.Payloads.All(path => !UsbNative.EntryExists(volume, path));
            if (startup != null && payloadRemoved && ReadLauncher(volume, startup, bytes =>
                GetPayloadReferences(bytes, item.Name, volume.Root, item.Payloads, out _).Length == item.Payloads.Length, true))
            {
                Console.WriteLine(Text("Tarama sonrası hedefi kalmayan başlatıcı kaldırıldı: {0}",
                    "Removed a launcher whose target was missing after the scan: {0}"), Display(item.Name));
                startup = null;
            }
            if (startup != null)
            {
                Console.WriteLine(Text("İncelenmesi gereken başlangıç dosyası: {0}", "Startup file needing review: {0}"), Display(item.Name));
                needsReview++;
            }
            UsbEntry original = item.Original == null ? null : FindRootEntry(present, item.Original);
            if (startup == null && original != null && IsRecoveryEntry(original))
                recovered.Add(original.Name);
        }
        return needsReview;
    }

    private sealed class StartupEvidence
    {
        internal readonly string Name;
        internal readonly string Original;
        internal readonly string[] Payloads;

        internal StartupEvidence(string name, string original, string[] payloads)
        {
            Name = name;
            Original = original;
            Payloads = payloads;
        }
    }
}
