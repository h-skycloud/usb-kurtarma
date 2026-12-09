using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;

internal static partial class UsbKurtarma
{
    private const FileAttributes Concealed = FileAttributes.Hidden | FileAttributes.System;
    private static readonly HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "System Volume Information", "$RECYCLE.BIN", "RECYCLER", "RECYCLER.BIN", "RECYCLED", "Recovery",
        "sysvolume", ".Spotlight-V100", ".fseventsd", ".Trashes", "__MACOSX"
    };
    private static readonly HashSet<string> DataExtensions = Extensions(
        ".txt .csv .tsv .pdf .doc .docx .xls .xlsx .ppt .pptx .odt .ods .odp .rtf .md " +
        ".jpg .jpeg .png .gif .webp .bmp .tif .tiff .heic .dng .raw .svg " +
        ".mp3 .wav .flac .m4a .aac .ogg .mp4 .mov .mkv .avi .m4v .webm .srt " +
        ".dwg .dxf .skp .3dm .rvt .rfa .ifc .stl .obj .blend .psd .ai .indd " +
        ".zip .7z .rar .tar .gz");
    private static readonly HashSet<string> LaunchExtensions = Extensions(
        ".lnk .url .website .scf .pif .exe .com .scr .msi .msp .bat .cmd .cpl .dll " +
        ".ps1 .vbs .vbe .js .jse .wsf .wsh .hta .reg .sct .lnk2 .library-ms .search-ms");

    private static int Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.Title = "USB Bellek Kurtarma";
        Directory.SetCurrentDirectory(Environment.SystemDirectory);
        Console.WriteLine("USB Bellek Kurtarma\nİnceleme sırasında USB dosyalarına çift tıklamayın.\n");
        while (true)
        {
            try
            {
                UsbVolume[] volumes = UsbVolume.List();
                if (volumes.Length == 0)
                    Console.WriteLine("Harf atanmış USB depolama birimi bulunamadı.");

                for (int i = 0; i < volumes.Length; i++)
                    Console.WriteLine("{0}. {1}  {2}", i + 1, volumes[i].Root, Display(volumes[i].Label));

                Console.Write("Sürücü numarası / Y: yenile / Q: çıkış > ");
                string input = ReadChoice();
                if (input == "Q")
                    return 0;
                if (input == "Y")
                    continue;

                int number;
                if (int.TryParse(input, out number) && number >= 1 && number <= volumes.Length)
                    WorkWith(volumes[number - 1]);
            }
            catch (Exception error) when (IsOperationError(error) || error is ManagementException)
            {
                Console.WriteLine("İşlem durdu. {0}", Display(error.Message));
                Console.Write("Enter: sürücü listesini yeniden dene / Q: çıkış > ");
                if (ReadChoice() == "Q")
                    return 1;
            }
        }
    }

    private static void WorkWith(UsbVolume volume)
    {
        const string ScanChoice = "T";
        const string RestoreChoice = "O";
        bool scanCompleted = false;
        Inspect(volume, true);
        while (true)
        {
            Console.WriteLine("\n{0}  Enter: tara, temizle, dosyaları görünür yap ve doğrula", volume.Root);
            Console.WriteLine("T: Yalnızca Defender taraması ve karantinası");
            Console.WriteLine("K: CutFailMiner temizliği ve veri klasörünü görünür yap");
            if (scanCompleted)
                Console.WriteLine("O: Gizli ve Sistem işaretli verileri görünür yap");
            Console.Write("G: sürücü listesine dön > ");
            string choice = ReadChoice();
            if (choice == "G" || choice == "Q")
                return;
            if (choice.Length == 0)
            {
                scanCompleted = CleanAndVerify(volume);
                continue;
            }
            if (choice == ScanChoice)
            {
                scanCompleted = false;
                ConfirmVolume(volume);
                Console.WriteLine("Yönetici izni Microsoft Defender taraması için istenebilir.");
                int result = RunDefender(volume);
                ConfirmVolume(volume);
                scanCompleted = result == 0;
                Console.WriteLine(scanCompleted
                    ? "Defender taraması tamamlandı. Tespit ve işlem ayrıntıları Windows Güvenliği > Koruma geçmişi bölümünde."
                    : "Defender kodu: " + result + ". Koruma geçmişini kontrol edin. Görünürlük onarımı bekliyor.");
            }
            if (choice == RestoreChoice && scanCompleted)
                Restore(volume);
            if (choice == "K")
            {
                scanCompleted = false;
                CleanCutFailMiner(volume);
            }
        }
    }

    private static Inspection Inspect(UsbVolume volume, bool display)
    {
        ConfirmVolume(volume);
        var inspection = new Inspection();
        var pending = new Stack<string>();
        pending.Push("");
        while (pending.Count != 0)
        {
            string parent = pending.Pop();
            try
            {
                foreach (UsbEntry entry in UsbNative.ReadEntries(volume, parent))
                {
                    string path = parent + entry.Name;
                    bool directory = (entry.Attributes & FileAttributes.Directory) != 0;
                    bool hidden = (entry.Attributes & FileAttributes.Hidden) != 0;
                    bool system = (entry.Attributes & FileAttributes.System) != 0;
                    bool unusual = !UsbNative.IsOrdinaryName(entry.Name);
                    bool reparse = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                    string extension = unusual ? "" : Path.GetExtension(entry.Name);
                    bool launchable = LaunchExtensions.Contains(extension)
                        || entry.Name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase)
                        || entry.Name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase);

                    if (parent.Length == 0)
                        inspection.RootEntries++;
                    if (display && (parent.Length == 0 || launchable || unusual || reparse))
                    {
                        if (inspection.Displayed++ < 60)
                            Console.WriteLine("{0}{1}{2} {3}{4}", directory ? "K" : "D", hidden ? "H" : "-",
                                system ? "S" : "-", Display(path), unusual || reparse ? " [özel ad veya bağlantı]" : "");
                    }

                    if (reparse || unusual || launchable || (directory && SystemNames.Contains(entry.Name)))
                        continue;

                    if (hidden && system && !entry.Name.StartsWith(".", StringComparison.Ordinal)
                        && (directory || DataExtensions.Contains(extension)))
                        inspection.Candidates.Add(path);
                    if (directory)
                        pending.Push(path + "\\");
                }
            }
            catch (Win32Exception error) when (parent.Length != 0 && error.NativeErrorCode == 5)
            {
                inspection.UnreadableDirectories++;
            }
        }

        ConfirmVolume(volume);
        if (display)
        {
            Console.WriteLine("\nK: klasör, D: dosya, H: Gizli, S: Sistem.");
            Console.WriteLine("Kökte {0} öge, görünürlük onarımına uygun {1} öge.",
                inspection.RootEntries, inspection.Candidates.Count);
            if (inspection.Displayed > 60)
                Console.WriteLine("Liste ilk 60 satırla sınırlı.");
            if (inspection.UnreadableDirectories > 0)
                Console.WriteLine("Erişim reddedilen klasör: {0}", inspection.UnreadableDirectories);
        }
        return inspection;
    }

    private static void Restore(UsbVolume volume)
    {
        Inspection inspection = Inspect(volume, false);
        if (inspection.Candidates.Count == 0)
        {
            Console.WriteLine("Otomatik görünürlük onarımına uygun öge bulunmadı.");
            return;
        }

        Console.WriteLine("{0} üzerinde {1} ögenin Gizli ve Sistem işaretleri kaldırılacak.",
            volume.Root, inspection.Candidates.Count);
        string confirmation = volume.Root.Substring(0, 2);
        Console.Write("Onaylamak için " + confirmation + " yazın > ");
        if (ReadChoice() != confirmation)
            return;

        ApplyVisibility(volume, inspection);
    }

    private static void ApplyVisibility(UsbVolume volume, Inspection inspection, ISet<string> singleFlag = null)
    {
        ConfirmVolume(volume);
        int changed = 0;
        int skipped = 0;
        IEnumerable<string> candidates = inspection.Candidates.AsEnumerable().Reverse();
        if (singleFlag != null)
            candidates = candidates.Union(singleFlag, StringComparer.OrdinalIgnoreCase);
        foreach (string path in candidates)
        {
            try
            {
                bool requireAll = singleFlag == null || !singleFlag.Contains(path);
                if (UsbNative.Reveal(volume, path, Concealed, requireAll))
                    changed++;
                else
                    skipped++;
            }
            catch (Win32Exception error)
            {
                ConfirmVolume(volume);
                skipped++;
                if (skipped <= 15)
                    Console.WriteLine("Atlandı: {0} ({1})", Display(path), Display(error.Message));
            }
        }
        ConfirmVolume(volume);
        Console.WriteLine("Görünür yapılan: {0}  Atlanan: {1}  Okunamayan klasör: {2}",
            changed, skipped, inspection.UnreadableDirectories);
    }

    private static int RunDefender(UsbVolume volume, string relativePath = "", bool requestElevation = true,
        bool detectionOnly = false)
    {
        string platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            @"Microsoft\Windows Defender\Platform");
        string defender = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"Windows Defender\MpCmdRun.exe");
        if (Directory.Exists(platform))
        {
            defender = Directory.GetDirectories(platform)
                .Select(path => Path.Combine(path, "MpCmdRun.exe"))
                .Where(File.Exists)
                .OrderByDescending(path => PlatformVersion(Path.GetFileName(Path.GetDirectoryName(path))))
                .FirstOrDefault() ?? defender;
        }
        if (!File.Exists(defender))
            throw new IOException("Microsoft Defender tarama aracı bulunamadı.");

        // The volume GUID keeps the target bound even if the drive letter changes at the UAC prompt.
        string arguments = "-Scan -ScanType 3 -File " + volume.VolumePath + relativePath;
        if (detectionOnly)
            arguments += " -DisableRemediation";
        var start = new ProcessStartInfo(defender, arguments)
        {
            UseShellExecute = requestElevation,
            Verb = requestElevation ? "runas" : "",
            WorkingDirectory = Path.GetDirectoryName(defender),
            WindowStyle = ProcessWindowStyle.Hidden,
            CreateNoWindow = !requestElevation
        };
        using (Process process = Process.Start(start))
        {
            if (process == null)
                throw new IOException("Defender başlatılamadı.");
            process.WaitForExit();
            return process.ExitCode;
        }
    }

    private static Version PlatformVersion(string folder)
    {
        Version version;
        return Version.TryParse(folder.Split('-')[0], out version) ? version : new Version();
    }

    private static void ConfirmVolume(UsbVolume volume)
    {
        if (!UsbNative.IsSameVolume(volume))
            throw new IOException("Seçilen USB çıkarılmış veya sürücü harfi değişmiş. Sürücüyü yeniden seçin.");
    }

    private static string ReadChoice()
    {
        return (Console.ReadLine() ?? "Q").Trim().ToUpperInvariant();
    }

    private static HashSet<string> Extensions(string extensions)
    {
        return new HashSet<string>(extensions.Split(' '), StringComparer.OrdinalIgnoreCase);
    }

    private static string Display(string value)
    {
        var result = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            if (UsbNative.IsInvisible(c))
                result.AppendFormat("\\u{0:X4}", (int)c);
            else
                result.Append(c);
        }
        return result.ToString();
    }

    private static bool IsOperationError(Exception error)
    {
        return error is IOException || error is Win32Exception || error is UnauthorizedAccessException;
    }

    private sealed class Inspection
    {
        internal readonly List<string> Candidates = new List<string>();
        internal int RootEntries;
        internal int Displayed;
        internal int UnreadableDirectories;
    }
}
