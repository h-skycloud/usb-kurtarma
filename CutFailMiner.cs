using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using static UsbText;

internal static partial class UsbKurtarma
{
    private const string DataFolder = "USB Drive";
    private const string ArtifactFolder = "sysvolume";
    private const string Launcher = "USB Drive.lnk";
    private const string MarkerHash = "88861FD3AA82E85917476439C4C40052B922561DFE02EA6C64AED9EC19A644BA";
    private static readonly Regex ArtifactName = new Regex(@"^u[0-9]{6}\.(?:vbs|bat|dat|bin)\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex ScriptReference = new Regex(@"(?:^|[^\w])sysvolume[\\/]u[0-9]{6}\.vbs\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Guid ShellLinkClass = new Guid("00021401-0000-0000-C000-000000000046");

    private static void CleanCutFailMiner(UsbVolume volume, bool alreadyApproved = false, bool alreadyScanned = false)
    {
        ConfirmVolume(volume);
        UsbEntry[] root = UsbNative.ReadEntries(volume, "").ToArray();
        UsbEntry data = FindRootEntry(root, DataFolder);
        UsbEntry artifacts = FindRootEntry(root, ArtifactFolder);
        UsbEntry launcher = FindRootEntry(root, Launcher);

        if (!IsPlainDirectory(data))
            throw new IOException(Text("USB Drive veri klasörü doğrulanamadı.", "The USB Drive data folder could not be verified."));
        if (launcher == null && artifacts == null && (data.Attributes & Concealed) == 0)
        {
            Console.WriteLine(Text("Veri klasörü görünür. Bu CutFailMiner profiline ait kalıntı bulunmadı.",
                "The data folder is visible. No remnants matching this CutFailMiner profile were found."));
            return;
        }
        if (!IsPlainDirectory(artifacts) || (artifacts.Attributes & FileAttributes.System) == 0)
            throw new IOException(Text("CutFailMiner için sistem işaretli sysvolume klasörü doğrulanamadı.",
                "The sysvolume folder marked as System could not be verified for CutFailMiner."));
        if (launcher != null && (!IsRegularFile(launcher) ||
            !UsbNative.CheckSmallFile(volume, Launcher, 65536, IsCutFailMinerShortcut)))
            throw new IOException(Text("USB Drive.lnk, CutFailMiner kısayoluyla eşleşmedi.", "USB Drive.lnk did not match the CutFailMiner shortcut."));

        UsbEntry[] files = ReadArtifacts(volume);
        if (launcher == null && files.Any(entry => !IsVerifiedMarker(volume, entry)))
            throw new IOException(Text("Kısayol olmadan sysvolume içindeki dosyalar doğrulanamadı.",
                "The files in sysvolume could not be verified without the shortcut."));

        if (!alreadyApproved)
        {
            Console.WriteLine(Text("Defender sysvolume içindeki betikleri ve yükü tarayacak. USB Drive klasörü yerinde görünür yapılacak.",
                "Defender will scan the scripts and payload in sysvolume. The USB Drive folder will be unhidden in place."));
            string confirmation = volume.Root.Substring(0, 2);
            Console.Write(Text("Başlatmak için {0} yazın > ", "Type {0} to start > "), confirmation);
            if (ReadChoice() != confirmation)
                return;
        }

        ConfirmVolume(volume);
        if (!alreadyScanned && files.Any(entry => !entry.Name.EndsWith(".bin", StringComparison.OrdinalIgnoreCase)))
        {
            int result = RunDefender(volume, ArtifactFolder, false);
            ConfirmVolume(volume);
            if (result != 0)
            {
                Console.WriteLine(Text("Defender yönetici izniyle yeniden deneniyor. Windows sorarsa Microsoft Defender’ı onaylayın.",
                    "Retrying Defender with administrator permission. Approve Microsoft Defender if Windows prompts you."));
                result = RunDefender(volume, ArtifactFolder);
                ConfirmVolume(volume);
            }
            if (result != 0)
                throw new IOException(string.Format(Text("Defender temizliği tamamlayamadı. Sonuç kodu: {0}",
                    "Defender could not complete the cleanup. Exit code: {0}"), result));
            Console.WriteLine(Text("Microsoft Defender sysvolume taramasını tamamladı.", "Microsoft Defender finished scanning sysvolume."));
        }

        files = ReadArtifacts(volume);
        if (files.Any(entry => !IsVerifiedMarker(volume, entry)))
            throw new IOException(Text("sysvolume içinde Defender’ın gidermediği veya doğrulanamayan dosya var.",
                "A file in sysvolume remains unverified or was not removed by Defender."));

        foreach (UsbEntry entry in files)
        {
            if (!UsbNative.CheckSmallFile(volume, ArtifactFolder + "\\" + entry.Name, 4, HasMarkerHash, true))
                throw new IOException(Text("Doğrulanan yardımcı dosya işlem sırasında değişti.", "The verified companion file changed during cleanup."));
            Console.WriteLine(Text("Doğrulanmış yardımcı dosya kaldırıldı: {0}", "Removed the verified companion file: {0}"), entry.Name);
        }

        if (launcher != null)
        {
            if (!UsbNative.CheckSmallFile(volume, Launcher, 65536, IsCutFailMinerShortcut, true))
                throw new IOException(Text("Kısayol işlem sırasında değişti.", "The shortcut changed during cleanup."));
            Console.WriteLine(Text("Zararlı kısayol kaldırıldı: {0}", "Removed the malicious shortcut: {0}"), Launcher);
        }

        UsbNative.Reveal(volume, DataFolder, Concealed, false);
        UsbNative.DeleteEmptyDirectory(volume, ArtifactFolder);
        ConfirmVolume(volume);

        root = UsbNative.ReadEntries(volume, "").ToArray();
        data = FindRootEntry(root, DataFolder);
        if (!IsPlainDirectory(data) || (data.Attributes & Concealed) != 0
            || FindRootEntry(root, Launcher) != null || FindRootEntry(root, ArtifactFolder) != null)
            throw new IOException(Text("Temizlik sonrası USB doğrulaması tamamlanamadı.", "USB verification did not complete after cleanup."));
        Console.WriteLine(Text("CutFailMiner temizliği doğrulandı. Veri klasörü görünür: {0}",
            "CutFailMiner cleanup verified. The data folder is visible: {0}"), volume.Root + DataFolder);
    }

    private static UsbEntry[] ReadArtifacts(UsbVolume volume)
    {
        UsbEntry[] files = UsbNative.ReadEntries(volume, ArtifactFolder + "\\").ToArray();
        if (files.Any(entry => !IsRegularFile(entry) || !ArtifactName.IsMatch(entry.Name)))
            throw new IOException(Text("sysvolume içinde CutFailMiner dosya kalıbına uymayan bir öge var.",
                "An entry in sysvolume does not match the CutFailMiner file pattern."));
        return files;
    }

    private static bool IsVerifiedMarker(UsbVolume volume, UsbEntry entry)
    {
        return entry.Name.EndsWith(".bin", StringComparison.OrdinalIgnoreCase)
            && UsbNative.CheckSmallFile(volume, ArtifactFolder + "\\" + entry.Name, 4, HasMarkerHash);
    }

    private static bool HasMarkerHash(byte[] bytes)
    {
        if (bytes.Length != 4)
            return false;
        using (SHA256 hash = SHA256.Create())
            return BitConverter.ToString(hash.ComputeHash(bytes)).Replace("-", "") == MarkerHash;
    }

    private static bool IsCutFailMinerShortcut(byte[] bytes)
    {
        if (!HasShellLinkHeader(bytes))
            return false;
        return ScriptReference.IsMatch(Encoding.ASCII.GetString(bytes))
            || ScriptReference.IsMatch(Encoding.Unicode.GetString(bytes))
            || ScriptReference.IsMatch(Encoding.Unicode.GetString(bytes, 1, bytes.Length - 1));
    }

    private static bool HasShellLinkHeader(byte[] bytes)
    {
        return bytes.Length >= 76 && BitConverter.ToUInt32(bytes, 0) == 76
            && bytes.Skip(4).Take(16).SequenceEqual(ShellLinkClass.ToByteArray());
    }

    private static UsbEntry FindRootEntry(UsbEntry[] entries, string name)
    {
        return entries.FirstOrDefault(entry => entry.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsPlainDirectory(UsbEntry entry)
    {
        return entry != null && (entry.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint))
            == FileAttributes.Directory;
    }

    private static bool IsRegularFile(UsbEntry entry)
    {
        return (entry.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;
    }
}
