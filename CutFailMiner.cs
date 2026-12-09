using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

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
            throw new IOException("USB Drive veri klasörü doğrulanamadı.");
        if (launcher == null && artifacts == null && (data.Attributes & Concealed) == 0)
        {
            Console.WriteLine("Veri klasörü görünür. Bu CutFailMiner profiline ait kalıntı bulunmadı.");
            return;
        }
        if (!IsPlainDirectory(artifacts) || (artifacts.Attributes & FileAttributes.System) == 0)
            throw new IOException("CutFailMiner için sistem işaretli sysvolume klasörü doğrulanamadı.");
        if (launcher != null && (!IsRegularFile(launcher) ||
            !UsbNative.CheckSmallFile(volume, Launcher, 65536, IsCutFailMinerShortcut)))
            throw new IOException("USB Drive.lnk, CutFailMiner kısayoluyla eşleşmedi.");

        UsbEntry[] files = ReadArtifacts(volume);
        if (launcher == null && files.Any(entry => !IsVerifiedMarker(volume, entry)))
            throw new IOException("Kısayol olmadan sysvolume içindeki dosyalar doğrulanamadı.");

        if (!alreadyApproved)
        {
            Console.WriteLine("Defender sysvolume içindeki betikleri ve yükü tarayacak. USB Drive klasörü yerinde görünür yapılacak.");
            string confirmation = volume.Root.Substring(0, 2);
            Console.Write("Başlatmak için " + confirmation + " yazın > ");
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
                Console.WriteLine("Defender yönetici izniyle yeniden deneniyor. Windows sorarsa Microsoft Defender’ı onaylayın.");
                result = RunDefender(volume, ArtifactFolder);
                ConfirmVolume(volume);
            }
            if (result != 0)
                throw new IOException("Defender temizliği tamamlayamadı. Sonuç kodu: " + result);
            Console.WriteLine("Microsoft Defender sysvolume taramasını tamamladı.");
        }

        files = ReadArtifacts(volume);
        if (files.Any(entry => !IsVerifiedMarker(volume, entry)))
            throw new IOException("sysvolume içinde Defender’ın gidermediği veya doğrulanamayan dosya var.");

        foreach (UsbEntry entry in files)
        {
            if (!UsbNative.CheckSmallFile(volume, ArtifactFolder + "\\" + entry.Name, 4, HasMarkerHash, true))
                throw new IOException("Doğrulanan yardımcı dosya işlem sırasında değişti.");
            Console.WriteLine("Doğrulanmış yardımcı dosya kaldırıldı: " + entry.Name);
        }

        if (launcher != null)
        {
            if (!UsbNative.CheckSmallFile(volume, Launcher, 65536, IsCutFailMinerShortcut, true))
                throw new IOException("Kısayol işlem sırasında değişti.");
            Console.WriteLine("Zararlı kısayol kaldırıldı: " + Launcher);
        }

        UsbNative.Reveal(volume, DataFolder, Concealed, false);
        UsbNative.DeleteEmptyDirectory(volume, ArtifactFolder);
        ConfirmVolume(volume);

        root = UsbNative.ReadEntries(volume, "").ToArray();
        data = FindRootEntry(root, DataFolder);
        if (!IsPlainDirectory(data) || (data.Attributes & Concealed) != 0
            || FindRootEntry(root, Launcher) != null || FindRootEntry(root, ArtifactFolder) != null)
            throw new IOException("Temizlik sonrası USB doğrulaması tamamlanamadı.");
        Console.WriteLine("CutFailMiner temizliği doğrulandı. Veri klasörü görünür: " + volume.Root + DataFolder);
    }

    private static UsbEntry[] ReadArtifacts(UsbVolume volume)
    {
        UsbEntry[] files = UsbNative.ReadEntries(volume, ArtifactFolder + "\\").ToArray();
        if (files.Any(entry => !IsRegularFile(entry) || !ArtifactName.IsMatch(entry.Name)))
            throw new IOException("sysvolume içinde CutFailMiner dosya kalıbına uymayan bir öge var.");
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
