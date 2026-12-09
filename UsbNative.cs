using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using static UsbText;

internal sealed class UsbVolume
{
    internal readonly string Root;
    internal readonly string VolumePath;
    internal readonly string Label;
    internal readonly uint Serial;

    internal UsbVolume(string root, string volumePath, string label, uint serial)
    {
        Root = root;
        VolumePath = volumePath;
        Label = label;
        Serial = serial;
    }

    internal static UsbVolume[] List()
    {
        var scope = new ManagementScope(@"root\Microsoft\Windows\Storage");
        var diskNumbers = new HashSet<uint>();
        using (var disks = new ManagementObjectSearcher(scope, new ObjectQuery(
            "SELECT Number FROM MSFT_Disk WHERE BusType = 7 AND IsBoot = FALSE AND IsSystem = FALSE")))
        using (ManagementObjectCollection matches = disks.Get())
        {
            foreach (ManagementBaseObject disk in matches)
                using (disk)
                    diskNumbers.Add((uint)disk["Number"]);
        }

        if (diskNumbers.Count == 0)
            return new UsbVolume[0];

        var volumes = new List<UsbVolume>();
        using (var partitions = new ManagementObjectSearcher(scope, new ObjectQuery(
            "SELECT DiskNumber, DriveLetter FROM MSFT_Partition WHERE IsBoot = FALSE AND IsSystem = FALSE")))
        using (ManagementObjectCollection matches = partitions.Get())
        {
            foreach (ManagementBaseObject partition in matches)
            {
                using (partition)
                {
                    if (partition["DiskNumber"] == null || !diskNumbers.Contains((uint)partition["DiskNumber"]))
                        continue;
                    string letter = Convert.ToString(partition["DriveLetter"], CultureInfo.InvariantCulture).ToUpperInvariant();
                    if (letter.Length != 1 || letter[0] < 'A' || letter[0] > 'Z')
                        continue;
                    UsbVolume volume = UsbNative.TryGetVolume(letter + @":\");
                    if (volume != null)
                        volumes.Add(volume);
                }
            }
        }
        return volumes.OrderBy(volume => volume.Root, StringComparer.Ordinal).ToArray();
    }
}

internal sealed class UsbEntry
{
    internal readonly string Name;
    internal readonly FileAttributes Attributes;

    internal UsbEntry(string name, FileAttributes attributes)
    {
        Name = name;
        Attributes = attributes;
    }
}

internal static class UsbNative
{
    private const uint OpenExisting = 3;
    private const uint OpenReparsePoint = 0x00200000;
    private const uint BackupSemantics = 0x02000000;
    private const uint ReadAttributes = 0x0080;
    private const uint WriteAttributes = 0x0100;
    private const uint GenericRead = 0x80000000;
    private const uint DeleteAccess = 0x00010000;
    private const uint VolumeNameGuid = 1;
    private const int BasicInfoClass = 0;
    private const int DispositionInfoClass = 4;
    private static readonly char[] InvalidNameChars = Path.GetInvalidFileNameChars();

    internal static UsbVolume TryGetVolume(string root)
    {
        var volumePath = new StringBuilder(64);
        if (!GetVolumeNameForVolumeMountPoint(root, volumePath, volumePath.Capacity))
            return null;

        var label = new StringBuilder(261);
        uint serial;
        if (!GetVolumeInformation(volumePath.ToString(), label, label.Capacity, out serial,
            IntPtr.Zero, IntPtr.Zero, null, 0))
            return null;
        return new UsbVolume(root, volumePath.ToString(), label.ToString(), serial);
    }

    internal static bool IsSameVolume(UsbVolume selected)
    {
        UsbVolume current = TryGetVolume(selected.Root);
        return current != null && current.Serial == selected.Serial
            && StringComparer.OrdinalIgnoreCase.Equals(current.VolumePath, selected.VolumePath);
    }

    internal static bool EntryExists(UsbVolume volume, string relativePath)
    {
        if (GetFileAttributes(volume.VolumePath + relativePath) != uint.MaxValue)
            return true;
        int error = Marshal.GetLastWin32Error();
        if (error == 2 || error == 3)
            return false;
        throw new Win32Exception(error);
    }

    internal static IEnumerable<UsbEntry> ReadEntries(UsbVolume volume, string parent)
    {
        string directory = volume.VolumePath + parent;
        string path = directory.TrimEnd('\\');
        using (SafeFileHandle folder = parent.Length == 0 ? null : OpenPath(path, ReadAttributes))
        {
            if (folder != null && !MatchesPath(folder, volume, path))
                throw new Win32Exception(5);

            FindData entry;
            using (FindHandle search = FindFirstFile(directory + "*", out entry))
            {
                if (search.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 2)
                        yield break;
                    throw new Win32Exception(error);
                }
                do
                {
                    if (entry.Name != "." && entry.Name != "..")
                        yield return new UsbEntry(entry.Name, entry.Attributes);
                } while (FindNextFile(search, out entry));

                int lastError = Marshal.GetLastWin32Error();
                if (lastError != 18)
                    throw new Win32Exception(lastError);
            }
        }
    }

    internal static bool Reveal(UsbVolume volume, string relativePath, FileAttributes concealed, bool requireAll = true)
    {
        string path = volume.VolumePath + relativePath;
        using (SafeFileHandle file = OpenPath(path, ReadAttributes | WriteAttributes))
        {
            if (!MatchesPath(file, volume, path))
                return false;

            BasicInfo info;
            int length = Marshal.SizeOf(typeof(BasicInfo));
            if (!GetFileInformationByHandleEx(file, BasicInfoClass, out info, length))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            FileAttributes present = info.Attributes & concealed;
            if (present == 0 || (requireAll && present != concealed))
                return false;

            // A zero timestamp means leave that timestamp alone.
            var update = new BasicInfo { Attributes = info.Attributes & ~concealed };
            if (update.Attributes == 0)
                update.Attributes = FileAttributes.Normal;
            if (!SetFileInformationByHandle(file, BasicInfoClass, ref update, length))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return true;
        }
    }

    internal static bool CheckSmallFile(UsbVolume volume, string relativePath, int maxLength,
        Func<byte[], bool> matches, bool remove = false)
    {
        string path = volume.VolumePath + relativePath;
        uint access = GenericRead | ReadAttributes;
        if (remove)
            access |= DeleteAccess;
        using (SafeFileHandle handle = OpenPath(path, access, FileShare.Read))
        {
            if (!MatchesPath(handle, volume, path))
                return false;
            using (var stream = new FileStream(handle, FileAccess.Read))
            {
                if (stream.Length > maxLength)
                    return false;
                var bytes = new byte[(int)stream.Length];
                int offset = 0;
                while (offset < bytes.Length)
                {
                    int count = stream.Read(bytes, offset, bytes.Length - offset);
                    if (count == 0)
                        return false;
                    offset += count;
                }
                if (!matches(bytes))
                    return false;
                if (remove)
                    DeleteByHandle(handle);
                return true;
            }
        }
    }

    internal static void DeleteEmptyDirectory(UsbVolume volume, string relativePath)
    {
        string path = volume.VolumePath + relativePath;
        using (SafeFileHandle handle = OpenPath(path, ReadAttributes | DeleteAccess, FileShare.Read))
        {
            HandleInfo info;
            if (!MatchesPath(handle, volume, path) || !GetFileInformationByHandle(handle, out info)
                || (info.Attributes & FileAttributes.Directory) == 0)
                throw new IOException(Text("Doğrulanmış boş klasöre erişilemiyor.", "The verified empty folder could not be accessed."));
            DeleteByHandle(handle);
        }
    }

    private static void DeleteByHandle(SafeFileHandle handle)
    {
        byte delete = 1;
        if (!SetFileDisposition(handle, DispositionInfoClass, ref delete, sizeof(byte)))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    internal static bool IsOrdinaryName(string name)
    {
        return name.Length != 0 && name.IndexOfAny(InvalidNameChars) < 0
            && !name.EndsWith(" ", StringComparison.Ordinal) && !name.EndsWith(".", StringComparison.Ordinal)
            && !name.Any(IsInvisible);
    }

    internal static bool IsInvisible(char character)
    {
        return char.IsControl(character) || (character != ' ' && char.IsWhiteSpace(character))
            || char.GetUnicodeCategory(character) == UnicodeCategory.Format;
    }

    private static SafeFileHandle OpenPath(string path, uint access, FileShare share = FileShare.Read | FileShare.Write)
    {
        // Keep the opened object in place and open a reparse point itself.
        SafeFileHandle file = CreateFile(path, access, share,
            IntPtr.Zero, OpenExisting, OpenReparsePoint | BackupSemantics, IntPtr.Zero);
        if (file.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            file.Dispose();
            throw new Win32Exception(error);
        }
        return file;
    }

    private static bool MatchesPath(SafeFileHandle file, UsbVolume volume, string expectedPath)
    {
        HandleInfo info;
        if (!GetFileInformationByHandle(file, out info))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Serial != volume.Serial)
            return false;

        var path = new StringBuilder(expectedPath.Length + 1);
        uint length = GetFinalPathNameByHandle(file, path, path.Capacity, VolumeNameGuid);
        return length > 0 && length < path.Capacity
            && StringComparer.OrdinalIgnoreCase.Equals(path.ToString(), expectedPath);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FindData
    {
        internal FileAttributes Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        internal uint SizeHigh, SizeLow, Reserved0, Reserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] internal string ShortName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicInfo
    {
        internal long Creation, Access, Write, Change;
        internal FileAttributes Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HandleInfo
    {
        internal FileAttributes Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        internal uint Serial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    private sealed class FindHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private FindHandle() : base(true) { }
        protected override bool ReleaseHandle() { return FindClose(handle); }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder output, int capacity);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetVolumeInformation(string root, StringBuilder label, int labelCapacity,
        out uint serial, IntPtr maxComponentLength, IntPtr fileSystemFlags, StringBuilder fileSystem, int fileSystemCapacity);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern FindHandle FindFirstFile(string pattern, out FindData data);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool FindNextFile(FindHandle search, out FindData data);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr search);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFileAttributes(string path);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out HandleInfo info);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, int capacity, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out BasicInfo info, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref BasicInfo info, int size);
    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    private static extern bool SetFileDisposition(SafeFileHandle handle, int infoClass, ref byte delete, int size);
}
