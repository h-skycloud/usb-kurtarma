# USB Recovery

[Türkçe kılavuz](README.tr.md)

A portable Windows tool that scans USB drives with Microsoft Defender and makes files hidden by malware visible again.

## Download and use

1. Download [UsbKurtarma.exe](https://github.com/h-skycloud/usb-kurtarma/releases/latest/download/UsbKurtarma.exe) and run it from your computer.
2. Enter the number for your USB drive and check the drive letter shown.
3. Press **Enter** to scan the drive, let Defender quarantine detections, remove verified remnants and unhide eligible data. The final scan reports any remaining detections or scan errors.

The executable is available for anyone to download and use. It requires Windows with .NET Framework 4.8 and an active Microsoft Defender installation. Keep Windows AutoPlay off and leave files on the USB drive closed during inspection.

The interface starts in Turkish when the Windows display language is Turkish and in English otherwise. Type **L** and press **Enter** in either menu to switch languages.

The executable is unsigned. Its SHA-256 checksum is listed in the [release notes](https://github.com/h-skycloud/usb-kurtarma/releases/latest).

## What it handles

- CutFailMiner and common USB shortcut, Autorun and file-hiding patterns.
- Defender scanning and quarantine without running files from the USB drive.
- In-place visibility repair for eligible data, with unverified launchers flagged for review.

Detection depends on Defender's current protection and the evidence present on the drive.

## Build

On Windows with the .NET SDK, run the following command.

```powershell
dotnet build UsbKurtarma.csproj -c Release
```

The portable executable is created at `bin/Release/net48/UsbKurtarma.exe`.
