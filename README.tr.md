# USB Kurtarma

[English guide](README.md)

USB bellekleri Microsoft Defender ile tarayan ve zararlıların gizlediği verileri tekrar görünür yapan taşınabilir Windows aracı.

## İndirme ve kullanım

1. [UsbKurtarma.exe](https://github.com/h-skycloud/usb-kurtarma/releases/latest/download/UsbKurtarma.exe) dosyasını indir ve bilgisayarında çalıştır.
2. Listeden USB belleğin numarasını seç ve ekrandaki sürücü harfini kontrol et.
3. **Enter** tuşuna bas. Araç belleği tarar, tespitleri Defender karantinasına bırakır, doğrulanmış kalıntıları giderir ve uygun verileri görünür yapar. Son tarama, kalan tehditleri veya tarama hatalarını bildirir.

EXE’yi herkes indirip kullanabilir. Windows’ta .NET Framework 4.8 ve etkin Microsoft Defender gerekir. Windows Otomatik Kullan ayarını kapalı tut ve inceleme sırasında USB içindeki dosyaları açma.

Uygulama Windows’un arayüz dili Türkçeyse Türkçe, diğer durumlarda İngilizce açılır. Her iki menüde de **L** yazıp **Enter** tuşuna basarak dili değiştirebilirsin.

EXE dijital olarak imzasızdır. SHA-256 değeri [sürüm notlarında](https://github.com/h-skycloud/usb-kurtarma/releases/latest) yer alır.

## Kapsam

- CutFailMiner ve yaygın USB kısayol, Autorun ve dosya gizleme davranışlarının incelenmesi.
- USB içeriklerini çalıştırmadan Defender taraması ve gerektiğinde karantina.
- Uygun veriler için yerinde görünürlük onarımı ve doğrulanamayan başlatıcıların inceleme için işaretlenmesi.

Zararlı tespiti Defender’ın güncel korumasına ve doğrulanabilen dosya izlerine dayanır.

## Derleme

Windows’ta .NET SDK ile şu komutu çalıştır.

```powershell
dotnet build UsbKurtarma.csproj -c Release
```

Taşınabilir EXE `bin/Release/net48/UsbKurtarma.exe` yolunda oluşur.
