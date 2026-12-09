# USB Kurtarma

USB bellekleri Microsoft Defender ile tarayan ve zararlıların gizlediği verileri tekrar görünür yapan taşınabilir Windows aracı.

## Kullanım

1. [GitHub Releases](https://github.com/h-skycloud/usb-kurtarma/releases/latest) sayfasından `UsbKurtarma.exe` dosyasını indir ve bilgisayarında çalıştır.
2. Listeden USB belleğin numarasını seç. Sürücü harfini kontrol et.
3. **Enter** tuşuna bas. Araç seçilen belleği tarar, tespitleri Defender karantinasına bırakır, doğrulanmış kalıntıları giderir ve uygun veri öğelerinin görünürlüğünü onarır. Son tarama, kalan tehditleri veya tarama hatalarını bildirir.

Windows’ta .NET Framework 4.8 ve etkin Microsoft Defender gerekir. Windows Otomatik Kullan ayarını kapalı tut ve inceleme sırasında USB içindeki kısayolları açma.

## Kapsam

- CutFailMiner ve yaygın USB kısayol, Autorun ve gizleme davranışları için konuma ve dosya kanıtına göre inceleme.
- USB içeriklerini çalıştırmadan tarama ve gerekirse Defender karantinası.
- Öznitelik onarımında dosyaların yerinde korunması. Doğrulanamayan başlatıcıların inceleme için işaretlenmesi.

Zararlı tespiti Defender’ın güncel korumasına ve doğrulanabilen dosya izlerine dayanır.

## Derleme

Windows’ta .NET SDK ile şu komutu çalıştır.

```powershell
dotnet build UsbKurtarma.csproj -c Release
```

Taşınabilir uygulama `bin/Release/net48/UsbKurtarma.exe` yolunda oluşur.
