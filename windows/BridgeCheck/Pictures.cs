using System.Runtime.InteropServices.WindowsRuntime;
using Rootvault.Core;
using Windows.Data.Pdf;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace Rootvault.BridgeCheck;

/// <summary>QR codes as PNG files, in place of a camera and of a screen in front of it.</summary>
internal static class Pictures
{
    /// <summary>One file for each text, in order. What was in the folder goes.</summary>
    public static void Draw(string folder, params string[] texts)
    {
        Directory.CreateDirectory(folder);
        foreach (var old in Directory.GetFiles(folder, "*.png")) File.Delete(old);
        for (var i = 0; i < texts.Length; i++) File.WriteAllBytes(Path.Combine(folder, $"{i:00}.png"), Png(texts[i]));
    }

    public static byte[] Png(string text)
    {
        const int Quiet = 4, Pixel = 6;
        var code = Bridge.QrModules(text);
        var width = (int)code.Width;
        var side = (width + 2 * Quiet) * Pixel;
        var pixels = new byte[side * side * 4];
        for (var y = 0; y < side; y++)
        {
            for (var x = 0; x < side; x++)
            {
                var (column, row) = (x / Pixel - Quiet, y / Pixel - Quiet);
                var dark = column >= 0 && row >= 0 && column < width && row < width && code.Dark[row * width + column] != 0;
                var at = (y * side + x) * 4;
                pixels[at] = pixels[at + 1] = pixels[at + 2] = dark ? (byte)0 : (byte)255;
                pixels[at + 3] = 255;
            }
        }
        using var stream = new InMemoryRandomAccessStream();
        var encoder = BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, stream).AsTask().Result;
        encoder.SetPixelData(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore, (uint)side, (uint)side, 96, 96, pixels);
        encoder.FlushAsync().AsTask().Wait();
        return Bytes(stream);
    }

    /// <summary>What the code in these pictures brings, taken from as many as it needs.</summary>
    public static byte[] Read(string folder)
    {
        using var parts = new QrScanner();
        foreach (var file in Directory.GetFiles(folder, "*.png").Order(StringComparer.Ordinal))
        {
            string text;
            try
            {
                text = Bridge.ReadQrPicture(File.ReadAllBytes(file));
            }
            catch (RvException)
            {
                continue;
            }
            if (parts.Push(text) is { } all) return all;
        }
        throw new InvalidOperationException($"only {parts.Progress()} in the pictures");
    }

    /// <summary>A page of a PDF, as a photo of the paper would show it.</summary>
    public static byte[] Page(byte[] pdf, uint page)
    {
        using var source = new InMemoryRandomAccessStream();
        source.WriteAsync(pdf.AsBuffer()).AsTask().Wait();
        var document = PdfDocument.LoadFromStreamAsync(source).AsTask().Result;
        using var stream = new InMemoryRandomAccessStream();
        document.GetPage(page).RenderToStreamAsync(stream, new PdfPageRenderOptions { DestinationWidth = 1600 }).AsTask().Wait();
        return Bytes(stream);
    }

    private static byte[] Bytes(InMemoryRandomAccessStream stream)
    {
        var bytes = new byte[stream.Size];
        stream.Seek(0);
        stream.AsStreamForRead().ReadExactly(bytes);
        return bytes;
    }
}
