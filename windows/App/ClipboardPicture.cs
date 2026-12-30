using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace Rootvault.App;

/// <summary>A picture somebody copied, for example a screenshot.</summary>
internal static class ClipboardPicture
{
    /// <summary>As a PNG file in memory; null when there is none.</summary>
    public static async Task<byte[]?> Read()
    {
        var content = Clipboard.GetContent();
        if (!content.Contains(StandardDataFormats.Bitmap)) return null;
        using var stream = await (await content.GetBitmapAsync()).OpenReadAsync();
        using var picture = await (await BitmapDecoder.CreateAsync(stream)).GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore);
        using var png = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, png);
        encoder.SetSoftwareBitmap(picture);
        await encoder.FlushAsync();
        png.Seek(0);
        var bytes = new byte[png.Size];
        await png.AsStreamForRead().ReadExactlyAsync(bytes);
        return bytes;
    }
}
