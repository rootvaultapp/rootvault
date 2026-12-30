using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>
/// A QR code for the camera of another device. What does not fit into one code is shown as
/// several, one after the other. Black on white in the dark theme too: scanners expect that.
/// </summary>
internal sealed partial class QrCodeView : UserControl
{
    private const int Quiet = 4; // Modules left white around the code (ISO/IEC 18004).
    private const double Side = 340;

    private readonly QrModules[] codes;
    private readonly Image image = new() { Name = "QrCode", HorizontalAlignment = HorizontalAlignment.Center, Stretch = Stretch.Fill };
    private readonly TextBlock part = Ui.Note("");
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(350) }; // As in the other apps.
    private WriteableBitmap? bitmap;
    private byte[] pixels = [];
    private int shown;

    /// <param name="parts">The texts of the codes.</param>
    internal QrCodeView(string[] parts)
    {
        codes = [.. parts.Select(Bridge.QrModules)];
        AutomationProperties.SetName(image, "QR code for the camera of the other device");
        part.Name = "QrPart";
        part.HorizontalAlignment = HorizontalAlignment.Center;
        part.Visibility = Ui.Shown(codes.Length > 1);
        Content = Ui.Column(4, image, part);
        timer.Tick += (_, _) =>
        {
            shown = (shown + 1) % codes.Length;
            Draw();
        };
        Loaded += (_, _) =>
        {
            Draw();
            XamlRoot.Changed += OnScale;
            if (codes.Length > 1) timer.Start();
        };
        Unloaded += (_, _) =>
        {
            timer.Stop();
            if (XamlRoot != null) XamlRoot.Changed -= OnScale;
        };
    }

    private void OnScale(XamlRoot sender, XamlRootChangedEventArgs args) => Draw();

    private void Draw()
    {
        if (XamlRoot is not { } root || codes.Length == 0) return;
        var code = codes[shown];
        var width = (int)code.Width;
        // Whole pixels per module keep the edges sharp. The last part is often a smaller code; it
        // gets the same white square, so that the page does not jump.
        var widest = codes.Max(c => (int)c.Width) + 2 * Quiet;
        var side = widest * Math.Max(1, (int)(Side * root.RasterizationScale) / widest);
        var pixel = side / (width + 2 * Quiet);
        var edge = (side - width * pixel) / 2;
        if (bitmap?.PixelWidth != side)
        {
            bitmap = new WriteableBitmap(side, side);
            pixels = new byte[side * side * 4];
            image.Source = bitmap;
        }
        image.Width = image.Height = side / root.RasterizationScale;
        Array.Fill(pixels, (byte)255);
        for (var i = 0; i < code.Dark.Length; i++)
        {
            if (code.Dark[i] == 0) continue;
            var (x, y) = (edge + i % width * pixel, edge + i / width * pixel);
            for (var line = y; line < y + pixel; line++)
            {
                for (var at = (line * side + x) * 4; at < (line * side + x + pixel) * 4; at += 4) pixels[at] = pixels[at + 1] = pixels[at + 2] = 0;
            }
        }
        pixels.CopyTo(bitmap.PixelBuffer);
        bitmap.Invalidate();
        part.Text = $"Part {shown + 1} of {codes.Length}";
    }
}
