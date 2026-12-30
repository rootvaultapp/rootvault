using System.Runtime.InteropServices.WindowsRuntime;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>What the camera has read so far: everything, or a line that says how far it is.</summary>
internal readonly record struct Read<T>(T? All, string SoFar = "") where T : class;

/// <summary>
/// Read a QR code with a camera. The camera is on only while this dialog is open; a lock, a
/// hidden or minimized window and Cancel switch it off at once. No picture is ever kept.
/// </summary>
internal static class QrScan
{
    /// <summary>The parts of a code for pairing.</summary>
    public static Func<Func<string, Read<byte[]>>> Payload => () =>
    {
        var parts = new QrScanner();
        return text => new(parts.Push(text), parts.Progress() is { Total: > 0 } p ? $"Read {p.Seen} of {p.Total} parts" : "");
    };

    /// <summary>The network of a Wi-Fi code.</summary>
    public static Func<Func<string, Read<WifiQr>>> Wifi => () => text => new(Bridge.ParseWifiQr(text));

    /// <summary>The text of a paper backup's code.</summary>
    public static Func<Func<string, Read<string>>> Paper => () => text =>
        Bridge.IsPaperCode(text) ? new(text) : throw new RvException.Invalid("This is not the code of a Rootvault paper backup.");

    /// <param name="otherwise">What to do instead when there is no camera.</param>
    /// <param name="reader">Makes one that takes the text of each code. What it throws is shown, and the scan goes on.</param>
    /// <returns>Null when the user gave up or the app locked.</returns>
    public static async Task<T?> Ask<T>(Dialogs dialogs, string title, string intro, string otherwise, Func<Func<string, Read<T>>> reader) where T : class
    {
        var picker = new ComboBox { Name = "Camera", Header = "Camera", HorizontalAlignment = HorizontalAlignment.Stretch, Visibility = Visibility.Collapsed };
        var picture = new Image { Name = "CameraPicture", MaxHeight = 280, Visibility = Visibility.Collapsed };
        AutomationProperties.SetName(picture, "Picture of the camera");
        var state = Ui.Live(Ui.Text("Looking for a camera…"));
        state.Name = "ScanState";
        var problem = Ui.Live(Ui.Text("", "Problem"));
        (problem.Name, problem.Visibility) = ("ScanProblem", Visibility.Collapsed);
        T? found = null;

        void Say(TextBlock where, string text)
        {
            if (where.Text == text) return;
            where.Text = text;
            where.Visibility = Ui.Shown(text.Length > 0);
            if (text.Length > 0) Ui.Announce(where);
        }

        async Task Watch(Cameras cameras, CameraInfo camera, CancellationToken stop)
        {
            var queue = picture.DispatcherQueue;
            var read = reader();
            using var end = CancellationTokenSource.CreateLinkedTokenSource(stop);
            var drawing = 0;
            var last = "";
            WriteableBitmap? bitmap = null;
            void See(GrayFrame frame)
            {
                if (stop.IsCancellationRequested || found != null) return;
                if (Interlocked.Exchange(ref drawing, 1) == 0)
                {
                    var (width, height, pixels) = Preview(frame);
                    var queued = queue.TryEnqueue(() =>
                    {
                        Volatile.Write(ref drawing, 0);
                        if (stop.IsCancellationRequested) return;
                        if (bitmap?.PixelWidth != width || bitmap.PixelHeight != height) picture.Source = bitmap = new WriteableBitmap(width, height);
                        pixels.CopyTo(bitmap.PixelBuffer);
                        bitmap.Invalidate();
                        picture.Visibility = Visibility.Visible;
                        if (state.Text == Starting) Say(state, "Hold the code in front of the camera.");
                    });
                    if (!queued) Volatile.Write(ref drawing, 0);
                }
                // The same part stays in front of the camera for many frames.
                if (Bridge.ReadQrFrame((uint)frame.Width, (uint)frame.Height, (uint)frame.Width, frame.Pixels) is not { } text || text == last) return;
                last = text;
                try
                {
                    var got = read(text);
                    queue.TryEnqueue(() =>
                    {
                        if (stop.IsCancellationRequested || found != null) return;
                        Say(problem, "");
                        if (got.SoFar.Length > 0) Say(state, got.SoFar);
                        if (got.All == null) return;
                        found = got.All;
                        end.Cancel();
                    });
                }
                catch (RvException e)
                {
                    var wrong = Errors.Text(e);
                    queue.TryEnqueue(() => { if (!stop.IsCancellationRequested) Say(problem, wrong); });
                }
            }
            await cameras.Run(camera, See, end.Token);
        }

        async Task Run(CancellationToken closed)
        {
            var cameras = Cameras.Of();
            CameraInfo[] known;
            try
            {
                known = await cameras.List();
            }
            catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
            {
                known = [];
            }
            if (closed.IsCancellationRequested) return;
            if (known.Length == 0)
            {
                Say(state, "");
                Say(problem, $"This computer has no camera that Rootvault can use. {otherwise}");
                await Closing(closed);
                return;
            }
            foreach (var camera in known) picker.Items.Add(camera.Name);
            picker.SelectedIndex = 0;
            picker.Visibility = Ui.Shown(known.Length > 1);
            var another = new CancellationTokenSource();
            picker.SelectionChanged += (_, _) => another.Cancel();
            while (!closed.IsCancellationRequested && found == null)
            {
                another = new CancellationTokenSource();
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(closed, another.Token);
                Say(problem, "");
                Say(state, Starting);
                try
                {
                    await Watch(cameras, known[Math.Max(0, picker.SelectedIndex)], stop.Token);
                }
                catch (CameraException e)
                {
                    Say(state, "");
                    Say(problem, $"{e.Message} {otherwise}");
                    // Another camera may work.
                    await Closing(stop.Token);
                }
                picture.Visibility = Visibility.Collapsed;
                picture.Source = null;
            }
        }

        await dialogs.ShowWhile(title, intro, Ui.Column(8, picker, picture, state, problem), Run);
        return found;
    }

    private const string Starting = "Starting the camera…";

    private static async Task Closing(CancellationToken stop)
    {
        var ended = new TaskCompletionSource();
        using var _ = stop.Register(() => ended.TrySetResult());
        await ended.Task;
    }

    /// <summary>Small and gray: enough to see where the code is.</summary>
    private static (int Width, int Height, byte[] Pixels) Preview(GrayFrame frame)
    {
        var step = Math.Max(1, (int)Math.Ceiling(frame.Width / 640.0));
        var (width, height) = (frame.Width / step, frame.Height / step);
        var pixels = new byte[width * height * 4];
        for (var y = 0; y < height; y++)
        {
            for (var x = 0; x < width; x++)
            {
                var at = (y * width + x) * 4;
                pixels[at] = pixels[at + 1] = pixels[at + 2] = frame.Pixels[y * step * frame.Width + x * step];
                pixels[at + 3] = 255;
            }
        }
        return (width, height, pixels);
    }
}
