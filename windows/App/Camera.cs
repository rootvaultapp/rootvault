using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Devices.Enumeration;
using Windows.Graphics.Imaging;
using Windows.Media.Capture;
using Windows.Media.Capture.Frames;
using Windows.Media.MediaProperties;
using Windows.Storage.Streams;

namespace Rootvault.App;

internal sealed record CameraInfo(string Id, string Name);

/// <summary>A gray picture. Its pixels are only valid until the one who gets it returns.</summary>
internal readonly record struct GrayFrame(int Width, int Height, byte[] Pixels);

/// <summary>Why there is no picture, in words for the user.</summary>
internal sealed class CameraException(string message) : Exception(message);

/// <summary>The cameras of this computer, or pictures in their place for tests.</summary>
internal abstract class Cameras
{
    private byte[] pixels = [];

    /// <summary>
    /// With ROOTVAULT_CAMERA_SOURCE the PNG files of that folder are what the camera sees, one
    /// after the other; without the folder there is no camera.
    /// </summary>
    public static Cameras Of() => Environment.GetEnvironmentVariable("ROOTVAULT_CAMERA_SOURCE") is { Length: > 0 } folder
        ? new PictureCameras(folder)
        : new WindowsCameras();

    /// <summary>Switches none of them on.</summary>
    public abstract Task<CameraInfo[]> List();

    /// <summary>
    /// Keep the camera on until <paramref name="stop"/>. The frames come on other threads, never
    /// two at once; those that arrive while <paramref name="see"/> is busy are left out. Throws a
    /// <see cref="CameraException"/>.
    /// </summary>
    public async Task Run(CameraInfo camera, Action<GrayFrame> see, CancellationToken stop)
    {
        try
        {
            await Watch(camera, see, stop);
        }
        finally
        {
            // It may show a code that opens something.
            Array.Clear(pixels);
        }
    }

    protected abstract Task Watch(CameraInfo camera, Action<GrayFrame> see, CancellationToken stop);

    /// <summary>The brightness of a picture is the first part of the format cameras use.</summary>
    protected GrayFrame Gray(SoftwareBitmap picture)
    {
        using var converted = picture.BitmapPixelFormat == BitmapPixelFormat.Nv12 ? null : SoftwareBitmap.Convert(picture, BitmapPixelFormat.Nv12);
        var source = converted ?? picture;
        var (width, height) = (source.PixelWidth, source.PixelHeight);
        var size = width * height;
        var buffer = new Windows.Storage.Streams.Buffer((uint)(size + size / 2));
        source.CopyToBuffer(buffer);
        if (pixels.Length != size) pixels = new byte[size];
        buffer.CopyTo(0, pixels, 0, size);
        return new GrayFrame(width, height, pixels);
    }
}

internal sealed class WindowsCameras : Cameras
{
    public override async Task<CameraInfo[]> List() =>
        [.. (await DeviceInformation.FindAllAsync(DeviceClass.VideoCapture)).Where(d => d.IsEnabled).Select(d => new CameraInfo(d.Id, d.Name))];

    protected override async Task Watch(CameraInfo camera, Action<GrayFrame> see, CancellationToken stop)
    {
        try
        {
            // Disposed in any case and at once: that is what switches the camera off.
            using var capture = new MediaCapture();
            var ended = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var stopping = stop.Register(() => ended.TrySetResult(null));
            capture.Failed += (_, e) => ended.TrySetResult(e.Message);
            capture.CameraStreamStateChanged += (sender, _) =>
            {
                if (sender.CameraStreamState == Windows.Media.Devices.CameraStreamState.BlockedForPrivacy) ended.TrySetResult("Its picture is blocked, for example by a key or a cover on it.");
            };
            await capture.InitializeAsync(new MediaCaptureInitializationSettings
            {
                VideoDeviceId = camera.Id,
                StreamingCaptureMode = StreamingCaptureMode.Video,
                MemoryPreference = MediaCaptureMemoryPreference.Cpu,
            });
            if (stop.IsCancellationRequested) return;
            var source = capture.FrameSources.Values.FirstOrDefault(s => s.Info.SourceKind == MediaFrameSourceKind.Color)
                ?? throw new CameraException("This camera gives no picture that Rootvault can use.");
            await Choose(source);
            if (stop.IsCancellationRequested) return;
            using var reader = await capture.CreateFrameReaderAsync(source, MediaEncodingSubtypes.Nv12);
            reader.AcquisitionMode = MediaFrameReaderAcquisitionMode.Realtime;
            var busy = 0;
            reader.FrameArrived += (sender, _) =>
            {
                if (stop.IsCancellationRequested || Interlocked.Exchange(ref busy, 1) != 0) return;
                try
                {
                    using var frame = sender.TryAcquireLatestFrame();
                    using var picture = frame?.VideoMediaFrame?.SoftwareBitmap;
                    if (picture != null) see(Gray(picture));
                }
                catch (Exception e) when (e is COMException or ObjectDisposedException or ArgumentException)
                {
                    // This frame is lost; another one follows.
                }
                finally
                {
                    Volatile.Write(ref busy, 0);
                }
            };
            var status = await reader.StartAsync();
            if (status != MediaFrameReaderStartStatus.Success) throw new CameraException(InUse);
            if (await ended.Task is { } problem) throw new CameraException($"The camera stopped. {problem}");
        }
        catch (UnauthorizedAccessException)
        {
            throw new CameraException("Windows does not let Rootvault use the camera. In Windows' settings, under Privacy & security → Camera, turn on “Let desktop apps access your camera”.");
        }
        catch (Exception e) when (e is COMException or InvalidOperationException or IOException or ArgumentException)
        {
            if (!stop.IsCancellationRequested) throw new CameraException(InUse);
        }
    }

    private const string InUse = "The camera cannot be started. Another program may be using it.";

    /// <summary>Enough for a dense code, and few enough pixels to read several pictures a second.</summary>
    private static async Task Choose(MediaFrameSource source)
    {
        var best = source.SupportedFormats
            .Where(f => f.VideoFormat is { Width: >= 640, Height: >= 480 } && f.FrameRate is { Denominator: > 0 } rate && rate.Numerator / rate.Denominator >= 10)
            .MinBy(f => Math.Abs(f.VideoFormat.Width * (long)f.VideoFormat.Height - 1280 * 720));
        if (best == null) return;
        try
        {
            await source.SetFormatAsync(best);
        }
        catch (Exception e) when (e is COMException or UnauthorizedAccessException or InvalidOperationException)
        {
            // It keeps the format it has.
        }
    }
}

/// <summary>For tests, see <see cref="Cameras.Of"/>.</summary>
internal sealed class PictureCameras(string folder) : Cameras
{
    private string[] Files => Directory.Exists(folder) ? [.. Directory.GetFiles(folder, "*.png").Order(StringComparer.Ordinal)] : [];

    public override Task<CameraInfo[]> List() => Task.FromResult<CameraInfo[]>(Directory.Exists(folder) ? [new CameraInfo(folder, "Pictures")] : []);

    protected override async Task Watch(CameraInfo camera, Action<GrayFrame> see, CancellationToken stop) => await Task.Run(async () =>
    {
        // Looks again each time, so that a test can change what the camera sees.
        while (!stop.IsCancellationRequested)
        {
            foreach (var file in Files)
            {
                if (stop.IsCancellationRequested) return;
                try
                {
                    using var stream = new InMemoryRandomAccessStream();
                    await stream.WriteAsync(File.ReadAllBytes(file).AsBuffer());
                    stream.Seek(0);
                    using var picture = await (await BitmapDecoder.CreateAsync(stream)).GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore);
                    see(Gray(picture));
                }
                catch (Exception e) when (e is IOException or COMException)
                {
                    // It is being replaced.
                }
                await Pause(stop);
            }
            await Pause(stop);
        }
    }, CancellationToken.None);

    private static async Task Pause(CancellationToken stop)
    {
        try
        {
            await Task.Delay(100, stop);
        }
        catch (OperationCanceledException)
        {
        }
    }
}
