using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Data.Pdf;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace Rootvault.App;

/// <summary>
/// A printer the user chose, and how to put a PDF on it: page by page as a picture, at its actual
/// size and one-sided. The document goes to Windows from memory; the app writes no file for it.
/// </summary>
internal sealed partial class Printer : IDisposable
{
    private const int Dpi = 300;

    private readonly nint device;
    private readonly nint settings; // A DEVMODEW in global memory; 0 when the printer has none.

    private Printer(nint device, nint settings) => (this.device, this.settings) = (device, settings);

    /// <summary>Windows' print dialog. It blocks its thread. Null when the user cancelled.</summary>
    /// <param name="letter">The document is made for US Letter, else for A4.</param>
    public static unsafe Printer? Choose(nint owner, bool letter)
    {
        // With the settings of the default printer, so that only the paper and the sides change.
        var ask = new PrintDialog { Size = (uint)sizeof(PrintDialog), Owner = owner, Flags = ReturnDefault, StartPage = General };
        if (PrintDlgExW(&ask) < 0) ask = default;
        SetPaper(ask.DevMode, letter);
        ask.Size = (uint)sizeof(PrintDialog);
        (ask.Owner, ask.StartPage, ask.Copies) = (owner, General, 1);
        ask.Flags = ReturnDevice | NoPageNumbers | NoSelection | NoCurrentPage | UseDevModeCopies;
        var result = PrintDlgExW(&ask);
        if (ask.DevNames != 0) GlobalFree(ask.DevNames);
        if (result < 0 || ask.Result != Print || ask.Device == 0)
        {
            if (ask.Device != 0) DeleteDC(ask.Device);
            if (ask.DevMode != 0) GlobalFree(ask.DevMode);
            if (result < 0) throw new PrintException("Windows could not show its print dialog.");
            return null;
        }
        var chosen = new Printer(ask.Device, ask.DevMode);
        // Another printer than the default one brings its own settings: two sheets of a split
        // backup must not end up on one paper.
        chosen.OneSided();
        return chosen;
    }

    /// <summary>A printer by its name, null when there is none. For the tests.</summary>
    public static Printer? Named(string name)
    {
        var device = CreateDCW("WINSPOOL", name, null, 0);
        return device == 0 ? null : new Printer(device, 0);
    }

    private static unsafe void SetPaper(nint settings, bool letter)
    {
        if (settings == 0 || (byte*)GlobalLock(settings) is var mode && mode == null) return;
        *(uint*)(mode + Fields) |= HasPaper | HasScale | HasSides;
        *(short*)(mode + PaperSize) = letter ? (short)1 : (short)9; // DMPAPER_LETTER, DMPAPER_A4
        *(short*)(mode + Scale) = 100;
        *(short*)(mode + Sides) = 1; // DMDUP_SIMPLEX
        GlobalUnlock(settings);
    }

    private unsafe void OneSided()
    {
        if (settings == 0 || (byte*)GlobalLock(settings) is var mode && mode == null) return;
        *(uint*)(mode + Fields) |= HasSides;
        *(short*)(mode + Sides) = 1;
        ResetDCW(device, mode);
        GlobalUnlock(settings);
    }

    /// <param name="title">What the print queue shows.</param>
    /// <param name="output">Where a printer that makes files puts it, null to let it ask.</param>
    public async Task Draw(byte[] pdf, string title, string? output = null)
    {
        using var stream = new InMemoryRandomAccessStream();
        await stream.WriteAsync(pdf.AsBuffer());
        var document = await PdfDocument.LoadFromStreamAsync(stream);
        Start(title, output);
        var done = false;
        try
        {
            for (var i = 0u; i < document.PageCount; i++)
            {
                using var page = document.GetPage(i);
                using var picture = new InMemoryRandomAccessStream();
                var size = page.Size; // In 1/96 inch.
                await page.RenderToStreamAsync(picture, new PdfPageRenderOptions { DestinationWidth = (uint)Math.Round(size.Width / 96 * Dpi), DestinationHeight = (uint)Math.Round(size.Height / 96 * Dpi) });
                var decoder = await BitmapDecoder.CreateAsync(picture);
                var pixels = (await decoder.GetPixelDataAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore, new BitmapTransform(), ExifOrientationMode.IgnoreExifOrientation, ColorManagementMode.DoNotColorManage)).DetachPixelData();
                Put(pixels, (int)decoder.PixelWidth, (int)decoder.PixelHeight, size.Width / 96, size.Height / 96);
                Array.Clear(pixels);
            }
            done = EndDoc(device) > 0;
        }
        finally
        {
            if (!done) AbortDoc(device);
        }
        if (!done) throw new PrintException("Windows did not take the pages for the printer.");
    }

    private unsafe void Start(string title, string? output)
    {
        fixed (char* name = title, file = output)
        {
            var info = new DocInfo { Size = sizeof(DocInfo), Name = name, Output = file };
            // A printer that makes files asks for the name here; giving up there is an error too.
            if (StartDocW(device, &info) <= 0) throw new PrintException("Printing was not started.");
        }
    }

    private unsafe void Put(byte[] pixels, int width, int height, double wide, double high)
    {
        int Of(int what) => GetDeviceCaps(device, what);
        var (across, down) = ((int)Math.Round(wide * Of(DotsAcross)), (int)Math.Round(high * Of(DotsDown)));
        // On the middle of the paper, which only matters when it is another one than the document's.
        var (left, top) = ((Of(PaperWidth) - across) / 2 - Of(LeftEdge), (Of(PaperHeight) - down) / 2 - Of(TopEdge));
        // Negative: from the top down.
        var header = new BitmapHeader { Size = (uint)sizeof(BitmapHeader), Width = width, Height = -height, Planes = 1, Bits = 32 };
        if (StartPage(device) <= 0) throw new PrintException("Windows did not take the pages for the printer.");
        SetStretchBltMode(device, 4); // HALFTONE
        fixed (byte* at = pixels)
        {
            if (StretchDIBits(device, left, top, across, down, 0, 0, width, height, at, &header, 0, 0x00CC0020) == 0) throw new PrintException("The printer cannot draw the page."); // SRCCOPY
        }
        if (EndPage(device) <= 0) throw new PrintException("Windows did not take the pages for the printer.");
    }

    public void Dispose()
    {
        DeleteDC(device);
        if (settings != 0) GlobalFree(settings);
    }

    // PRINTDLGEXW
    private const uint NoSelection = 0x4, NoPageNumbers = 0x8, ReturnDevice = 0x100, ReturnDefault = 0x400, UseDevModeCopies = 0x40000, NoCurrentPage = 0x800000;
    private const uint General = 0xFFFFFFFF, Print = 1;
    // DEVMODEW
    private const int Fields = 72, PaperSize = 78, Scale = 84, Sides = 94;
    private const uint HasPaper = 0x2, HasScale = 0x10, HasSides = 0x1000;
    // GetDeviceCaps
    private const int DotsAcross = 88, DotsDown = 90, PaperWidth = 110, PaperHeight = 111, LeftEdge = 112, TopEdge = 113;

    [StructLayout(LayoutKind.Sequential)]
    private struct PrintDialog
    {
        public uint Size;
        public nint Owner, DevMode, DevNames, Device;
        public uint Flags, Flags2, ExclusionFlags, PageRanges, MaxPageRanges;
        public nint Ranges;
        public uint MinPage, MaxPage, Copies;
        public nint Instance, Template, Callback;
        public uint PropertyPages;
        public nint Pages;
        public uint StartPage, Result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct DocInfo
    {
        public int Size;
        public char* Name, Output, Type;
        public uint What;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapHeader
    {
        public uint Size;
        public int Width, Height;
        public ushort Planes, Bits;
        public uint Compression, ImageSize;
        public int Across, Down;
        public uint Used, Important;
    }

    [LibraryImport("comdlg32.dll")]
    private static unsafe partial int PrintDlgExW(PrintDialog* dialog);

    [LibraryImport("gdi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint CreateDCW(string driver, string name, string? port, nint mode);

    [LibraryImport("gdi32.dll")]
    private static unsafe partial nint ResetDCW(nint device, void* mode);

    [LibraryImport("gdi32.dll")]
    private static partial int DeleteDC(nint device);

    [LibraryImport("gdi32.dll")]
    private static partial int GetDeviceCaps(nint device, int what);

    [LibraryImport("gdi32.dll")]
    private static unsafe partial int StartDocW(nint device, DocInfo* info);

    [LibraryImport("gdi32.dll")]
    private static partial int StartPage(nint device);

    [LibraryImport("gdi32.dll")]
    private static partial int EndPage(nint device);

    [LibraryImport("gdi32.dll")]
    private static partial int EndDoc(nint device);

    [LibraryImport("gdi32.dll")]
    private static partial int AbortDoc(nint device);

    [LibraryImport("gdi32.dll")]
    private static partial int SetStretchBltMode(nint device, int mode);

    [LibraryImport("gdi32.dll")]
    private static unsafe partial int StretchDIBits(nint device, int x, int y, int width, int height, int fromX, int fromY, int fromWidth, int fromHeight, void* bits, BitmapHeader* header, uint usage, uint operation);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial void* GlobalLock(nint memory);

    [LibraryImport("kernel32.dll")]
    private static partial int GlobalUnlock(nint memory);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalFree(nint memory);
}

/// <summary>Why it was not printed, for the user.</summary>
internal sealed class PrintException(string text) : Exception(text);
