using System.Globalization;
using Color = Windows.UI.Color;

namespace Rootvault.App;

/// <summary>The colors of tags. The names and values are those of the other apps.</summary>
internal static class TagColors
{
    public static readonly (string Name, string Label, Color Color)[] Palette =
    [
        ("gray", "Gray", Rgb(0x77767b)),
        ("red", "Red", Rgb(0xe01b24)),
        ("orange", "Orange", Rgb(0xe66100)),
        ("yellow", "Yellow", Rgb(0xf6d32d)),
        ("green", "Green", Rgb(0x2ec27e)),
        ("teal", "Teal", Rgb(0x2190a4)),
        ("blue", "Blue", Rgb(0x3584e4)),
        ("purple", "Purple", Rgb(0x9141ac)),
        ("pink", "Pink", Rgb(0xdc8add)),
    ];

    /// <summary>A name of the palette or #rrggbb; gray for anything else.</summary>
    public static Color Of(string color)
    {
        foreach (var known in Palette)
        {
            if (known.Name == color) return known.Color;
        }
        return color.Length == 7 && color[0] == '#' && uint.TryParse(color.AsSpan(1), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var rgb)
            ? Rgb(rgb)
            : Palette[0].Color;
    }

    public static string Hex(Color c) => $"#{c.R:x2}{c.G:x2}{c.B:x2}";

    /// <summary>
    /// Black or white, whichever is easier to read on the color. The better one always has a
    /// contrast of at least 4.5:1, the WCAG minimum for text.
    /// </summary>
    public static Color TextOn(Color back)
    {
        var (white, black) = (Rgb(0xffffff), Rgb(0));
        return Contrast(back, white) > Contrast(back, black) ? white : black;
    }

    /// <summary>The contrast of two colors as WCAG defines it, from 1 to 21.</summary>
    public static double Contrast(Color a, Color b)
    {
        var (x, y) = (Luminance(a), Luminance(b));
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    /// <summary>Relative luminance as WCAG defines it.</summary>
    private static double Luminance(Color c)
    {
        static double Linear(byte part)
        {
            var v = part / 255.0;
            return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * Linear(c.R) + 0.7152 * Linear(c.G) + 0.0722 * Linear(c.B);
    }

    private static Color Rgb(uint v) => Color.FromArgb(255, (byte)(v >> 16), (byte)(v >> 8), (byte)v);
}
