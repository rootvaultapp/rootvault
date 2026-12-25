using Rootvault.App;
using Windows.UI;

namespace Rootvault.BridgeCheck;

/// <summary>The colors of the tags.</summary>
internal static class TagCheck
{
    public static void Run(Action<bool, string> check)
    {
        // Every 5th step of each part, so every kind of color a user can pick.
        var worst = 21.0;
        for (var i = 0; i < 52 * 52 * 52; i++)
        {
            var back = Color.FromArgb(255, (byte)(i % 52 * 5), (byte)(i / 52 % 52 * 5), (byte)(i / 52 / 52 * 5));
            worst = Math.Min(worst, TagColors.Contrast(back, TagColors.TextOn(back)));
        }
        foreach (var (_, _, back) in TagColors.Palette) worst = Math.Min(worst, TagColors.Contrast(back, TagColors.TextOn(back)));
        check(worst >= 4.5, $"the text on a tag has a contrast of at least 4.5:1 on any color (lowest: {worst:0.00})");
        check(TagColors.Of("blue") == Color.FromArgb(255, 0x35, 0x84, 0xe4) && TagColors.Of("#0a141e") == Color.FromArgb(255, 10, 20, 30) && TagColors.Of("#nonsense") == TagColors.Of("gray"), "colors by name and as #rrggbb");
        check(TagColors.Hex(Color.FromArgb(255, 10, 20, 30)) == "#0a141e", "and back");
    }
}
