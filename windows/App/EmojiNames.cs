using System.Runtime.InteropServices;

namespace Rootvault.App;

internal static partial class EmojiNames
{
    /// <summary>The Unicode name of an emoji, such as "dog face". Windows has the list.</summary>
    internal static unsafe string Of(string emoji)
    {
        const int size = 128;
        if (emoji.Length == 0 || (emoji.Length > 1 ? !char.IsSurrogatePair(emoji, 0) : char.IsSurrogate(emoji[0]))) return emoji;
        var buffer = stackalloc byte[size];
        var error = 0;
        var length = u_charName(char.ConvertToUtf32(emoji, 0), 0, buffer, size, ref error);
        return error <= 0 && length > 0 ? Marshal.PtrToStringAnsi((nint)buffer, length).ToLowerInvariant() : emoji;
    }

    [LibraryImport("icu.dll")]
    private static unsafe partial int u_charName(int code, int choice, byte* buffer, int size, ref int error);
}
