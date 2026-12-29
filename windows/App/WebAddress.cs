namespace Rootvault.App;

/// <summary>
/// What may be opened of the addresses in items. They come from other devices, from browsers and
/// from imports, and Windows starts whatever is registered for an address: a program, a file, a
/// setting. So only web pages, and only as a whole address, never as part of a command.
/// </summary>
internal static class WebAddress
{
    /// <summary>The web page an address stands for, null when it is something else. `example.org/x` counts as https.</summary>
    public static Uri? Page(string value)
    {
        var text = value.Trim();
        if (text.Length == 0 || text.Any(char.IsControl)) return null;
        var whole = text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || text.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        if (!whole)
        {
            if (text.Contains("://") || text.Any(char.IsWhiteSpace) || text.Contains('\\')) return null;
            text = $"https://{text}";
        }
        if (!Uri.TryCreate(text, UriKind.Absolute, out var page) || !IsPage(page) || page.Host.Length == 0) return null;
        // `mailto:alice@example.org` would become a login on example.org.
        return whole || page.UserInfo.Length == 0 ? page : null;
    }

    public static bool IsPage(Uri address) => address.Scheme == Uri.UriSchemeHttps || address.Scheme == Uri.UriSchemeHttp;
}
