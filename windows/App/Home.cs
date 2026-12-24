using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Rootvault.App;

/// <summary>The Rootvault home and the settings all desktop apps keep there.</summary>
internal sealed record Home(string Path)
{
    /// <summary>The rule of <c>core::vault::Home::from_env</c>.</summary>
    public static Home FromEnvironment() => new(
        Environment.GetEnvironmentVariable("ROOTVAULT_HOME") is { Length: > 0 } home
            ? home
            : System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "rootvault"));

    /// <summary>The same for every way to write the path that Windows treats as equal.</summary>
    public string Id
    {
        get
        {
            var path = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(Path)).ToUpperInvariant();
            return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path)).AsSpan(0, 8));
        }
    }
}

/// <summary>
/// What this app uses of <c>gui.json</c>, with the defaults of <c>rootvault-desktop</c>
/// (config.rs). Read only: this app changes no settings yet.
/// </summary>
internal sealed record Settings(bool LockOnScreenLock, uint ClipboardSeconds, int Width, int Height)
{
    private static readonly Settings Default = new(true, 30, 1000, 680);

    public static Settings Load(Home home)
    {
        try
        {
            using var json = JsonDocument.Parse(File.ReadAllBytes(System.IO.Path.Combine(home.Path, "gui.json")));
            var root = json.RootElement;
            return new Settings(
                root.TryGetProperty("lock_on_screen_lock", out var screen) ? screen.GetBoolean() : Default.LockOnScreenLock,
                root.TryGetProperty("clipboard_seconds", out var seconds) ? seconds.GetUInt32() : Default.ClipboardSeconds,
                root.TryGetProperty("width", out var width) && width.GetInt32() > 0 ? width.GetInt32() : Default.Width,
                root.TryGetProperty("height", out var height) && height.GetInt32() > 0 ? height.GetInt32() : Default.Height);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException or FormatException)
        {
            return Default;
        }
    }
}
