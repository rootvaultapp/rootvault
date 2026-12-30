namespace Rootvault.App;

/// <summary>Files the user picked that hold one small thing. Each returns the message for the user when it did not work.</summary>
internal static class SmallFile
{
    public const string NoPairing = "This is not a file of Rootvault for pairing devices.";
    private const int Max = 1 << 20;

    /// <summary>The pictures the core can read.</summary>
    public static readonly string[] Pictures = [".png", ".jpg", ".jpeg", ".webp"];

    public static async Task<string?> Write(string path, byte[] bytes)
    {
        try
        {
            await File.WriteAllBytesAsync(path, bytes);
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"The file could not be written: {e.Message}";
        }
    }

    /// <param name="wrong">What to say about a file that is far too big to be the right one.</param>
    public static async Task<(byte[]? Bytes, string? Problem)> Read(string path, string wrong, long max = Max)
    {
        try
        {
            if (new FileInfo(path).Length > max) return (null, wrong);
            return (await File.ReadAllBytesAsync(path), null);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return (null, $"The file could not be read: {e.Message}");
        }
    }
}
