using System.Globalization;

namespace Rootvault.App;

internal static class Times
{
    /// <summary>Unix milliseconds as the other apps show them.</summary>
    public static string Text(ulong millis) =>
        DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Min(millis, 253402300799999)).LocalDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
}
