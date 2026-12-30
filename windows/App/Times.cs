namespace Rootvault.App;

internal static class Times
{
    /// <summary>Unix milliseconds, on this computer's clock and in the format of the user's regional settings.</summary>
    public static string Text(ulong millis) => Dates.Moment(DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Min(millis, 253402300799999)).LocalDateTime);
}
