namespace Rootvault.App;

internal static class Times
{
    /// <summary>Unix milliseconds, on this computer's clock and in the format of the user's regional settings.</summary>
    public static string Text(ulong millis) => Dates.Moment(Local(millis));

    /// <summary>On this computer's clock.</summary>
    public static DateTime Local(ulong millis) => DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Min(millis, 253402300799999)).LocalDateTime;
}
