using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Rootvault.App;

/// <summary>
/// Dates and times in the short format of the user's regional settings in Windows. A date field is
/// always stored as YYYY-MM-DD, as all the apps and the Watchtower expect it.
/// </summary>
internal static partial class Dates
{
    private const string Iso = "yyyy-MM-dd";

    /// <summary>A stored value as the user writes dates; what is not a full date stays as it is.</summary>
    public static string Show(string stored, CultureInfo? culture = null) =>
        DateOnly.TryParseExact(stored, Iso, CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? Show(date, culture) : stored;

    public static string Show(DateOnly date, CultureInfo? culture = null)
    {
        culture ??= CultureInfo.CurrentCulture;
        var pattern = Pattern(culture);
        var text = Format(date.ToDateTime(TimeOnly.MinValue), pattern, culture, Iso);
        // Never something that would be read back as another day, whatever pattern the user made up.
        // Without a year it would be read back right this year, and wrong in the next.
        var whole = "dMy".All(letter => Parts(pattern).Any(p => p.Letter == letter));
        return whole && Read(text, culture) == date ? text : date.ToString(Iso, CultureInfo.InvariantCulture);
    }

    public static string Store(DateOnly date) => date.ToString(Iso, CultureInfo.InvariantCulture);

    /// <summary>A date typed in the user's format, with or without leading zeros, or as YYYY-MM-DD; else null.</summary>
    public static DateOnly? Read(string typed, CultureInfo? culture = null)
    {
        culture ??= CultureInfo.CurrentCulture;
        typed = Plain(typed);
        var pattern = Pattern(culture);
        // The user's own format first: in another calendar, YYYY-MM-DD may be that format too.
        if (DateTime.TryParseExact(typed, pattern, culture, DateTimeStyles.None, out var date)) return DateOnly.FromDateTime(date);
        if (DateOnly.TryParseExact(typed, Iso, CultureInfo.InvariantCulture, DateTimeStyles.None, out var iso)) return iso;
        return Numbers(typed, pattern, culture);
    }

    /// <summary>How to type a date, such as DD.MM.YYYY.</summary>
    public static string Hint(CultureInfo? culture = null)
    {
        var hint = new StringBuilder();
        foreach (var (letter, text) in Parts(Pattern(culture ?? CultureInfo.CurrentCulture)))
        {
            if (letter != 'g') hint.Append(letter == '\0' ? text : text.ToUpperInvariant());
        }
        return hint.ToString().Trim();
    }

    /// <summary>What the Watchtower says of a date: “Expires 2027-05-01 (in 12 days).”</summary>
    public static string Finding(string detail, CultureInfo? culture = null) => Expiry().Replace(detail, m => Show(m.Value, culture));

    /// <summary>A text of the core with its date. Only the first one: a name of the user may follow, such as “Paper backup 2026-12-30”.</summary>
    public static string InText(string text, CultureInfo? culture = null) => Stored().Replace(text, m => Show(m.Value, culture), 1);

    [GeneratedRegex(@"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)")]
    private static partial Regex Stored();

    [GeneratedRegex(@"(?<= )\d{4}-\d{2}-\d{2}(?= \((in )?\d+ days?\b)")]
    private static partial Regex Expiry();

    /// <summary>A moment on this computer's clock.</summary>
    public static string Moment(DateTime time, CultureInfo? culture = null)
    {
        culture ??= CultureInfo.CurrentCulture;
        return Format(time, $"{Pattern(culture)} {culture.DateTimeFormat.ShortTimePattern}", culture, "yyyy-MM-dd HH:mm");
    }

    private static string Format(DateTime time, string format, CultureInfo culture, string otherwise)
    {
        try
        {
            return Plain(time.ToString(format, culture));
        }
        catch (ArgumentOutOfRangeException)
        {
            // Some calendars know a few hundred years only.
            return time.ToString(otherwise, CultureInfo.InvariantCulture);
        }
    }

    /// <summary>
    /// The user's short pattern, but always with the whole year, because the century of a birthday or
    /// an expiry matters, and with leading zeros, as all the apps show dates.
    /// </summary>
    private static string Pattern(CultureInfo culture)
    {
        var pattern = new StringBuilder();
        foreach (var (letter, text) in Parts(Plain(culture.DateTimeFormat.ShortDatePattern).Replace("/", culture.DateTimeFormat.DateSeparator)))
        {
            if (letter == '\0') foreach (var c in text) pattern.Append('\\').Append(c);
            else pattern.Append((letter, text.Length) switch { ('y', < 3) => "yyyy", ('d', 1) => "dd", ('M', 1) => "MM", _ => text });
        }
        return pattern.ToString();
    }

    /// <summary>
    /// The runs of the same letter in a pattern, and between them what stands there as it is, with
    /// the letter 0. Such as "d", "M" and "yyyy" with the dots between them.
    /// </summary>
    private static IEnumerable<(char Letter, string Text)> Parts(string pattern)
    {
        for (var i = 0; i < pattern.Length;)
        {
            var c = pattern[i];
            var end = i + 1;
            if (c is '\'' or '"')
            {
                while (end < pattern.Length && pattern[end] != c) end++;
                yield return ('\0', pattern[(i + 1)..end]);
                end++;
            }
            else if (c == '\\' && end < pattern.Length)
            {
                yield return ('\0', pattern[end++].ToString());
            }
            else if (c is 'd' or 'M' or 'y' or 'g')
            {
                while (end < pattern.Length && pattern[end] == c) end++;
                yield return (c, pattern[i..end]);
            }
            else
            {
                yield return ('\0', c.ToString());
            }
            i = end;
        }
    }

    /// <summary>Three numbers in the order of the pattern, whatever stands between them.</summary>
    private static DateOnly? Numbers(string typed, string pattern, CultureInfo culture)
    {
        var parts = Parts(pattern).ToList();
        var order = parts.Where(p => p.Letter is 'd' or 'M' or 'y').ToList();
        // A name of a month or a weekday is for the format itself to read.
        if (order.Count != 3 || order.Select(p => p.Letter).Distinct().Count() != 3 || order.Any(p => p.Letter != 'y' && p.Text.Length > 2)) return null;
        // A word the user added must not get lost.
        var between = " .-/," + string.Concat(parts.Where(p => p.Letter == '\0').Select(p => p.Text)) + culture.DateTimeFormat.GetEraName(0) + culture.DateTimeFormat.GetAbbreviatedEraName(0);
        if (typed.Any(c => !char.IsAsciiDigit(c) && !between.Contains(c))) return null;
        var numbers = typed.Split([.. typed.Where(c => !char.IsAsciiDigit(c)).Distinct()], StringSplitOptions.RemoveEmptyEntries);
        if (numbers.Length != 3) return null;
        int day = 0, month = 0, year = 0;
        for (var i = 0; i < 3; i++)
        {
            var isYear = order[i].Letter == 'y';
            if (isYear ? numbers[i].Length is not (2 or 4) : numbers[i].Length > 2) return null;
            var number = int.Parse(numbers[i], CultureInfo.InvariantCulture);
            if (isYear) year = numbers[i].Length == 2 ? Whole(number, culture.DateTimeFormat.Calendar.GetYear(DateTime.Today)) : number;
            else if (order[i].Letter == 'M') month = number;
            else day = number;
        }
        try
        {
            return DateOnly.FromDateTime(culture.DateTimeFormat.Calendar.ToDateTime(year, month, day, 0, 0, 0, 0));
        }
        catch (ArgumentOutOfRangeException)
        {
            return null; // The 30th of February.
        }
    }

    /// <summary>A year of two digits: up to 20 years from now, everything else lies in the past. The same in all the apps.</summary>
    private static int Whole(int year, int now) => now + 20 - (now + 20 - year) % 100;

    /// <summary>Without the marks for the direction of writing, which nobody types.</summary>
    private static string Plain(string text) => text.Replace("\u200E", "").Replace("\u200F", "").Replace("\u061C", "").Trim();
}
