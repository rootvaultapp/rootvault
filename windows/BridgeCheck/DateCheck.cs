using System.Globalization;
using Rootvault.App;

namespace Rootvault.BridgeCheck;

/// <summary>Dates as people write them in several countries, and always the same way in the vault.</summary>
internal static class DateCheck
{
    public static void Run(Action<bool, string> check)
    {
        Console.WriteLine("dates");
        var german = new CultureInfo("de-DE");
        var american = new CultureInfo("en-US");
        var british = new CultureInfo("en-GB");
        check(!CultureInfo.GetCultures(CultureTypes.NeutralCultures).All(c => c.Equals(CultureInfo.InvariantCulture)) && german.DateTimeFormat.ShortDatePattern == "dd.MM.yyyy", "the build knows the formats of other countries");
        check(Dates.Show("2027-05-01", german) == "01.05.2027" && Dates.Show("2027-05-01", american) == "05/01/2027" && Dates.Show("2027-05-01", british) == "01/05/2027", "shown in the user's format, always with zeros and the whole year");
        check(Dates.Hint(german) == "DD.MM.YYYY" && Dates.Hint(american) == "MM/DD/YYYY" && Dates.Hint(british) == "DD/MM/YYYY", "the hint says how to type it");
        check(Stored("5/6/2027", american) == "2027-05-06" && Stored("5/6/2027", british) == "2027-06-05", "the order of day and month is the user's");
        check(new[] { "01.05.2027", "1.5.2027", "1.5.27", "1. 5. 2027", " 1/5/2027 ", "1-5-2027", "2027-05-01" }.All(t => Stored(t, german) == "2027-05-01"), "typed with or without zeros, with other signs between, or as YYYY-MM-DD");
        var last = DateTime.Today.Year + 20;
        check(Stored($"1.5.{last % 100:00}", german) == $"{last}-05-01" && Stored($"1.5.{(last + 1) % 100:00}", german) == $"{last - 99}-05-01", "a year of two digits is at most 20 years from now, else in the past");

        string[] kept = ["2027-05", "2027", "05/27", "soon", "", "2027-5-1", "2027-02-30", "2027-05-01 ", "2027-05-01T10:00", "1.5.2027", "0000-00-00"];
        check(kept.All(k => Dates.Show(k, german) == k && Dates.Show(k, american) == k), "what is not a full date is shown as it is");
        string[] none = ["2027-05", "2027", "05/27", "soon", "", "30.02.2027", "13.13.2027", "1.5.2027 renewed", "until 1.5.2027", "1.5.2.027", "1.5.20277", "101.5.2027", "10:30", "1.2.3.4"];
        check(none.All(n => Dates.Read(n, german) == null), "and not taken for a date when typed");

        // What the user can set in Windows' regional settings, up to formats without a whole date.
        foreach (var (pattern, shown) in new[]
        {
            ("yyyy-MM-dd", "2027-05-09"), ("dd.MM.yy", "09.05.2027"), ("d. M. yyyy", "09. 05. 2027"), ("yyyy/M/d", "2027/05/09"), ("dd-MMM-yyyy", "09-May-2027"),
            ("ddd dd MMM yyyy", "Sun 09 May 2027"), ("d.M.yyyy 'г.'", "09.05.2027 г."), ("dd.MM.", "2027-05-09"), ("yyyy", "2027-05-09"),
        })
        {
            var own = (CultureInfo)american.Clone();
            own.DateTimeFormat.ShortDatePattern = pattern;
            var text = Dates.Show("2027-05-09", own);
            check(text == shown && Stored(text, own) == "2027-05-09", $"the user's own format {pattern}: {text}");
        }
        // .NET fills in the current year, so this is about dates of this year.
        var today = new DateOnly(DateTime.Today.Year, 1, 1);
        foreach (var pattern in new[] { "dd.MM.", "yyyy", "MM.yyyy" })
        {
            var own = (CultureInfo)german.Clone();
            own.DateTimeFormat.ShortDatePattern = pattern;
            check(Dates.Show(today, own) == Dates.Store(today), $"a day of this year is whole as well with {pattern}");
        }
        var old = (CultureInfo)german.Clone();
        old.DateTimeFormat.ShortDatePattern = "dd.MM.yy";
        check(Stored(Dates.Show("1935-05-01", old), old) == "1935-05-01", "a format with two digits for the year does not lose the century");

        // There and back in every format Windows knows, also where years are counted in another way.
        string[] days = ["1899-12-31", "1935-02-28", "1999-12-31", "2000-02-29", "2024-02-29", "2026-12-30", "2027-03-01", "2076-10-31", "2127-01-15"];
        var all = CultureInfo.GetCultures(CultureTypes.SpecificCultures);
        var bad = all.Where(c => days.Any(d => Stored(Dates.Show(d, c), c) != d)).Select(c => c.Name).ToList();
        check(bad.Count == 0, $"there and back in {all.Length} countries and languages{(bad.Count > 0 ? $"; not in {string.Join(", ", bad)}" : "")}");
        foreach (var name in new[] { "th-TH", "ar-SA", "fa-IR" })
        {
            var other = new CultureInfo(name);
            var text = Dates.Show("2027-05-01", other);
            check(!text.Contains("2027", StringComparison.Ordinal) && Stored(text, other) == "2027-05-01" && Stored("2027-05-01", other) == "2027-05-01", $"{name} counts the years in another way ({text}), the vault does not");
        }
        var thai = (CultureInfo)new CultureInfo("th-TH").Clone();
        thai.DateTimeFormat.ShortDatePattern = "yyyy-MM-dd";
        check(Stored(Dates.Show("2027-05-01", thai), thai) == "2027-05-01", "also when the format looks like the stored one but is not");

        check(Dates.InText("Last change 2027-05-01 by \"Paper 2026-12-30\"", german) == "Last change 01.05.2027 by \"Paper 2026-12-30\"", "the date of a text, but not one in a name");
        check(Dates.Finding("Expires 2027-05-01 (in 12 days).", german) == "Expires 01.05.2027 (in 12 days)." && Dates.Finding("Also used in 2027-05-01 (old).", german) == "Also used in 2027-05-01 (old).", "the Watchtower's dates too, and nothing else it says");
        var moment = new DateTime(2027, 5, 1, 18, 4, 0);
        check(Dates.Moment(moment, german) == "01.05.2027 18:04" && Dates.Moment(moment, american).StartsWith("05/01/2027 6:04", StringComparison.Ordinal), "moments too, with the time");
        check(Dates.Moment(new DateTime(9999, 12, 31), new CultureInfo("ar-SA")) == "9999-12-31 00:00" && Times.Text(ulong.MaxValue).Length > 0, "a moment no calendar knows does no harm");
    }

    private static string? Stored(string typed, CultureInfo culture) => Dates.Read(typed, culture) is { } day ? Dates.Store(day) : null;
}
