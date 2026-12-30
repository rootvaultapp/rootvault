using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Rootvault.Core;

namespace Rootvault.App;

/// <summary>One value on screen: a field, an earlier version or a generated value. A secret is fetched only to show or copy it.</summary>
public sealed partial class FieldRow : INotifyPropertyChanged
{
    private const string Dots = "••••••••••••";
    private static readonly FontFamily Plain = FontFamily.XamlAutoFontFamily;
    private static readonly FontFamily Fixed = new("Cascadia Mono, Consolas");

    private readonly Func<FieldRow, Task<string?>> fetch;
    private readonly Action<string, string> copy;
    private readonly string name;
    private readonly string? value;
    private string? revealed;
    private string note = "";

    /// <param name="value">Null for a secret.</param>
    /// <param name="name">What screen readers say, when <paramref name="label"/> is not enough.</param>
    internal FieldRow(string key, string label, FieldType kind, string? value, Func<FieldRow, Task<string?>> fetch, Action<string, string> copy, string? name = null)
    {
        (Key, Label, Kind) = (key, label, kind);
        (this.value, this.fetch, this.copy) = (value, fetch, copy);
        this.name = name ?? label;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    internal string Key { get; }
    internal FieldType Kind { get; }
    internal bool IsRevealed => revealed != null;

    // Of the shown one-time code: when it was fetched and until when it counts.
    private DateTime fetched, expires;
    private ulong seconds; // Of the one fetched last, which may have been for Copy.
    private bool renewing;

    /// <summary>A button of its own behind Copy.</summary>
    internal (string Text, Action Run)? Extra { get; init; }

    /// <summary>There is no value, only something said about it.</summary>
    internal bool Missing { get; init; }

    private bool Sensitive => value == null;

    public string Label { get; }
    public string Shown => revealed is { } code && Kind == FieldType.Totp ? Grouped(code) : Plainly;
    private string Plainly => Sensitive ? revealed ?? Dots : Kind == FieldType.Bool ? IsYes(value!) ? "Yes" : "No" : Kind == FieldType.Date ? Dates.Show(value!) : value!;
    public string SpokenValue => Sensitive && revealed == null ? $"{name}, hidden" : Plainly;
    public string Note => note;
    public Visibility NoteVisibility => Shows(note.Length > 0);
    public FontFamily Font => revealed == null ? Plain : Fixed;
    public bool Selectable => !Sensitive;
    public Visibility RevealVisibility => Shows(Sensitive);
    public string RevealText => revealed == null ? "Show" : "Hide";
    public string RevealName => $"{RevealText} {name}";
    public Visibility CopyVisibility => Shows(!Missing && Kind != FieldType.Bool);
    public string CopyName => $"Copy {name}";
    public string ExtraText => Extra?.Text ?? "";
    public string ExtraName => $"{ExtraText} {name}";
    public Visibility ExtraVisibility => Shows(Extra != null);

    public async void Reveal() => SetRevealed(revealed == null ? await fetch(this) : null);

    public async void Copy()
    {
        if (!Sensitive)
        {
            copy(Label, Plainly);
        }
        else if (await fetch(this) is { } secret)
        {
            copy(Label, secret);
            SecretText.Wipe(secret);
        }
    }

    public void RunExtra() => Extra?.Run();

    internal void SetRevealed(string? secret)
    {
        var old = revealed;
        revealed = secret;
        note = "";
        if (secret != null && Kind == FieldType.Totp)
        {
            fetched = DateTime.UtcNow;
            expires = fetched.AddSeconds(seconds);
            note = Left();
        }
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(""));
        SecretText.Wipe(old);
    }

    /// <summary>The one-time code that was just fetched changes in so many seconds.</summary>
    internal void SetTime(ulong left) => seconds = left;

    /// <summary>Every second while a one-time code is shown: count down, and get the next code when it is over.</summary>
    internal async void Tick()
    {
        if (revealed == null || renewing) return;
        // Over, or somebody set the clock back.
        if (DateTime.UtcNow >= expires || DateTime.UtcNow < fetched)
        {
            renewing = true;
            var next = await fetch(this);
            renewing = false;
            if (revealed != null) SetRevealed(next);
            else SecretText.Wipe(next);
            return;
        }
        note = Left();
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Note)));
    }

    /// <summary>The values that count as "yes" in the other apps.</summary>
    internal static bool IsYes(string value) => value.Trim().ToLowerInvariant() is "yes" or "true" or "1" or "on";

    private string Left() => $"Changes in {Math.Max(0, Math.Ceiling((expires - DateTime.UtcNow).TotalSeconds))} s";

    private static string Grouped(string code) => $"{code[..(code.Length / 2)]} {code[(code.Length / 2)..]}";

    private static Visibility Shows(bool yes) => yes ? Visibility.Visible : Visibility.Collapsed;
}
