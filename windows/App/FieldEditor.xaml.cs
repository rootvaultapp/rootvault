using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Rootvault.Core;
using Windows.ApplicationModel.DataTransfer;

namespace Rootvault.App;

/// <summary>One field of the item form.</summary>
internal sealed partial class FieldEditor : UserControl
{
    private readonly TextBox? text;
    private readonly PasswordBox? secret;
    private readonly ToggleSwitch? toggle;
    /// <summary>A secret of several lines: <see cref="text"/> is there only while it is shown.</summary>
    private readonly Button? cover;
    private readonly Button? show;

    /// <summary>
    /// What the control made of the value it got. It may write line breaks another way, for
    /// example; only what differs from this was changed by the user.
    /// </summary>
    private string baseline = "";
    private string? origin; // The generated value in the box, before the user changed it.
    private double bits;
    private int rating;
    private bool shown;

    /// <summary>The key of the field, or the name of a new one.</summary>
    public string Key { get; }
    public string Label { get; }
    public FieldType Kind { get; }
    /// <summary>Added in this form.</summary>
    public bool IsNew { get; }

    public bool IsUrl => Key == "url" || Kind == FieldType.Url;
    /// <summary>A password that can be generated and rated, not a key of several lines.</summary>
    public bool IsPassword => Kind == FieldType.Secret && secret != null;
    public bool Changed
    {
        get
        {
            if (IsNew && Kind == FieldType.Bool) return true;
            var now = Read();
            var changed = now != baseline;
            SecretText.Wipe(now);
            return changed;
        }
    }

    /// <summary>The user typed.</summary>
    public event Action? Edited;

    /// <param name="copySecret">For Ctrl+C in a secret of several lines.</param>
    public FieldEditor(string key, string label, FieldType kind, string? value, bool isNew, Action<string, string> copySecret)
    {
        (Key, Label, Kind, IsNew) = (key, label, kind, isNew);
        InitializeComponent();
        Caption.Text = kind switch
        {
            FieldType.Totp => $"{label} (setup key or otpauth:// address)",
            FieldType.Date => $"{label} (YYYY-MM-DD)",
            _ => label,
        };
        value ??= "";
        // The boxes for one line cut a value at its first line break.
        var lines = kind == FieldType.Multiline || key == "private_key" || value.AsSpan().ContainsAny('\r', '\n');
        var hidden = kind is FieldType.Secret or FieldType.Totp;
        if (kind == FieldType.Bool)
        {
            toggle = new ToggleSwitch { IsOn = FieldRow.IsYes(value), OnContent = "Yes", OffContent = "No" };
            toggle.Toggled += (_, _) => Edited?.Invoke();
        }
        else if (hidden && !lines)
        {
            secret = new PasswordBox { Password = value, PasswordRevealMode = PasswordRevealMode.Hidden };
            secret.PasswordChanged += (_, _) => OnTyped();
            show = AddButton("Show", "Show {0}", () => SetShown(!shown));
        }
        else
        {
            text = new TextBox { AcceptsReturn = lines, TextWrapping = lines ? TextWrapping.Wrap : TextWrapping.NoWrap, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
            if (lines) (text.MinHeight, text.MaxHeight) = (96, 260);
            text.Text = value;
            text.TextChanged += (_, _) => OnTyped();
            if (hidden)
            {
                cover = new Button { HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left };
                show = AddButton("Show", "Show {0}", () => SetShown(!shown));
                cover.Click += (_, _) =>
                {
                    SetShown(true);
                    text.Focus(FocusState.Programmatic);
                };
                AddButton("Paste", "Replace {0} with the text in the clipboard", Paste);
                Guard(text, chosen => copySecret(label, chosen));
                DescribeCover();
            }
        }
        FrameworkElement input = cover ?? (FrameworkElement?)text ?? secret ?? (FrameworkElement)toggle!;
        Input.Child = input;
        foreach (FrameworkElement? control in new FrameworkElement?[] { text, secret, toggle })
        {
            if (control != null) AutomationProperties.SetName(control, Caption.Text);
        }
        baseline = Read();
        if (IsPassword) Rate([]);
    }

    /// <summary>The value as the core stores it; a new string each time, which the caller wipes.</summary>
    public string Read()
    {
        if (toggle != null) return new string(toggle.IsOn ? "yes" : "no");
        if (secret != null) return secret.Password;
        var typed = text!.Text;
        if (!typed.Contains('\r')) return typed;
        var windows = typed.Replace("\r\n", "\n");
        var value = windows.Replace('\r', '\n');
        if (!ReferenceEquals(windows, typed)) SecretText.Wipe(typed);
        if (!ReferenceEquals(value, windows)) SecretText.Wipe(windows);
        return value;
    }

    public bool IsEmpty
    {
        get
        {
            var now = Read();
            var empty = toggle == null && string.IsNullOrWhiteSpace(now);
            SecretText.Wipe(now);
            return empty;
        }
    }

    /// <param name="entropy">Of a generated password.</param>
    public void Set(string value, double entropy = 0)
    {
        SecretText.Wipe(origin);
        (origin, bits) = entropy > 0 ? (new string(value.AsSpan()), entropy) : (null, 0);
        if (secret != null) secret.Password = value;
        else if (text != null) text.Text = value;
        else toggle!.IsOn = FieldRow.IsYes(value);
        DescribeCover(); // A box that is not on screen does not say that its text is different.
    }

    public void Focus() => ((Control?)cover ?? text ?? secret ?? (Control)toggle!).Focus(FocusState.Programmatic);

    /// <summary>The form is closed: empty the boxes, as far as the app can reach.</summary>
    public void Forget()
    {
        rating++;
        SecretText.Wipe(origin);
        origin = null;
        if (secret != null) secret.Password = "";
        if (text != null) text.Text = "";
        if (Kind is FieldType.Secret or FieldType.Totp) SecretText.Wipe(baseline);
        baseline = "";
    }

    public Button AddButton(string caption, string name, Action click)
    {
        var button = new Button { Content = caption };
        AutomationProperties.SetName(button, string.Format(name, Label));
        button.Click += (_, _) => click();
        Buttons.Children.Add(button);
        return button;
    }

    /// <summary>A button with choices, which <paramref name="fill"/> looks up when it opens.</summary>
    public void AddMenu(string name, Func<MenuFlyout, Task> fill)
    {
        var menu = new MenuFlyout();
        var button = new Button { Content = new FontIcon { Glyph = "\uE712", FontSize = 16 } };
        AutomationProperties.SetName(button, string.Format(name, Label));
        ToolTipService.SetToolTip(button, string.Format(name, Label));
        button.Click += async (_, _) =>
        {
            menu.Items.Clear();
            await fill(menu);
            if (button.IsLoaded) menu.ShowAt(button);
        };
        Buttons.Children.Add(button);
    }

    /// <summary>Say how strong the password is. <paramref name="known"/>: what an attacker may know, such as the user name.</summary>
    public async void Rate(string[] known)
    {
        var current = ++rating;
        var value = Read();
        if (value.Length == 0)
        {
            Say("");
            return;
        }
        var (from, entropy) = (origin == null ? null : new string(origin.AsSpan()), bits);
        try
        {
            var strength = await Task.Run(() => Bridge.PasswordStrength(value, from, from == null ? null : entropy, known));
            if (current == rating) Say(Describe(strength));
        }
        finally
        {
            SecretText.Wipe(value);
            SecretText.Wipe(from);
        }
    }

    internal static string Describe(StrengthView strength)
    {
        var text = $"{char.ToUpperInvariant(strength.Label[0])}{strength.Label[1..]} · {strength.Bits:0} bits";
        return strength.Warning == null ? text : $"{text} · {strength.Warning}";
    }

    private void SetShown(bool on)
    {
        shown = on;
        show!.Content = on ? "Hide" : "Show";
        AutomationProperties.SetName(show, $"{show.Content} {Label}");
        if (secret != null) secret.PasswordRevealMode = on ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
        else Input.Child = on ? text : cover;
    }

    /// <summary>Let Ctrl+C and Ctrl+X in a box with a secret keep it out of the clipboard history.</summary>
    internal static void Guard(TextBox box, Action<string> copy)
    {
        void Copy()
        {
            var chosen = box.SelectedText;
            if (chosen.Length > 0) copy(chosen);
            SecretText.Wipe(chosen);
        }
        box.CopyingToClipboard += (_, args) =>
        {
            args.Handled = true;
            Copy();
        };
        box.CuttingToClipboard += (_, args) =>
        {
            args.Handled = true;
            Copy();
            box.SelectedText = "";
        };
    }

    private void OnTyped()
    {
        DescribeCover();
        Edited?.Invoke();
    }

    private void DescribeCover()
    {
        if (cover == null) return;
        var now = Read();
        var lines = now.TrimEnd().Length == 0 ? 0 : now.AsSpan().TrimEnd().Count('\n') + 1;
        SecretText.Wipe(now);
        var what = lines switch { 0 => "Empty", 1 => "Hidden", _ => $"Hidden ({lines} lines)" };
        cover.Content = what;
        AutomationProperties.SetName(cover, $"{Label}: {what}");
    }

    private async void Paste()
    {
        try
        {
            var content = Clipboard.GetContent();
            if (!content.Contains(StandardDataFormats.Text)) return;
            var value = await content.GetTextAsync();
            Set(value);
            SecretText.Wipe(value);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            Say("Another program is using the clipboard. Try again.");
        }
    }

    private void Say(string remark)
    {
        Remark.Text = remark;
        Remark.Visibility = remark.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (secret != null) AutomationProperties.SetHelpText(secret, remark);
    }
}
