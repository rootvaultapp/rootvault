namespace Rootvault.App;

internal static class SecretText
{
    /// <summary>
    /// Overwrite a string that held a secret. C# has no supported way to do that and strings may
    /// be shared, so use it only for one that was just made (by the bridge or by a control) and
    /// that nothing uses any more. Copies the garbage collector made while moving it stay.
    /// </summary>
    public static unsafe void Wipe(string? secret)
    {
        // .NET may keep strings of one character for everybody.
        if (secret is not { Length: > 1 }) return;
        fixed (char* text = secret) new Span<char>(text, secret.Length).Clear();
    }
}
