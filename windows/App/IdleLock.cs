using System.Runtime.InteropServices;

namespace Rootvault.App;

/// <summary>
/// The time without input in Rootvault's windows (design.md §9). <paramref name="clock"/> gives
/// milliseconds and has to go on while the computer sleeps.
/// </summary>
internal sealed partial class IdleLock(Func<ulong> clock)
{
    private ulong last = clock();

    public IdleLock() : this(GetTickCount64)
    {
    }

    /// <summary>0 = never.</summary>
    public uint Minutes { get; set; }

    public bool Expired => Minutes > 0 && clock() - last >= Minutes * 60_000UL;

    public void Input() => last = clock();

    // Not Environment.TickCount64: whether that counts the time asleep depends on the version of .NET.
    [LibraryImport("kernel32.dll")]
    private static partial ulong GetTickCount64();
}
