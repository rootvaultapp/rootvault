using Rootvault.App;

namespace Rootvault.BridgeCheck;

/// <summary>The rule of the idle lock, with a clock that can jump like after a night asleep.</summary>
internal static class IdleCheck
{
    public static void Run(Action<bool, string> check)
    {
        Console.WriteLine("idle lock");
        ulong now = 5_000_000;
        var idle = new IdleLock(() => now) { Minutes = 1 };
        now += 59_999;
        var early = idle.Expired;
        now += 1;
        check(!early && idle.Expired, "expires after exactly the set time");
        idle.Input();
        check(!idle.Expired, "input starts it again");
        now += 8 * 3_600_000;
        check(idle.Expired, "the time asleep counts");
        idle.Minutes = 0;
        check(!idle.Expired, "0 is never");
        idle.Minutes = uint.MaxValue;
        check(!idle.Expired, "the largest value does not overflow");
        var real = new IdleLock { Minutes = 1 };
        check(!real.Expired, "with the clock of Windows it starts fresh");
    }
}
