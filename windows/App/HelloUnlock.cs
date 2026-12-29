using Rootvault.Core;

namespace Rootvault.App;

/// <summary>What the window shows after unlocking: the vault used last, or the list and why.</summary>
internal sealed record Start(Opened? Vault, string? Problem)
{
    /// <summary>In one step with unlocking, so that the list does not appear in between.</summary>
    public static Start Now(Engine engine)
    {
        try
        {
            return new Start(engine.StartVault() is { } id ? engine.OpenVault(id) : null, null);
        }
        catch (RvException e)
        {
            return new Start(null, $"The vault you used last could not be opened. {Errors.Text(e)}");
        }
    }
}

/// <summary>What Windows Hello does for a Rootvault home. Everything here blocks.</summary>
internal interface IHello
{
    /// <summary>The user of this computer has set up Windows Hello.</summary>
    bool IsSetUp();

    HelloState Look();

    /// <summary>Windows asks the user. Throws <see cref="HelloException"/>.</summary>
    QuickKey Open();

    /// <summary>The same, for switching it on.</summary>
    void Store(QuickKey key);

    /// <summary>Without a question, also when there is nothing.</summary>
    void Forget();
}

/// <summary>
/// When Windows Hello is asked to unlock, and what its answer leads to (design.md §9). It asks by
/// itself once each time the window comes to the front, but not right after a lock and not again
/// after the user said no. Whatever goes wrong, the unlock secret still works.
/// </summary>
internal sealed class HelloUnlock(VaultWorker worker, IHello hello)
{
    /// <summary>At most one of the two, or neither: then there is nothing to do or to say.</summary>
    internal readonly record struct Result(Start? Start, string? Problem);

    private bool armed = true; // The next look at the window may ask.
    private bool working;
    private bool asking;
    private int turn; // Another number means that an answer comes too late.

    /// <summary>It is on and can unlock, as of the last look.</summary>
    public bool Ready { get; private set; }

    /// <summary>The user is being asked, or the answer is on its way.</summary>
    public bool Busy { get; private set; }

    public event Action? BusyChanged;

    /// <summary>Another window is in front now.</summary>
    public void Left()
    {
        // The question of Windows is such a window too.
        if (!asking) armed = true;
    }

    /// <summary>Locked, unlocked in another way, or closing: what Windows still answers counts for nothing.</summary>
    public void Drop(bool inFront)
    {
        turn++;
        if (inFront) armed = false;
        SetBusy(false);
    }

    /// <param name="pressed">The user wants it. Else it happens only when it is time for it.</param>
    /// <param name="may">Looked at right before asking: the window is in front and shows the page.</param>
    public async Task<Result> Unlock(bool pressed, Func<bool> may)
    {
        if (working || (!pressed && !armed)) return default;
        working = true;
        var current = turn;
        try
        {
            var problem = await Refresh();
            if (current != turn) return default;
            if (problem != null) return new Result(null, problem);
            if (!Ready || !may()) return default;
            armed = false;
            SetBusy(true);
            return await Ask(current);
        }
        finally
        {
            working = false;
            if (current == turn) SetBusy(false);
        }
    }

    private async Task<Result> Ask(int current)
    {
        QuickKey key;
        asking = true;
        try
        {
            key = await Task.Run(hello.Open);
        }
        catch (HelloException e)
        {
            if (e is HelloException.Gone) await Off();
            return current != turn ? default : new Result(null, e switch
            {
                HelloException.Gone => Lost,
                HelloException.Failed x => $"{x.msg} Use the box above.",
                _ => null,
            });
        }
        finally
        {
            asking = false;
        }
        using (key)
        {
            if (current != turn) return default;
            try
            {
                return new Result(await worker.Run(engine =>
                {
                    engine.UnlockWith(key);
                    return Start.Now(engine);
                }), null);
            }
            catch (OperationCanceledException)
            {
                return default;
            }
            catch (RvException.WrongPassword)
            {
                await Off();
                return new Result(null, Changed);
            }
            catch (RvException e)
            {
                return new Result(null, Errors.Text(e));
            }
        }
    }

    private const string Lost = "Windows Hello does not know Rootvault's key any more, for example because the PIN was reset. Unlock with the box above; then you can turn it on again.";
    private const string Changed = "What unlocks Rootvault was changed, so Windows Hello cannot do it any more. Unlock with the box above; then you can turn it on again.";

    /// <summary>Look whether it can unlock. A copy of no use is removed; returns what to tell the user.</summary>
    public async Task<string?> Refresh()
    {
        if (asking) return null;
        var (state, set) = await Task.Run(() => (hello.Look(), hello.IsSetUp()));
        if (state == HelloState.Stale) await Off();
        Ready = state == HelloState.Ready && set;
        return state switch
        {
            HelloState.Stale => "Windows Hello cannot unlock Rootvault any more: what unlocks it was changed, or the PIN was reset. Unlock with the box above; then you can turn it on again.",
            HelloState.Ready when !set => "Windows Hello is not available now. Use the box above.",
            _ => null,
        };
    }

    public Task<bool> IsSetUp() => Task.Run(hello.IsSetUp);

    /// <summary>
    /// Switch it on, which asks the user. Returns the message when it did not work, and an empty
    /// one when the user did not want it after all.
    /// </summary>
    public async Task<string?> On()
    {
        if (working) return "";
        working = asking = true;
        try
        {
            using var key = await worker.Run(engine => engine.QuickKey());
            if (key == null) return "";
            await Task.Run(() => hello.Store(key));
            Ready = true;
            return null;
        }
        catch (OperationCanceledException)
        {
            return "";
        }
        catch (HelloException e)
        {
            return e switch
            {
                HelloException.Cancelled => "",
                HelloException.Failed x => x.msg,
                _ => "Windows Hello did not take the key.",
            };
        }
        catch (RvException e)
        {
            return Errors.Text(e);
        }
        finally
        {
            working = asking = false;
        }
    }

    public async Task Off()
    {
        Ready = false;
        await Task.Run(hello.Forget);
    }

    private void SetBusy(bool on)
    {
        if (Busy == on) return;
        Busy = on;
        BusyChanged?.Invoke();
    }
}
