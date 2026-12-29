using Rootvault.Core;
using Windows.Security.Credentials;

namespace Rootvault.App;

/// <summary>Windows Hello itself, for one Rootvault home. Its questions belong to the window.</summary>
internal sealed class WindowsHello(string home, nint window) : IHello
{
    public bool IsSetUp()
    {
        try
        {
            return KeyCredentialManager.IsSupportedAsync().AsTask().GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public HelloState Look() => Bridge.HelloState(home);

    public QuickKey Open() => Bridge.HelloOpen(home, window);

    public void Store(QuickKey key) => Bridge.HelloStore(home, window, key);

    public void Forget() => Bridge.HelloForget(home);
}
