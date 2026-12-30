using Microsoft.UI.Dispatching;

namespace Rootvault.App;

/// <summary>
/// Work for the window's thread. An exception that nobody caught must not get back to the
/// dispatcher of the Windows App SDK: that ends the process at once, and
/// <see cref="Microsoft.UI.Xaml.Application.UnhandledException"/> never hears of it. Here the app
/// locks instead, as for an exception in an event of a control.
/// </summary>
internal static class GuardedQueue
{
    public static bool Enqueue(this DispatcherQueue queue, Action work, DispatcherQueuePriority priority = DispatcherQueuePriority.Normal) =>
        queue.TryEnqueue(priority, () =>
        {
            try
            {
                work();
            }
            catch (Exception e)
            {
                App.OnError(e);
            }
        });

    /// <summary>What `await` uses to come back to the window's thread, and where an `async void` leaves its exception.</summary>
    internal sealed class Context(DispatcherQueue queue) : SynchronizationContext
    {
        public override void Post(SendOrPostCallback callback, object? state) => queue.Enqueue(() => callback(state));

        public override void Send(SendOrPostCallback callback, object? state) => throw new NotSupportedException();

        public override SynchronizationContext CreateCopy() => new Context(queue);
    }
}
