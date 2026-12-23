// The connection to rootvault-native-host (native messaging), owned by the background.

export const HOST = "io.github.rootvaultapp.rootvault";

export type ErrorCode =
  | "no_host" // the browser cannot start the host: no manifest for it, or the host is gone
  | "not_running"
  | "not_paired"
  | "denied"
  | "locked"
  | "no_vault"
  | "not_found"
  | "read_only"
  | "invalid"
  | "failed"
  | "timeout";

export class RvError extends Error {
  constructor(public code: ErrorCode, message: string) {
    super(message);
  }
}

interface Pending {
  resolve: (v: any) => void;
  reject: (e: RvError) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class Native {
  private port: chrome.runtime.Port | null = null;
  private next = 1;
  private pending = new Map<number, Pending>();
  /** Whether `hello` succeeded on this port (the host repeats it after the app restarts). */
  hello = false;

  constructor(private onEvent: (name: string) => void) {}

  private connect(): chrome.runtime.Port {
    if (this.port) return this.port;
    const port = chrome.runtime.connectNative(HOST);
    let receivedMessage = false;
    port.onMessage.addListener((msg: any) => {
      receivedMessage = true;
      if (typeof msg?.event === "string") {
        this.onEvent(msg.event);
        return;
      }
      const p = this.pending.get(msg?.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.ok) p.resolve(msg.result);
      else p.reject(new RvError(msg.error ?? "failed", msg.message ?? "Rootvault answered with an error."));
    });
    port.onDisconnect.addListener((ended: chrome.runtime.Port & { error?: { message?: string } }) => {
      // Firefox puts the reason on the port, Chromium in runtime.lastError.
      const why = ended?.error?.message ?? chrome.runtime.lastError?.message ?? "";
      // The host answers every request itself, also while the app is closed (`status`
      // says running: false). A port that ends before its first message means the browser
      // could not start the host: no manifest in this browser's folder, or a manifest that
      // points to a program that is gone. Firefox: "No such native application";
      // Chromium: "Specified native messaging host not found." / "Native host has exited."
      const code: ErrorCode = !receivedMessage || /not found|no such native/i.test(why) ? "no_host" : "not_running";
      const msg = code === "no_host"
        ? `This browser cannot reach the Rootvault connector.${why ? ` (${why})` : ""}`
        : `The connection to Rootvault ended.${why ? ` (${why})` : ""}`;
      this.port = null;
      this.hello = false;
      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
        p.reject(new RvError(code, msg));
      }
      this.pending.clear();
      if (receivedMessage) this.onEvent("disconnected");
    });
    this.port = port;
    return port;
  }

  /** Send a request and wait for the answer (`result`), or throw an `RvError`. */
  request<T = any>(type: string, body: Record<string, unknown> = {}, timeoutMs = 15_000): Promise<T> {
    return new Promise((resolve, reject) => {
      let port: chrome.runtime.Port;
      try {
        port = this.connect();
      } catch (e) {
        reject(new RvError("no_host", String(e)));
        return;
      }
      const id = this.next++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new RvError("timeout", "Rootvault did not answer in time."));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        port.postMessage({ id, type, ...body });
      } catch (e) {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(new RvError("not_running", String(e)));
      }
    });
  }
}
