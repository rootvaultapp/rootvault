// Injected into a tab's frames when the user picks a login in the popup (activeTab +
// scripting). Defines functions the background calls in the same frame afterwards; it
// does nothing by itself.

import { codeFields, currentPassword, loginRoot, passwordFields, setValue, signupFields, usernameField } from "./fields";

export interface Probe {
  token: string;
  url: string;
  login: boolean;
  code: boolean;
  /** The page has fields for a new password (sign-up or change form). */
  fresh: boolean;
}

const scope = globalThis as unknown as {
  rootvault?: {
    probe: () => Probe;
    fill: (token: string, url: string, kind: "login" | "code" | "new", values: string[]) => number;
  };
};
function documentToken() {
  return crypto.getRandomValues(new Uint32Array(4)).join("-");
}

let token = documentToken();

function probe(): Probe {
  return { token, url: location.href, login: loginRoot(document) !== undefined, code: codeFields(document).length > 0, fresh: signupFields(document).length > 0 };
}

/** Fill user name and password; returns how many fields were filled. */
function fillLogin(username: string, password: string, current: () => boolean): number {
  const root = loginRoot(document);
  if (!root) return 0;
  const pw = currentPassword(passwordFields(root));
  const user = usernameField(root, pw);
  let n = 0;
  if (user && username && setValue(user, username, current)) n++;
  if (pw && password && setValue(pw, password, current)) n++;
  if (current()) (pw ?? user)?.focus();
  return n;
}

function fillCode(code: string, current: () => boolean): number {
  const fields = codeFields(document);
  let filled = false;
  fields.forEach((f, i) => {
    if (setValue(f, fields.length === 1 ? code : code[i] ?? "", current)) filled = true;
  });
  return Number(filled);
}

/** Fill a generated password into the new password and its repeat. */
function fillNew(password: string, current: () => boolean): number {
  const fields = signupFields(document);
  let n = 0;
  for (const f of fields) if (password && setValue(f, password, current)) n++;
  if (current()) fields[0]?.focus();
  return n;
}

// Keep the isolated-world identity stable when the script is injected again.
if (!scope.rootvault) {
  // A page restored from the back-forward cache needs a fresh fill selection.
  addEventListener("pagehide", () => { token = documentToken(); });
  scope.rootvault = {
    probe,
    fill(expectedToken, url, kind, values) {
      const current = () => expectedToken === token && location.href === url;
      if (!current()) return 0;
      if (kind === "new") return fillNew(values[0], current);
      return kind === "login" ? fillLogin(values[0], values[1], current) : fillCode(values[0], current);
    },
  };
}
