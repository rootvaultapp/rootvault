// Finding login fields in a page. Used by the fill script (after the user picked a login
// in the popup) and by the save script (when a login form is submitted).

/** A field the user can see and type into. */
export function usable(el: Element): el is HTMLInputElement {
  if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
  if (el.type === "hidden") return false;
  const r = el.getBoundingClientRect();
  if (r.width < 2 || r.height < 2) return false;
  const s = getComputedStyle(el);
  return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0.05;
}

const USERNAME_HINT = /user|login|email|e-mail|mail|account|benutzer|anmelde|identifier|nutzer/i;
const TEXT_TYPES = new Set(["text", "email", "tel", ""]);

function hints(el: HTMLInputElement): string {
  return [el.name, el.id, el.getAttribute("autocomplete") ?? "", el.placeholder, el.getAttribute("aria-label") ?? ""].join(" ");
}

function autocomplete(el: HTMLInputElement): string {
  return (el.getAttribute("autocomplete") ?? "").toLowerCase();
}

export function passwordFields(root: ParentNode): HTMLInputElement[] {
  return Array.from(root.querySelectorAll("input[type=password]")).filter(usable);
}

/** The password field to fill: a current password before a new one. */
export function currentPassword(fields: HTMLInputElement[]): HTMLInputElement | undefined {
  const current = fields.filter((f) => !autocomplete(f).includes("new-password"));
  if (current.length > 0) return current[0];
  // A form with only new-password fields is a sign-up or change form: fill only when it
  // has a single one (a login form that marks its field wrongly).
  return fields.length === 1 ? fields[0] : undefined;
}

/**
 * The fields for a new password in a sign-up or change form: those marked
 * autocomplete="new-password", else both of exactly two unmarked password fields (new +
 * repeat). Empty for a login form.
 */
export function newPasswordFields(fields: HTMLInputElement[]): HTMLInputElement[] {
  const marked = fields.filter((f) => autocomplete(f).includes("new-password"));
  if (marked.length > 0) return marked;
  return fields.length === 2 ? fields : [];
}

/** The new-password fields to fill: of the focused form, else of the first form that has them, else outside forms. */
export function signupFields(doc: Document): HTMLInputElement[] {
  const active = doc.activeElement;
  const focusedForm = active instanceof HTMLInputElement ? active.form : null;
  if (focusedForm) {
    const f = newPasswordFields(passwordFields(focusedForm));
    if (f.length > 0) return f;
  }
  for (const form of Array.from(doc.forms)) {
    const f = newPasswordFields(passwordFields(form));
    if (f.length > 0) return f;
  }
  // Fields outside any form only: two forms with one password each are no sign-up form.
  return newPasswordFields(passwordFields(doc).filter((f) => !f.form));
}

/** The user name field of a form: marked as such, or the last text field before the password. */
export function usernameField(root: ParentNode, password?: HTMLInputElement): HTMLInputElement | undefined {
  const inputs = Array.from(root.querySelectorAll("input")).filter(usable);
  const marked = inputs.find((i) => {
    const ac = autocomplete(i);
    return ac.includes("username") || (ac.includes("email") && TEXT_TYPES.has(i.type));
  });
  if (marked) return marked;
  if (password) {
    const before = inputs.filter((i) => TEXT_TYPES.has(i.type) && i.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING);
    if (before.length > 0) return before[before.length - 1];
    return undefined;
  }
  // A page that asks for the user name first (the password comes on the next page).
  return inputs.find((i) => i.type === "email" || (TEXT_TYPES.has(i.type) && USERNAME_HINT.test(hints(i))));
}

/** The form (or the whole document) holding the login fields to fill. */
export function loginRoot(doc: Document): ParentNode | undefined {
  const active = doc.activeElement;
  const focusedForm = active instanceof HTMLInputElement ? active.form : null;
  if (focusedForm && (passwordFields(focusedForm).length > 0 || usernameField(focusedForm))) return focusedForm;
  for (const form of Array.from(doc.forms)) {
    if (passwordFields(form).length > 0) return form;
  }
  if (passwordFields(doc).length > 0) return doc;
  for (const form of Array.from(doc.forms)) {
    if (usernameField(form)) return form;
  }
  return usernameField(doc) ? doc : undefined;
}

const LOGIN_HINT = /user|login|log-in|signin|sign-in|account|benutzer|anmelde|identifier|nutzer/i;

/** Whether the logins of the site belong at this field: it is one that `fillLogin` would fill. */
export function takesLogin(el: Element): el is HTMLInputElement {
  if (!usable(el)) return false;
  const root = el.form ?? document;
  const passwords = passwordFields(root);
  const password = currentPassword(passwords);
  // A sign-up form wants a new login.
  if (passwords.length > 0 && !password) return false;
  if (el === password) return true;
  if (el !== usernameField(root, password)) return false;
  // Without a password beside it, a field for an email address can be one for a newsletter.
  return password !== undefined || LOGIN_HINT.test(`${hints(el)} ${location.pathname}`);
}

/** Fields of a one-time code: one field, or several one-character fields in a row. */
export function codeFields(doc: Document): HTMLInputElement[] {
  const inputs = Array.from(doc.querySelectorAll("input")).filter(usable);
  const marked = inputs.find((i) => autocomplete(i).includes("one-time-code"));
  if (marked) return [marked];
  const single = inputs.filter((i) => i.maxLength === 1 && (i.inputMode === "numeric" || i.type === "tel" || i.type === "number" || i.type === "text"));
  if (single.length >= 4 && single.length <= 8) return single;
  const named = inputs.find((i) => /otp|totp|2fa|mfa|one.?time|token|verification|code/i.test(hints(i)) && i.type !== "password" && TEXT_TYPES.has(i.type) || (i.type === "number" && /code|otp/i.test(hints(i))));
  return named ? [named] : [];
}

/** Set a value the way typing does, so frameworks (React, Vue, Angular) notice it. */
export function setValue(el: HTMLInputElement, value: string, current: () => boolean): boolean {
  if (!current() || el.ownerDocument !== document || !el.isConnected) return false;
  el.focus();
  // Focus handlers can change the address or move the field synchronously.
  if (!current() || el.ownerDocument !== document || !el.isConnected) return false;
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(el, value);
  else el.value = value;
  for (const type of ["input", "change"]) el.dispatchEvent(new Event(type, { bubbles: true }));
  el.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, key: "Unidentified" }));
  return true;
}
