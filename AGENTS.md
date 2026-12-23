# AGENTS.md — Guidelines for AI Agents Working on Rootvault

This document outlines essential conventions and formatting rules for all AI agents (Gemini, Claude, Codex, Copilot, etc.) contributing to the Rootvault repository.

## Read first: this repository is public

Everything committed here is public at once and cannot be taken back: files, commit messages, author addresses, issues and pull requests.

| Belongs here | Does not belong here |
| --- | --- |
| Source code, tests, fuzz targets | Host names, SSH targets and paths of someone's own servers or computers |
| Design, format and user documentation | Accounts, quotas, access rules and credentials of test services |
| Scripts that build and check release files (`tools/release/`) | Scripts and configuration that copy releases to a server |
| Test tools that work for anyone, configured through variables | Handoffs, task logs, claims and notes between agents |
| Example values such as `example.org`, `alice`, `/home/user` | Real names, e-mail addresses and home directories |

`https://rootvault.sprei.cloud` is the public update address of the apps and may appear here.

**On the maintainer's machine** the internal part lives in the private repository `rootvault-infra`. Before you start, run `git config rootvault.infra`. If it prints a path, read `AGENTS.md` in that directory: it has the rules for publishing, test servers, handoffs and parallel work, and they apply together with this file. If it prints nothing, you need none of that.

When something fits both, split it: the general part goes here with a variable or an example value, the specific value goes to `rootvault-infra`. If you are unsure, keep it out of this repository and ask. On the maintainer's machine, Git hooks block known internal details. When one stops you, move the content; never bypass it with `--no-verify`. The hooks only know patterns, so passing them does not mean the content is fine to publish.

---

---

## 1. Mathematical & Markdown Formatting Rules (MathJax / KaTeX / GitHub Markdown)

GitHub Flavored Markdown (GFM) renders mathematical expressions using **MathJax/KaTeX**. LaTeX math rendering inside Markdown has strict preprocessing rules that cause parsing errors if violated.

### The Problem: `'_' allowed only in math mode`
In LaTeX, `\text{...}` (and `\mbox{...}`, `\texttt{...}`) switches from math mode to **text mode**. In text mode:
1. The underscore `_` is a reserved subscript operator that is **strictly forbidden in text mode**.
2. Markdown parsers process documents **before** MathJax/KaTeX. If you write `\text{Block\_Hash}`, the Markdown parser strips the backslash (`\_` $\to$ `_`), passing `\text{Block_Hash}` to MathJax.
3. MathJax then crashes with:
   ```
   '_' allowed only in math mode
   ```
4. In addition, pairs of underscores across formulas can be misinterpreted by Markdown as italics (`_italics_`), corrupting the equation structure.

### Mandatory Rules for Math in Markdown:

1. **Never place underscores inside `\text{...}` or text macros:**
   * ❌ **Bad:** `$$\text{Snapshot Key} = \text{HKDF-Expand}(K_{\text{vault}}, \text{"rootvault-snapshot"} \parallel \text{Block\_Hash} \parallel \text{Snapshot\_Nonce})$$`
   * ❌ **Bad:** `$$\text{Argon2id}(\text{Latest\_Block\_Hash} \parallel \text{New\_Device\_Public\_Key}, \text{Salt})$$`
   * ✅ **Good (Spaces for multi-word labels):**

     $$\text{Snapshot Key} = \text{HKDF-Expand}(K_{\text{vault}}, \text{"rootvault-snapshot"} \parallel \text{Block Hash} \parallel \text{Snapshot Nonce})$$

   * ✅ **Good (Hyphens for compound names):**

     $$\text{HKDF-Expand}$$

   * ✅ **Good (Math subscripts outside `\text{}`):**

     $$\text{Block Secret} \xrightarrow{\text{HKDF}} (K_{\text{vault}}, \text{Block Pepper})$$

2. **Spacing Display Math Blocks in Lists:**
   * When including display math (`$$...$$`) under a bullet point or numbered list item, always separate it with blank lines above and below to prevent Markdown parsers from collapsing the block into paragraph text:
     ```markdown
     * **Item Name:** Explanation of the step:

       $$\text{Output} = \text{Function}(\text{Input})$$

       Follow-up explanation.
     ```

3. **Inline Code vs. Inline Math:**
   * For programmatic variables, database columns, or file payload keys containing underscores (e.g. `updated_at`, `Latest_Block_Hash`, `private-keys.json`), use standard Markdown backticks (`` `code` ``) rather than LaTeX math delimiters (`$...$`).

---

## 2. Cryptographic Architecture Conventions

When modifying documentation or code regarding cryptography, strictly preserve the established security guarantees:
* **Post-Quantum Primitives (hybrid):** X-Wing (X25519 + ML-KEM-768) for key encapsulation and composite Ed25519 + ML-DSA-65 signatures (both halves must verify).
* **Blockchain Membership:** Append-only chain that updates *only* on device add/revoke or password change. Day-to-day vault edits derive per-snapshot keys from $K_{\text{vault}}$ via HKDF without writing blocks. The composite Master Signing Key rotates every block.
* **Design baseline:** `docs/design.md` records the binding decisions (threat model, primitives, storage layout, chain rules). Read it before touching crypto, storage or sync code; it wins over the README.
* **Travel Mode via Sub-Vaults:** Deniability through absence — the device locally signs out of the main vault and keeps only an independent travel sub-vault; sub-vaults never reference the main vault. Do **not** reintroduce tier keys, blind chunks or chaff.
* **Immutable Storage:** Vault files are content-addressed and never overwritten; snapshots form a DAG; chain forks and rollbacks are security alerts.
* **Out-of-band Verification:** Argon2id hash displayed as 3×3 Emoji grids (or 15-letter backup string) during device pairing.

---

## 3. Finishing a task

1. Verify the finished work with the checks in [CONTRIBUTING.md](CONTRIBUTING.md) that fit the change. If it affects Rust workspace binaries or their build inputs, also run `cargo build --release` once. Skip builds for documentation-only changes.
2. Review the staged diff and the commit message against the table above. Write small commits, each with one logical change and a message that explains it to someone who does not know the task. Outsiders read this history.
3. Leave unrelated working changes alone. Never force-push.
4. Keep [DEVELOPMENT_HISTORY.md](DEVELOPMENT_HISTORY.md) and the warnings in the READMEs truthful. Do not claim or imply a human review that did not happen.

Never run an unqualified `cargo clean` for housekeeping: installed programs may point at `target/release`.

Build numbers come from `tools/release/build-number.sh`. Installed apps accept only rising numbers, so do not change how it counts and do not rewrite the history of `main`.

---

## 4. Avoid Limits That Get in the User's Way

Rootvault should be usable by anyone, but that does not mean it tells people how to use it. Agents tend to add limits that real users run into, such as a minimum password length of 4 characters, a lock timeout that can be at most one hour, or a clipboard timer capped at 10 minutes. Don't add limits like these.

This rule is about limits that **affect real users**, not about every bound in the code. Use judgment: ask whether a person could reasonably want a value outside the limit. If not, the limit is fine and needs no comment, no report and no fix. A password field that stops at 4096 characters, or a timeout that tops out at a year, bothers nobody.

* **Default to freedom where it matters.** Settings people actually tune for themselves (lock and clipboard timeouts, password and generator lengths, sync intervals, "never" / "off") get a wide range. Fixed choice lists like "1 / 5 / 15 / 60 min" also offer a custom value and, where it makes sense, "never".
* **Warn, don't forbid.** If a choice is risky (a 1-character master password, no automatic lock), allow it and show a short, clear note on the risk once, at the point where the user picks it. Don't block it and don't nag repeatedly.
* **A limit a user could hit needs a reason**, for example:
  * the value cannot work at all (length 0, an empty secret that a KDF or a format cannot hold, a period of 0 s),
  * a protocol or format fixes it (e.g. RFC 6238 TOTP digits, the size of the travel slot),
  * it protects against **untrusted input** from files, stores or other devices (Argon2 parameters read from a remote file, `MAX_FILE_SIZE`, packet sizes): this stops a malicious peer from exhausting the device and is not a limit on the user,
  * the value would overflow a type or crash the platform.

  "It looks cleaner" or "the user might make a mistake" are not reasons. A sensible **default** is always welcome.
* **Existing limits you come across:** only mention one if it plausibly gets in a user's way. Don't list harmless bounds, and don't remove a limit on the side in an unrelated change; fix it as its own task or tell the user.
