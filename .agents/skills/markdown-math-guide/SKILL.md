---
name: markdown-math-guide
description: Guidelines for formatting mathematical expressions in Markdown (GitHub, MathJax, KaTeX) without triggering underscore or parsing errors like "'_' allowed only in math mode". Use when writing or editing mathematical formulas, READMEs, or documentation.
---

# Markdown & Math Formatting Guide

When writing or editing mathematical formulas in Markdown (especially for GitHub, MathJax, or KaTeX), follow these rules to avoid rendering errors.

## The Problem: `'_' allowed only in math mode`

In LaTeX, macros like `\text{...}`, `\mbox{...}`, or `\texttt{...}` switch from math mode into **text mode**.

In text mode:
1. Underscores `_` are strictly reserved as math subscripts and are not permitted.
2. In Markdown, escaping as `\_` fails because the Markdown parser processes text *before* the math engine and strips the backslash (`\_` $\to$ `_`).
3. MathJax or KaTeX then receives a bare `_` inside `\text{...}` and crashes with:
   `'_' allowed only in math mode`
4. Unescaped underscores across formulas can also be eaten by Markdown's italics engine (`_foo_` $\to$ `<em>foo</em>`).

## Rules

1. **No underscores in `\text{...}`:**
   - Use spaces: `\text{Snapshot Key}`, `\text{Version Salt}`, `\text{Latest Block Hash}`.
   - Use hyphens for identifiers: `\text{HKDF-Expand}`, `\text{"vault-snapshot"}`.
   - For mathematical indices/subscripts, keep the underscore in math mode outside `\text{}`: `$K_{\text{tier}}$, $K_{\text{travel}}$`.

2. **Display Math Spacing:**
   - Always put a blank line before and after `$$...$$` blocks, especially when nested inside bullet points or numbered lists.

3. **Inline Code for Programmatic Identifiers:**
   - If an identifier with underscores is a code symbol or file name (e.g., `updated_at`, `Latest_Block_Hash`, `private-keys.json`), use markdown inline code (`` `code` ``) rather than LaTeX math.
