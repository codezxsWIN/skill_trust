# SkillGuard Design System (`DESIGN.md`)

**Surface mode:** Operate (`--density 8`, high-density security workbench)  
**Product domain:** Static security analysis & trust telemetry for AI agent `SKILL.md` packs  
**Stack:** Zero-dependency vanilla HTML5, CSS custom properties, inline monochrome 1.5px stroke SVG, offline-safe system font stacks

---

## 1. Visual Direction & Anti-Cliché Rules

Synthesized from `ui-ux-pro-max` (Priority 1–10 rules, `--density 8`), `frontend-design`, `taste-skill`, and `impeccable` (`craft-floor.md`):

- **Start inside the task:** Open directly on the working **Scanner** workbench with a live loaded scan, animated SVG score ring, per-criterion `SkillTrust` matrix, and line-level evidence table.
- **One focal signature element:** Spend visual boldness on the **SVG Score Ring + Gradient-Border Verdict Hero** (`conic-gradient` hairline frame + subtle status glow on the verdict pill). Keep surrounding tables, filters, and forms quiet and disciplined.
- **Strict refusals (zero AI tells):**
  - No tracked-out ALL-CAPS eyebrow/kicker labels above headings.
  - No emoji used as UI icons (authored 16px monochrome SVG icons only, `aria-hidden="true"`).
  - No preset purple/indigo SaaS washes (`#6366f1` removed; replaced with tactical **Signal Cyan / Cobalt** `#0ea5e9` / `#38bdf8`).
  - No one-sided colored left-bars on cards, no gradient text, no `→` appended to buttons, no `01 / 02 / 03` decorative numbering unless sequence is genuine (such as Threat Evolution stages 1–5).
  - Sentence-case labels and active-voice CTAs (`Scan folder`, `Scan snippet`, `Run semantic review`, `Re-run benchmarks`, `Trigger watch scan`, `Export SARIF`).

---

## 2. Color Palette & WCAG Contrast Tokens

All text pairs meet or exceed **WCAG 2.1 AA** (`>= 4.5:1` normal text, `>= 3:1` UI components/large text). Secondary text is cool-slate tinted from the canvas hue—never neutral muddy gray.

| Token | Value | Role & Contrast vs. Surface (`#0c121d`) |
| :--- | :--- | :--- |
| `--color-canvas` | `#06090f` | App background canvas |
| `--color-surface` | `#0c121d` | Primary card & table container |
| `--color-surface-elevated` | `#121b2b` | Inputs, nested metric cells, active tabs |
| `--color-surface-hover` | `#182438` | Interactive table row & button hover |
| `--color-border` | `#1e2b40` | Hairline structural border (`1px`) |
| `--color-border-strong` | `#2d405e` | Emphasized control & focus-adjacent border |
| `--color-text` | `#f1f5f9` | Primary body & heading text (**15.8:1**) |
| `--color-text-muted` | `#9db0c9` | Secondary labels & metadata (**7.4:1**) |
| `--color-code` | `#7dd3fc` | Monospace rule IDs, file paths, endpoints (**9.8:1**) |
| `--color-accent` | `#0284c7` | Primary CTA button fill (`#ffffff` text, **4.6:1**) |
| `--color-accent-bright` | `#38bdf8` | Active tab indicator, focus ring, interactive links (**8.9:1**) |
| `--color-focus` | `#38bdf8` | `2px` `:focus-visible` outline with `2px` offset |

### Severity & SkillTrust Grade Tokens

Every grade and verdict pairs **color + text label + distinct badge border** (never color alone):

| Grade / Verdict | Foreground Token | Surface Tint Token | Border Token | Meaning |
| :--- | :--- | :--- | :--- | :--- |
| **`A+` / `SAFE`** | `#6ee7b7` (**10.9:1**) | `rgba(16, 185, 129, 0.12)` | `rgba(16, 185, 129, 0.40)` | Certified (`trust >= 90`, 0 evasion, 0 cred risk) |
| **`B` / `REVIEW`** | `#fcd34d` (**11.6:1**) | `rgba(245, 158, 11, 0.12)` | `rgba(245, 158, 11, 0.40)` | Validated (`trust >= 75`, 0 cred risk, 0 critical shell) |
| **`C` / `RISKY`** | `#fdba74` (**9.7:1**) | `rgba(249, 115, 22, 0.13)` | `rgba(249, 115, 22, 0.42)` | Emerging (`trust >= 50`, 0 cred risk) |
| **`D` / `DANGEROUS`** | `#fca5a5` (**8.4:1**) | `rgba(239, 68, 68, 0.14)` | `rgba(239, 68, 68, 0.45)` | Incident-Ready (`trust < 50` or credential access) |

---

## 3. Typography Scale & Numerals

Offline-safe system stacks (zero external Google Fonts CDN dependency so air-gapped/offline runs never break):

- `--font-sans`: `"Segoe UI Variable Text", "Inter", system-ui, -apple-system, BlinkMacSystemFont, sans-serif`
- `--font-mono`: `"Cascadia Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Consolas, monospace`
- **Tabular numerals:** `font-variant-numeric: tabular-nums` enforced on all scores, confidence intervals, counts, timestamps, and table numbers so columns align to the pixel.

| Token | Size / Line-Height | Weight | Usage |
| :--- | :--- | :--- | :--- |
| `--text-xs` | `0.75rem` (`12px`) / `1.4` | `500–600` | Badges, table headers (sentence case), code locations |
| `--text-sm` | `0.8125rem` (`13px`) / `1.5` | `400–600` | Dense data tables, filter controls, secondary notes |
| `--text-base` | `0.9375rem` (`15px`) / `1.55` | `400` | Prose explanations, threat narrative, form inputs (`>= 14px`) |
| `--text-lg` | `1.125rem` (`18px`) / `1.35` | `650` | Card & panel headings (`h2`, `h3`) |
| `--text-xl` | `1.5rem` (`24px`) / `1.2` | `700` | KPI metric figures |
| `--text-score` | `1.875rem` (`30px`) / `1.0` | `800` | Center numeral inside SVG Score Ring |

---

## 4. Dense Dashboard Spacing & Radius (`--density 8`)

- Spacing scale (`4px` base):
  - `--space-1`: `4px` · `--space-2`: `8px` · `--space-3`: `12px` · `--space-4`: `16px` · `--space-5`: `20px` · `--space-6`: `24px` · `--space-8`: `32px`
- Border radii (hierarchical, never identical across parent & child):
  - Outer panel: `--radius-lg` (`12px`)
  - Inner control / sub-panel: `--radius-md` (`8px`)
  - Status pill / chip: `--radius-pill` (`999px`)
- Hit targets: primary interactive buttons, tabs, inputs, and selects maintain `min-height: 36px` (`40px` on mobile) with `>= 6px` gap.

---

## 5. Motion, Plain-CSS Effects & Accessibility Floor

- **Plain-CSS Magic UI / React Bits effects (restrained to functional status elements):**
  1. **Animated SVG Score Ring:** `stroke-dashoffset` transition (`420ms cubic-bezier(0.22, 1, 0.36, 1)`) showing 0–100 risk/trust fill.
  2. **Subtle Gradient Border Hero:** `1px` masked gradient border around the primary Verdict & SkillTrust summary banner reflecting the current grade hue.
  3. **Verdict Pill Status Glow:** Soft `0 0 16px -4px` ambient glow matching the active verdict token (`SAFE`/`REVIEW`/`RISKY`/`DANGEROUS`).
- **Reduced motion:** `@media (prefers-reduced-motion: reduce)` disables ring sweep animations and smooth scrolling while preserving instant color, border, and state feedback (never destroys state visibility).
- **Keyboard & ARIA:**
  - Skip link (`Skip to main workspace`) visible on `:focus`.
  - WAI-ARIA tabs pattern (`role="tablist"`, `role="tab"`, `aria-selected`, `aria-controls`, `role="tabpanel"`, `ArrowLeft`/`ArrowRight`/`Home`/`End` keyboard switching).
  - Explicit `<label for="...">` for every input, select, and textarea.
  - `aria-live="polite"` toast/status region for scan completion, exports, and errors.
- **Responsive breakpoints:**
  - `<= 1024px`: 2-column benchmark & breakdown grids collapse to `1fr`; horizontal scroll tab strip with visible scroll affordance.
  - `<= 640px`: 2-column KPI grid, full-width primary action bars, scrollable dense data tables (`overflow-x: auto`) with zero body-level horizontal scrollbar down to `360px`.
