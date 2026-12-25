# SkillGuard Design System (`DESIGN.md`)

**Theme:** Minecraft / Terraria inspired security workbench, with a plain "Pro UI" mode  
**Stack:** Vanilla HTML, CSS and JS. No CDN; the page is a single offline response.  
**Source:** [static/theme.css](static/theme.css) is the only stylesheet. `app.py` inlines it, plus the pixel font, at startup.

---

## 1. Principles

- **Answer first.** The verdict (pixel icon, word, plain-English advice, trust hearts, risk bar) comes before any detail.
- **Say it once.** The six scanner modules appear in one place: the hotbar. Selecting a slot filters the findings.
- **Game flavour in the frame, clarity in the data.** Pixel font for headings, buttons and labels; system sans for prose; monospace for paths, rule IDs, evidence and large statistics.
- **One theme layer.** Change tokens or component rules in place. Do not append override blocks or use `!important` to beat earlier rules.
- **Original art only.** Icons are character grids in `PIXEL_ICONS` (`app.py`); textures are inline SVG. No game assets.

## 2. Tokens

| Token | Craft value | Use |
| :--- | :--- | :--- |
| `--sky` | `#10142e` | Page background |
| `--panel` / `--panel-2` | `#1f2752` / `#2a346a` | Cards / raised controls |
| `--slot` | `#141a3a` | Recessed inputs and inventory slots |
| `--ink` / `--edge` | `#080a17` / `#3d4a8c` | Pixel outline / inner highlight |
| `--text` / `--muted` | `#eef1ff` / `#a7b0da` | Primary / secondary text |
| `--gold` | `#ffd45e` | Headings, selection, focus ring |
| `--green` / `--amber` / `--red` | `#6ee06e` / `#ffb23e` / `#ff6b5e` | Safe / review / danger |

Verdict tone: `SAFE` is green, `REVIEW` and `INCOMPLETE` are amber, `RISKY` and `DANGEROUS` are red. An incomplete scan shows unknown trust and "Unsure" slots, never "Pass". Every state also has a text label, so colour is never the only signal.

## 3. Type

- `--font-pixel`: [Tiny5](https://github.com/Gissio/font_tiny5) (SIL OFL 1.1, license in [static/fonts/OFL.txt](static/fonts/OFL.txt)). Chosen because its digits stay unambiguous at small sizes. Use at 13px or larger, weight 400 only.
- `--font-sans`: system UI stack. `--font-mono`: Cascadia / JetBrains Mono / Consolas.

## 4. Layout

- Scroll gate: a rolled scroll that opens to a drop target. Enter opens then enters, Escape skips, a file dropped anywhere is scanned, and the page behind is `inert` while it is up.
- Scan: input console on top (mode switch, sample chips, dropzone), then results (verdict, safety checks, findings) beside a 320px rail (Guide, recent scans).
- `<= 1080px`: the rail moves below the results. `<= 860px`: header wraps, hotbar is 3 columns. `<= 560px`: findings stack as rows. No page-level horizontal scroll down to 390px.

## 5. Pro UI

`body.theme-pro` swaps tokens to a neutral dark palette, uses the sans stack, flattens bevels, shows trust as a number instead of hearts and hides decorative art. Toggle it from the header or with `?mode=pro`.

## 6. Accessibility

- Skip link, visible `:focus-visible` ring, WAI-ARIA tabs with arrow-key navigation.
- Hotbar slots are real buttons with `aria-pressed`; hearts carry an `aria-label`; scan results are announced via `aria-live`.
- `prefers-reduced-motion` disables animation and transitions.
