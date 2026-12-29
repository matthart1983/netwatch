use ratatui::prelude::Color;

/// Semantic color roles for the NetWatch TUI.
#[derive(Debug, Clone)]
pub struct Theme {
    pub name: &'static str,

    // ── Brand / chrome ──────────────────────────────────
    pub brand: Color,
    pub active_tab: Color,
    pub inactive_tab: Color,
    pub border: Color,
    pub separator: Color,

    // ── Text ────────────────────────────────────────────
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub text_inverse: Color,

    // ── Status / semantic ───────────────────────────────
    pub status_good: Color,
    pub status_warn: Color,
    pub status_error: Color,
    pub status_info: Color,

    // ── Data ────────────────────────────────────────────
    /// Direction of data, never health: neither may match a status colour.
    pub rx_rate: Color,
    pub tx_rate: Color,

    /// A key the user can press. Never `status_warn`: amber means something
    /// is wrong, and a footer full of it says so on every screen.
    pub key_hint: Color,

    // ── Selection ───────────────────────────────────────
    pub selection_bg: Color,
    pub highlight_bg: Color,

    /// Panel fill. Most themes leave this as `Color::Reset` so the
    /// terminal's own background shows through (the historical
    /// netwatch look). Themes that explicitly paint a background —
    /// `sky` (deep-blue) and `paper` (off-white) — set a real color
    /// here, which the root renderer fills before dispatching to the
    /// active tab.
    pub bg: Color,
}

impl Theme {
    /// True when every slot resolves through the terminal's own palette
    /// rather than fixed RGB. Effects that synthesize colors — the graph
    /// fade, the chart grid — must switch off rather than emit 24-bit
    /// values that ignore the user's theme.
    pub fn defers_to_terminal(&self) -> bool {
        self.name == "terminal"
    }

    /// A panel's title. Plain text colour, so the accent is left to mean "a
    /// key" or "where you are".
    pub fn title(&self) -> Color {
        self.text_primary
    }

    /// A measured series with no direction and nothing wrong with it: an rtt
    /// track, a share bar, a protocol name.
    pub fn neutral(&self) -> Color {
        self.text_secondary
    }

    /// Mid-severity amber, one step past `status_warn` but short of
    /// `status_error` — used for RTT banding. Not a `Theme` field because it predates the
    /// theme system and every palette hardcoded the same value.
    pub fn accent_amber(&self) -> Color {
        if self.defers_to_terminal() {
            Color::LightRed
        } else {
            Color::Rgb(255, 165, 0)
        }
    }
}

// ── Built-in themes ────────────────────────────────────────

pub const THEME_NAMES: &[&str] = &[
    "dark",
    // Defers every slot to the terminal's palette — see `terminal()`.
    "terminal",
    "ocean",
    "solarized",
    "dracula",
    "nord",
    // Themes that paint a panel background, so the look isn't just
    // foreground colors floating on the terminal's own background.
    "sky",
    "paper",
];

pub fn by_name(name: &str) -> Theme {
    match name.to_lowercase().as_str() {
        // Backwards-compat aliases. Saved configs from earlier
        // releases shouldn't silently fall back to `dark`:
        //   "light"   — old transparent-bg theme that only worked on
        //               light terminals; users who picked it wanted a
        //               light-themed UI, which `paper` actually is.
        //   "minimal" — interim rename of "light" in v0.15.10 that
        //               was deleted in v0.15.11 because its terminal-
        //               deferring behaviour duplicated `dark`.
        "light" | "minimal" => paper(),
        // "system" and "ansi" are what users coming from other TUIs tend
        // to reach for; accept both rather than silently falling back to
        // dark and looking like the feature is missing.
        "terminal" | "system" | "ansi" => terminal(),
        "ocean" => ocean(),
        "solarized" => solarized(),
        "dracula" => dracula(),
        "nord" => nord(),
        "sky" => sky(),
        "paper" => paper(),
        _ => dark(),
    }
}

/// Defers entirely to the terminal's own palette: ANSI slots 0–15 for
/// color and `Color::Reset` for foreground and background, so whatever
/// the user's terminal theme defines is what netwatch renders. Nothing
/// here is a fixed RGB value — that is the whole point. Users running a
/// system-wide theming setup (pywal, matugen, a terminal profile) get a
/// netwatch that matches the rest of their desktop without maintaining a
/// separate palette.
///
/// This is close to `dark`, which has always used ANSI named colors for
/// most slots. The differences are the ones that matter for theme
/// matching: `text_primary` is `Reset` (the terminal's exact configured
/// foreground rather than its white slot), and the two selection
/// backgrounds drop their fixed RGB for `Indexed(8)`.
///
/// One deliberate compromise: `selection_bg` / `highlight_bg` use
/// `Indexed(8)` (bright black), the only slot conventionally rendered as
/// a neutral mid-grey in both light and dark themes. A terminal theme
/// that maps slot 8 very close to its background will show a faint
/// selection bar; that is a property of the user's theme, and the
/// alternative — a saturated color slot — is worse everywhere else.
///
/// Effects that synthesize colors are switched off under this theme rather
/// than allowed to emit 24-bit values it exists to avoid — see
/// `defers_to_terminal`. That covers the graph fade, the chart dot-grid,
/// and the insights card tints. Fade in particular interpolates in RGB and
/// is applied across most of a frame, so leaving it on would have defeated
/// the theme entirely (measured at 623 escapes per frame in syswatch, which
/// shares this fade design).
pub fn terminal() -> Theme {
    Theme {
        name: "terminal",
        brand: Color::Cyan,
        active_tab: Color::Cyan,
        inactive_tab: Color::DarkGray,
        border: Color::DarkGray,
        separator: Color::DarkGray,
        // Reset = the terminal's configured foreground, exactly.
        text_primary: Color::Reset,
        text_secondary: Color::Gray,
        text_muted: Color::DarkGray,
        text_inverse: Color::Black,
        status_good: Color::Green,
        status_warn: Color::Yellow,
        status_error: Color::Red,
        status_info: Color::Cyan,
        // Light blue for the reason `dark` gives. Magenta reads on both light
        // and dark palettes as it is, and keeps its bright step for peaks.
        rx_rate: Color::LightBlue,
        tx_rate: Color::Magenta,
        key_hint: Color::Cyan,
        selection_bg: Color::Indexed(8),
        highlight_bg: Color::Indexed(8),
        // The reason this theme exists: never paint over the terminal.
        bg: Color::Reset,
    }
}

pub fn dark() -> Theme {
    Theme {
        name: "dark",
        brand: Color::Cyan,
        active_tab: Color::Cyan,
        inactive_tab: Color::DarkGray,
        border: Color::DarkGray,
        separator: Color::DarkGray,
        text_primary: Color::White,
        text_secondary: Color::Gray,
        text_muted: Color::DarkGray,
        text_inverse: Color::Black,
        status_good: Color::Green,
        status_warn: Color::Yellow,
        status_error: Color::Red,
        status_info: Color::Cyan,
        // The light variants: ANSI blue is the darkest slot in most dark
        // palettes (#0000ee in xterm's), and a series drawn in it was the one
        // a reader could not read.
        rx_rate: Color::LightBlue,
        tx_rate: Color::LightMagenta,
        key_hint: Color::Cyan,
        selection_bg: Color::Rgb(40, 40, 60),
        highlight_bg: Color::Rgb(60, 60, 80),
        bg: Color::Reset,
    }
}

/// "Minimal" styling — defers to the terminal's palette for everything
/// For Terminal.app's "Ocean" profile (bg #224FBC).
/// Colors are taken from Apple's Terminal.app default ANSI palette (Ocean
/// inherits it — the profile plist only overrides bg, text, and selection).
/// Bright variants are preferred for legibility on the deep blue bg.
/// Blue/magenta ANSI slots are avoided since they clash with the bg.
pub fn ocean() -> Theme {
    // Apple Terminal.app default ANSI palette
    let white = Color::Rgb(0xCB, 0xCC, 0xCD);
    let bright_white = Color::Rgb(0xFF, 0xFF, 0xFF); // Ocean's TextColor
    let bright_red = Color::Rgb(0xFC, 0x39, 0x1F);
    let bright_green = Color::Rgb(0x31, 0xE7, 0x22);
    let bright_yellow = Color::Rgb(0xEA, 0xEC, 0x23);
    // Not in the profile's palette, which has no blue or violet that reads
    // on its own blue background.
    let pale_blue = Color::Rgb(0xB4, 0xD8, 0xFF);
    let pale_violet = Color::Rgb(0xF2, 0xB8, 0xFF);
    let bright_cyan = Color::Rgb(0x14, 0xF0, 0xF0);
    // bright_black (#818383) on the Ocean bg (#224FBC) is below WCAG AA;
    // use a lighter neutral for muted text and chrome (borders, separators)
    // so group-box outlines stay legible.
    let muted_readable = Color::Rgb(0xB5, 0xB6, 0xB7);

    Theme {
        name: "ocean",
        brand: bright_cyan,
        active_tab: bright_white,
        inactive_tab: white,
        border: muted_readable,
        separator: muted_readable,
        text_primary: bright_white,
        text_secondary: white,
        text_muted: muted_readable,
        text_inverse: Color::Rgb(0, 0, 0),
        status_good: bright_green,
        status_warn: bright_yellow,
        status_error: bright_red,
        status_info: bright_cyan,
        rx_rate: pale_blue,
        tx_rate: pale_violet,
        key_hint: bright_cyan,
        selection_bg: Color::Rgb(0x21, 0x6D, 0xFF), // Ocean's SelectionColor
        highlight_bg: Color::Rgb(0x3A, 0x6B, 0xE8),
        bg: Color::Reset,
    }
}

pub fn solarized() -> Theme {
    // Solarized Dark palette
    let base03 = Color::Rgb(0, 43, 54);
    let base01 = Color::Rgb(88, 110, 117);
    // base01 is Solarized's "optional emphasised content" shade against a
    // *light* background; on base03 it is 2.8:1, so muted text uses a tone
    // between base01 and base0 (4.6:1 on base03).
    let muted_readable = Color::Rgb(0x7d, 0x92, 0x96);
    let _base00 = Color::Rgb(101, 123, 131);
    let base0 = Color::Rgb(131, 148, 150);
    let base1 = Color::Rgb(147, 161, 161);
    let _base2 = Color::Rgb(238, 232, 213);
    let yellow = Color::Rgb(181, 137, 0);
    let red = Color::Rgb(220, 50, 47);
    let green = Color::Rgb(133, 153, 0);
    let cyan = Color::Rgb(42, 161, 152);
    let blue = Color::Rgb(38, 139, 210);
    let violet = Color::Rgb(108, 113, 196);
    // Violet lifted to read as text, and to stay visible on `highlight_bg`.
    let violet_readable = Color::Rgb(0xa8, 0xab, 0xe6);

    Theme {
        name: "solarized",
        brand: cyan,
        active_tab: cyan,
        inactive_tab: base01,
        border: base01,
        separator: base01,
        text_primary: base0,
        text_secondary: base1,
        text_muted: muted_readable,
        text_inverse: base03,
        status_good: green,
        status_warn: yellow,
        status_error: red,
        status_info: cyan,
        rx_rate: blue,
        tx_rate: violet_readable,
        key_hint: cyan,
        selection_bg: Color::Rgb(7, 54, 66),
        highlight_bg: violet,
        bg: Color::Reset,
    }
}

pub fn dracula() -> Theme {
    let bg = Color::Rgb(40, 42, 54);
    let fg = Color::Rgb(248, 248, 242);
    let comment = Color::Rgb(98, 114, 164);
    // Dracula's comment colour is 3.0:1 on its own background — fine for a
    // comment in an editor, not for the labels and units this theme puts it
    // on. Lightened to 4.5:1 while staying recognisably Dracula.
    let comment_readable = Color::Rgb(0x8b, 0x98, 0xbd);
    let cyan = Color::Rgb(139, 233, 253);
    let green = Color::Rgb(80, 250, 123);
    let pink = Color::Rgb(255, 121, 198);
    let purple = Color::Rgb(189, 147, 249);
    let red = Color::Rgb(255, 85, 85);
    let yellow = Color::Rgb(241, 250, 140);

    Theme {
        name: "dracula",
        brand: purple,
        active_tab: purple,
        inactive_tab: comment,
        border: comment,
        separator: comment,
        text_primary: fg,
        text_secondary: Color::Rgb(200, 200, 210),
        text_muted: comment_readable,
        text_inverse: bg,
        status_good: green,
        status_warn: yellow,
        status_error: red,
        status_info: cyan,
        rx_rate: cyan,
        tx_rate: pink,
        key_hint: purple,
        selection_bg: Color::Rgb(68, 71, 90),
        highlight_bg: Color::Rgb(98, 114, 164),
        bg: Color::Reset,
    }
}

pub fn nord() -> Theme {
    // Nord palette
    let polar0 = Color::Rgb(46, 52, 64);
    let snow0 = Color::Rgb(216, 222, 233);
    let snow1 = Color::Rgb(229, 233, 240);
    let frost1 = Color::Rgb(136, 192, 208);
    let frost2 = Color::Rgb(129, 161, 193);
    let frost3 = Color::Rgb(94, 129, 172);
    let aurora_red = Color::Rgb(191, 97, 106);
    let aurora_yellow = Color::Rgb(235, 203, 139);
    let aurora_purple = Color::Rgb(180, 142, 173);
    let aurora_green = Color::Rgb(163, 190, 140);

    Theme {
        name: "nord",
        brand: frost1,
        active_tab: frost1,
        inactive_tab: frost3,
        border: Color::Rgb(67, 76, 94),
        separator: Color::Rgb(67, 76, 94),
        text_primary: snow0,
        text_secondary: snow1,
        // Nord's own nord3 (#4C566A) is a *background* shade: as text it is
        // 1.7:1 on Nord's polar night and 2.3:1 on a darker terminal, which
        // is below the threshold for any text at any size. Muted text here
        // sits between nord3 and nord4 instead — 4.9:1 on Nord's own
        // background, 6.7:1 on a darker one.
        text_muted: Color::Rgb(0x98, 0xa3, 0xb8),
        text_inverse: polar0,
        status_good: aurora_green,
        status_warn: aurora_yellow,
        status_error: aurora_red,
        status_info: frost1,
        rx_rate: frost2,
        tx_rate: aurora_purple,
        key_hint: frost1,
        selection_bg: Color::Rgb(59, 66, 82),
        highlight_bg: Color::Rgb(76, 86, 106),
        bg: Color::Reset,
    }
}

/// Deep-blue painted-panel variant of the ocean look (Apple Terminal.app's
/// Ocean ANSI palette over a `#224FBC` panel fill). Distinct from the
/// existing `ocean` theme, which leaves the panel transparent so the
/// terminal's own background shows through — `sky` is what people want
/// when they're running netwatch in a terminal whose own background
/// isn't already a deep blue.
pub fn sky() -> Theme {
    // Same ANSI palette as the existing `ocean` theme (Apple Terminal.app
    // defaults; bright variants for legibility against the deep-blue bg).
    let white = Color::Rgb(0xCB, 0xCC, 0xCD);
    let bright_white = Color::Rgb(0xFF, 0xFF, 0xFF);
    // Saturated red on this deep blue is 2.0:1 — the severity word, which is
    // the one thing on screen that must never be missed, was the least
    // legible text in the theme. Lightened to 3.9:1, still unmistakably red.
    let bright_red = Color::Rgb(0xFF, 0xA9, 0x9C);
    let bright_green = Color::Rgb(0x31, 0xE7, 0x22);
    let bright_yellow = Color::Rgb(0xEA, 0xEC, 0x23);
    // Not in the profile's palette, which has no blue or violet that reads
    // on its own blue background.
    let pale_blue = Color::Rgb(0xB4, 0xD8, 0xFF);
    let pale_violet = Color::Rgb(0xF2, 0xB8, 0xFF);
    let bright_cyan = Color::Rgb(0x14, 0xF0, 0xF0);
    // bright_black on the deep-blue bg fails WCAG AA; lighter neutral
    // keeps borders, separators, and muted text legible.
    let muted_readable = Color::Rgb(0xD2, 0xD3, 0xD4);

    Theme {
        name: "sky",
        brand: bright_cyan,
        active_tab: bright_white,
        inactive_tab: white,
        border: muted_readable,
        separator: muted_readable,
        text_primary: bright_white,
        text_secondary: white,
        text_muted: muted_readable,
        text_inverse: Color::Rgb(0, 0, 0),
        status_good: bright_green,
        status_warn: bright_yellow,
        status_error: bright_red,
        status_info: bright_cyan,
        rx_rate: pale_blue,
        tx_rate: pale_violet,
        key_hint: bright_cyan,
        selection_bg: Color::Rgb(0x21, 0x6D, 0xFF),
        highlight_bg: Color::Rgb(0x3A, 0x6B, 0xE8),
        // Apple Terminal.app's Ocean profile background — the whole
        // point of this theme over plain `ocean`.
        bg: Color::Rgb(0x22, 0x4F, 0xBC),
    }
}

/// Off-white painted-panel variant of the light look. Higher contrast
/// budget than the existing `light` theme — `text_muted` and
/// `inactive_tab` pass WCAG AA against the `#f5f5f2` panel fill where
/// the original light theme's `#8c8c8c` greys did not. Use when running
/// netwatch in a terminal whose own background isn't already off-white.
pub fn paper() -> Theme {
    // Contrast budget against the panel bg (#f5f5f2). Text grays were
    // compressed into the AAA range — column headers and menu-helper
    // body text use `text_muted`, and 5.7:1 still reads pale on white;
    // bumped so every text tier is clearly dark text on a light bg.
    //   text_primary   #0d0d0d  ≈ 17.8:1  AAA  (was #1e1e1e ≈ 14.5:1)
    //   text_secondary #303030  ≈ 11.7:1  AAA  (was #404040 ≈ 9.3:1)
    //   text_muted     #4a4a4a  ≈ 7.6:1   AAA  (was #5a5a5a ≈ 5.7:1)
    //   inactive_tab   #4a4a52  ≈ 7.4:1   AAA  (was #5a5a64 ≈ 5.6:1)
    //   border         #a0a0a0  ≈ 2.5:1   chrome-only, intentionally faint
    //
    // Data colors were originally inherited from the existing `light`
    // theme (designed for whichever bg the terminal supplied) and were
    // measurably too pale against our committed off-white. Adjusted:
    //   status_good / rx_rate  #006428  ≈ 7.0:1  AAA (was #007832 ≈ 5.3:1)
    //   status_warn            #785000  ≈ 6.3:1  AAA (was #aa6e00 ≈ 3.9:1)
    //   key_hint               #0064a0  ≈ 5.7:1  AA
    //   active_tab             #0064a0  ≈ 5.7:1  AA
    Theme {
        name: "paper",
        brand: Color::Rgb(0, 100, 160),
        active_tab: Color::Rgb(0, 100, 160),
        inactive_tab: Color::Rgb(0x4a, 0x4a, 0x52),
        border: Color::Rgb(160, 160, 160),
        separator: Color::Rgb(160, 160, 160),
        text_primary: Color::Rgb(0x0d, 0x0d, 0x0d),
        text_secondary: Color::Rgb(0x30, 0x30, 0x30),
        text_muted: Color::Rgb(0x4a, 0x4a, 0x4a),
        text_inverse: Color::Rgb(255, 255, 255),
        status_good: Color::Rgb(0x00, 0x64, 0x28),
        status_warn: Color::Rgb(0x78, 0x50, 0x00),
        status_error: Color::Rgb(180, 30, 30),
        status_info: Color::Rgb(0, 100, 160),
        rx_rate: Color::Rgb(0x2a, 0x3f, 0xc0),
        tx_rate: Color::Rgb(0x8a, 0x2a, 0x9a),
        key_hint: Color::Rgb(0, 100, 160),
        selection_bg: Color::Rgb(220, 230, 240),
        highlight_bg: Color::Rgb(200, 215, 230),
        bg: Color::Rgb(0xF5, 0xF5, 0xF2),
    }
}

#[cfg(test)]
mod contrast {
    use super::*;

    /// WCAG relative luminance.
    fn luminance(c: Color) -> Option<f64> {
        let Color::Rgb(r, g, b) = c else { return None };
        let f = |v: u8| {
            let v = v as f64 / 255.0;
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        Some(0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b))
    }

    fn ratio(fg: Color, bg: Color) -> Option<f64> {
        let (a, b) = (luminance(fg)?, luminance(bg)?);
        let (hi, lo) = if a > b { (a, b) } else { (b, a) };
        Some((hi + 0.05) / (lo + 0.05))
    }

    /// Reference dark terminal background.
    ///
    /// Themes that do not paint their own background inherit the terminal's,
    /// which netwatch cannot know. This is the darkest common case, and a
    /// tone that reads on it reads on the lighter ones too.
    const DARK_REFERENCE: Color = Color::Rgb(0x1a, 0x1b, 0x26);

    #[test]
    fn muted_text_stays_readable_on_a_dark_background() {
        // Several palettes' "comment" or "polar night" shades are background
        // tones in their own documentation: Nord's nord3 renders at 1.7:1 on
        // Nord's own background. netwatch puts units, baselines and key hints
        // in this slot, so it has to be text, not chrome.
        for theme in THEME_NAMES.iter().map(|n| by_name(n)) {
            let bg = match theme.bg {
                Color::Rgb(..) => theme.bg,
                _ => DARK_REFERENCE,
            };
            // Paper is a light theme; its own background is the reference.
            let bg = if theme.name == "paper" { theme.bg } else { bg };
            let Some(r) = ratio(theme.text_muted, bg) else {
                continue; // ANSI slots resolve through the terminal's palette
            };
            assert!(
                r >= 4.5,
                "{}: muted text is {r:.2}:1, below the 4.5:1 needed for body text",
                theme.name
            );
        }
    }

    #[test]
    fn severity_colours_stay_distinguishable_on_a_dark_background() {
        // Severity words are bold and short, so 3:1 is the bar they have to
        // clear rather than 4.5:1.
        for theme in THEME_NAMES.iter().map(|n| by_name(n)) {
            if theme.name == "paper" {
                continue;
            }
            let bg = match theme.bg {
                Color::Rgb(..) => theme.bg,
                _ => DARK_REFERENCE,
            };
            for (role, c) in [
                ("status_error", theme.status_error),
                ("status_warn", theme.status_warn),
                ("status_good", theme.status_good),
            ] {
                let Some(r) = ratio(c, bg) else { continue };
                assert!(r >= 3.0, "{}: {role} is {r:.2}:1, below 3:1", theme.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_themes_load() {
        for name in THEME_NAMES {
            let theme = by_name(name);
            assert_eq!(theme.name, *name);
        }
    }

    #[test]
    fn unknown_theme_falls_back_to_dark() {
        let theme = by_name("nonexistent");
        assert_eq!(theme.name, "dark");
    }

    #[test]
    fn dark_is_default() {
        let theme = dark();
        assert_eq!(theme.name, "dark");
        assert_eq!(theme.brand, Color::Cyan);
    }

    #[test]
    fn theme_names_count() {
        assert_eq!(THEME_NAMES.len(), 8);
    }

    #[test]
    fn sky_and_paper_paint_a_background() {
        // The whole point of the painted-panel variants. If someone
        // accidentally drops the `bg` to Color::Reset they fall back to
        // the existing transparent ocean/light look — silently.
        assert_eq!(sky().bg, Color::Rgb(0x22, 0x4F, 0xBC));
        assert_eq!(paper().bg, Color::Rgb(0xF5, 0xF5, 0xF2));
    }

    #[test]
    fn transparent_themes_leave_bg_reset() {
        // Existing six keep terminal-default bg so users who picked
        // their terminal palette deliberately don't have it stomped.
        for name in ["dark", "terminal", "ocean", "solarized", "dracula", "nord"] {
            assert_eq!(
                by_name(name).bg,
                Color::Reset,
                "{name} should be transparent"
            );
        }
    }

    #[test]
    fn terminal_theme_pins_no_rgb() {
        // The entire contract of this theme is that every slot resolves
        // through the terminal's own palette. Debug-formatting the whole
        // struct checks every field at once, so a slot added later can't
        // quietly acquire a fixed color without failing here.
        let rendered = format!("{:?}", terminal());
        assert!(
            !rendered.contains("Rgb"),
            "terminal theme must not pin RGB values: {rendered}"
        );
    }

    #[test]
    fn terminal_theme_accepts_common_aliases() {
        for alias in ["terminal", "system", "ansi", "TERMINAL", "System"] {
            assert_eq!(by_name(alias).name, "terminal", "alias {alias} failed");
        }
    }

    #[test]
    fn by_name_case_insensitive() {
        assert_eq!(by_name("DARK").name, "dark");
        // Backwards-compat aliases: configs that still say "light"
        // (pre-v0.15.10) or "minimal" (v0.15.10 only) resolve to
        // `paper` rather than silently dropping to the `dark` fallback.
        assert_eq!(by_name("light").name, "paper");
        assert_eq!(by_name("Light").name, "paper");
        assert_eq!(by_name("minimal").name, "paper");
        assert_eq!(by_name("Minimal").name, "paper");
        assert_eq!(by_name("DRACULA").name, "dracula");
    }
}

#[cfg(test)]
mod roles {
    use super::*;

    /// DESIGN-0.30 §3: status, series and chrome are three vocabularies and
    /// nothing borrows across them. Every built-in theme once drew rx in the
    /// green that means healthy, and most drew keys in the amber that means
    /// warning, so neither colour could be trusted at a glance.
    #[test]
    fn no_colour_carries_two_meanings() {
        for name in THEME_NAMES {
            let t = by_name(name);
            for (what, c) in [
                ("rx_rate", t.rx_rate),
                ("tx_rate", t.tx_rate),
                ("key_hint", t.key_hint),
                ("active_tab", t.active_tab),
            ] {
                for (status, s) in [
                    ("status_good", t.status_good),
                    ("status_warn", t.status_warn),
                    ("status_error", t.status_error),
                ] {
                    assert_ne!(c, s, "{name}: {what} is also {status}");
                }
            }
            assert_ne!(t.rx_rate, t.tx_rate, "{name}: rx and tx match");
            assert_ne!(t.rx_rate, t.key_hint, "{name}: rx looks like a key");
            assert_ne!(t.tx_rate, t.key_hint, "{name}: tx looks like a key");
        }
    }
}
