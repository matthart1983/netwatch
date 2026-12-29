//! `C`: how to turn capture on, when opening it was refused.
//!
//! The commands used to sit in the header of the Dashboard and Packets, four
//! rows of red on the first screen of anyone who had not run them yet. The
//! header now has one line, and this panel has the commands.

use ratatui::{
    prelude::*,
    widgets::{Clear, Paragraph},
};

use crate::app::App;
use crate::ui::widgets;

/// The commands as one line to paste, when the fix is commands.
pub fn command(app: &App) -> Option<String> {
    let error = widgets::capture_failure(app)?;
    crate::platform::fix_commands(&error).map(|(_, commands)| commands.join(" "))
}

pub fn render(f: &mut Frame, app: &App, area: Rect) {
    let Some(error) = widgets::capture_failure(app) else {
        return;
    };
    let t = &app.theme;
    let width = area.width.saturating_sub(4).clamp(1, 110).min(area.width);
    // Two borders, and a blank row and the keys under the fix.
    let spare = area.height.saturating_sub(4);
    let mut lines = widgets::capture_failure_lines(t, &error, width.saturating_sub(3), spare);
    // The commands are to be read and pasted. Only the first row is a warning.
    for line in lines.iter_mut().skip(1) {
        for span in &mut line.spans {
            span.style = Style::default().fg(t.text_primary);
        }
    }
    let without = [
        "",
        " Without it there are no packets, and no rates or round trips per connection.",
        " Everything else works.",
    ];
    if usize::from(spare) >= lines.len() + without.len()
        && without
            .iter()
            .all(|row| crate::ui::text::width(row) + 2 <= usize::from(width))
    {
        lines.extend(
            without.map(|row| Line::from(Span::styled(row, Style::default().fg(t.text_secondary)))),
        );
    }
    lines.push(Line::default());
    let mut keys = vec![Span::raw(" ")];
    let mut hints = Vec::new();
    // Too narrow to draw them, the panel can still copy them.
    if command(app).is_some() {
        hints.push(widgets::hint("y", "copy"));
    }
    hints.push(widgets::hint("esc", "close"));
    keys.extend(widgets::hint_spans(t, &hints));
    lines.push(Line::from(keys));

    let height = (lines.len() as u16 + 2).min(area.height);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    f.render_widget(Clear, popup);
    widgets::paint_overlay_bg(f, t, popup);
    let inner = widgets::Panel::new("turn capture on").render(f, t, popup);
    f.render_widget(Paragraph::new(lines), inner);
}
