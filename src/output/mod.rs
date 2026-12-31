pub(crate) mod check;
pub(crate) mod color;
mod json;
pub(crate) mod trace;

pub(crate) use json::print_json;

#[derive(Clone, Copy)]
pub(crate) enum Format {
    Json,
    Text { use_color: bool, verbose: bool },
}

fn heading(title: &str, color: bool, width: usize) -> String {
    let bar = "─".repeat(width.saturating_sub(title.chars().count() + 3));
    let line = if bar.is_empty() {
        format!("  {title}")
    } else {
        format!("  {title} {bar}")
    };
    if color {
        format!("{}{line}{}", color::BOLD_CYAN, color::RESET)
    } else {
        line
    }
}

fn summary_line(fields: &[&str], width: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for field in fields.iter().filter(|f| !f.is_empty()) {
        let len = color::strip_ansi(field).chars().count();
        if used > 0 && used + 3 + len > width {
            out.push('\n');
            used = 0;
        }
        let separator = if used == 0 { "  " } else { " · " };
        out.push_str(separator);
        out.push_str(field);
        used += separator.chars().count() + len;
    }
    out.push('\n');
    out
}

fn width() -> usize {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: size points to writable storage for a winsize.
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0
        && size.ws_col > 0
    {
        usize::from(size.ws_col).min(68)
    } else {
        68
    }
}
