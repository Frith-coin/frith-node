//! What a running node shows in its terminal: aligned start-up rows, a line per new block,
//! warnings as they come and go, and one status line kept at the bottom.
//!
//! Colour and the kept line need a terminal that understands escape codes. Elsewhere,
//! such as output sent to a file or an old Windows console, every line is plain text.
use std::io::{IsTerminal, Write};
use std::sync::{Mutex, OnceLock};

/// The wallet's colours, lightened where needed to read on dark terminals.
#[derive(Clone, Copy)]
pub enum Tone {
    Lichen,
    Quiet,
    Ochre,
    Brick,
}

/// The status line at the bottom, redrawn under each new line.
static FOOTER: Mutex<String> = Mutex::new(String::new());

/// Whether stdout is a terminal that takes colour and line redrawing.
pub fn live() -> bool {
    static LIVE: OnceLock<bool> = OnceLock::new();
    *LIVE.get_or_init(|| {
        let var = |v: &str| std::env::var_os(v).is_some();
        // Windows Terminal and editor terminals say so; the old console needs a mode switch
        // this program does not make, so it stays plain.
        let escapes = cfg!(not(windows)) || var("WT_SESSION") || var("TERM_PROGRAM") || var("TERM");
        std::io::stdout().is_terminal() && !var("NO_COLOR") && escapes
    })
}

pub fn paint(tone: Tone, s: &str) -> String {
    if !live() {
        return s.to_string();
    }
    let (r, g, b) = match tone {
        Tone::Lichen => (0xB9, 0xC2, 0x6A),
        Tone::Quiet => (0x8A, 0x97, 0x84),
        Tone::Ochre => (0xD6, 0x9E, 0x4C),
        Tone::Brick => (0xD8, 0x6A, 0x55),
    };
    format!("\x1b[38;2;{r};{g};{b}m{s}\x1b[0m")
}

pub fn strong(tone: Tone, s: &str) -> String {
    match live() {
        true => format!("\x1b[1m{}", paint(tone, s)),
        false => s.to_string(),
    }
}

/// Prints a line above the status line.
pub fn say(line: &str) {
    let footer = FOOTER.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = std::io::stdout().lock();
    let _ = match live() && !footer.is_empty() {
        true => write!(out, "\r\x1b[2K{line}\n{footer}"),
        false => writeln!(out, "{line}"),
    };
    let _ = out.flush();
}

/// A start-up row: a quiet label, then its value.
pub fn row(label: &str, value: &str) {
    say(&format!(
        "{} {value}",
        paint(Tone::Quiet, &format!("{label:<8}"))
    ));
}

/// Replaces the status line. Without a live terminal it is not kept; the caller prints
/// it as a line now and then instead.
pub fn footer(text: &str) {
    if !live() {
        return;
    }
    // One terminal row: a wrapped line could not be redrawn in place.
    let text: String = text.chars().take(78).collect();
    let mut footer = FOOTER.lock().unwrap_or_else(|e| e.into_inner());
    *footer = paint(Tone::Quiet, &text);
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "\r\x1b[2K{footer}");
    let _ = out.flush();
}

/// After a line was typed: removes it and the status line it was typed over.
pub fn typed() {
    if live() {
        let mut out = std::io::stdout().lock();
        let _ = write!(out, "\x1b[1A\r\x1b[2K");
        let _ = out.flush();
    }
}

/// "7m 02s", "1h 05m", "40s".
pub fn span(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m {:02}s", secs / 60, secs % 60),
        _ => format!("{}h {:02}m", secs / 3600, secs % 3600 / 60),
    }
}

pub fn lane_name(lane: u8) -> &'static str {
    match lane {
        0 => "RandomX",
        1 => "Argon2id",
        2 => "Autolykos",
        _ => "unknown lane",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_read_naturally() {
        assert_eq!(span(40), "40s");
        assert_eq!(span(422), "7m 02s");
        assert_eq!(span(3900), "1h 05m");
    }

    #[test]
    fn plain_without_a_terminal() {
        // Tests run with stdout captured, so nothing is coloured.
        assert_eq!(paint(Tone::Lichen, "block 7"), "block 7");
        assert_eq!(strong(Tone::Lichen, "Ready"), "Ready");
    }
}
