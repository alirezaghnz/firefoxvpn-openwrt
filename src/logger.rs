use log::{Level, LevelFilter, Log, Metadata, Record};
use std::io::{self, IsTerminal, Write};

struct AppLogger;

static LOGGER: AppLogger = AppLogger;

impl Log for AppLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }

        let (level, color) = match record.level() {
            Level::Error => ("ERROR", "\x1b[31m"),
            Level::Warn => ("WARN ", "\x1b[33m"),
            Level::Info => ("INFO ", "\x1b[32m"),
            Level::Debug => ("DEBUG", "\x1b[36m"),
            Level::Trace => ("TRACE", "\x1b[90m"),
        };

        // Keep warnings/errors on stderr while normal operational logs go to
        // stdout. On OpenWrt this lets procd/logd distinguish error output
        // from informational service output.

        if matches!(record.level(), Level::Error | Level::Warn) {
            let mut output = io::stderr().lock();
            write_record(
                &mut output,
                io::stderr().is_terminal(),
                color,
                level,
                record,
            );
        } else {
            let mut output = io::stdout().lock();
            write_record(
                &mut output,
                io::stdout().is_terminal(),
                color,
                level,
                record,
            );
        }
    }
    fn flush(&self) {
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
    }
}

fn write_record(
    output: &mut impl Write,
    colored: bool,
    color: &str,
    level: &str,
    record: &Record<'_>,
) {
    if colored {
        let _ = writeln!(
            output,
            "{color}[{level}]\x1b[0m [{}] {}",
            record.target(),
            record.args()
        );
    } else {
        let _ = writeln!(output, "[{level}] [{}] {}", record.target(), record.args());
    }

    let _ = output.flush();
}

pub fn init() {
    let level = match std::env::var("FIREFOXVPN_LOG")
        .unwrap_or_else(|_| "info".to_string())
        .to_lowercase()
        .as_str()
    {
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "info" => LevelFilter::Info,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        "off" => LevelFilter::Off,
        _ => LevelFilter::Info,
    };

    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(level);
    }
}
