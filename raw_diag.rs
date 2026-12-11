use chrono::Local;
use std::fmt;

pub fn raw_diagf(args: fmt::Arguments<'_>) {
    let timestamp = Local::now().format("%H:%M:%S%.3f");
    let logger_timestamp = Local::now().format("%Y/%m/%d %H:%M:%S%.6f");
    eprintln!("{logger_timestamp} [RAW-DIAG {timestamp}] {args}");
}

#[macro_export]
macro_rules! raw_diagf {
    ($($arg:tt)*) => {
        $crate::raw_diag::raw_diagf(format_args!($($arg)*))
    };
}
