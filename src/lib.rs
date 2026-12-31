pub mod cli;
mod elf;
mod output;
mod seccomp;
mod tracer;

pub use output::color::strip_ansi;
