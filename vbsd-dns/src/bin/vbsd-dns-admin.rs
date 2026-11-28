//! The root helper: the only part of vbsd-dns that changes files the resolver reads.

use vbsd_dns::admin::{run, AdminError};
use vbsd_dns::change::Paths;
use vbsd_dns::runner::SystemRunner;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths = Paths::freebsd_default();
    let mut out = std::io::stdout().lock();
    match run(&args, &mut std::io::stdin().lock(), &mut out, &paths, &SystemRunner) {
        Ok(()) => {}
        Err(AdminError::Usage(message)) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
        Err(AdminError::Failed(message)) => {
            eprintln!("vbsd-dns-admin: {message}");
            std::process::exit(1);
        }
    }
}
