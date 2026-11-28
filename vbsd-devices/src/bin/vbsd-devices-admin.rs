//! The root helper: the only part of vbsd-devices that changes files the owner's daemons read.

use vbsd_devices::admin::{run, AdminError};
use vbsd_devices::change::{KeaPaths, SystemRunner};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths = KeaPaths::freebsd_default();
    let mut out = std::io::stdout().lock();
    match run(&args, &mut std::io::stdin().lock(), &mut out, &paths, &SystemRunner) {
        Ok(()) => {}
        Err(AdminError::Usage(message)) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
        Err(AdminError::Failed(message)) => {
            eprintln!("vbsd-devices-admin: {message}");
            std::process::exit(1);
        }
    }
}
