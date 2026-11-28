//! The root helper: the only part of vbsd-dhcp that changes files Kea reads.

use vbsd_dhcp::admin::{run, AdminError};
use vbsd_dhcp::change::{KeaPaths, SystemRunner};

fn main() {
    // Kea looks up a relative include in its working directory, and `service` starts it from `/`: the
    // check must run from there too, so it says what the real start will say.
    let _ = std::env::set_current_dir("/");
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
            eprintln!("vbsd-dhcp-admin: {message}");
            std::process::exit(1);
        }
    }
}
