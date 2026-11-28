//! The root helper: the only part of vbsd-vpn that changes tunnel settings.

use vbsd_vpn::admin::{run, AdminError};
use vbsd_vpn::change::Paths;
use vbsd_vpn::runner::SystemRunner;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let paths = Paths::freebsd_default();
    let clock = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let sleep = |secs: u64| std::thread::sleep(std::time::Duration::from_secs(secs));
    let pause = || std::thread::sleep(std::time::Duration::from_millis(100));
    let mut out = std::io::stdout().lock();
    match run(&args, &mut std::io::stdin().lock(), &mut out, &paths, &SystemRunner, &clock, &sleep, &pause) {
        Ok(()) => {}
        Err(AdminError::Usage(message)) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
        Err(AdminError::Failed(message)) => {
            eprintln!("vbsd-vpn-admin: {message}");
            std::process::exit(1);
        }
    }
}
