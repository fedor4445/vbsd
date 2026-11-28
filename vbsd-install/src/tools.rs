//! The tools of the family, in the order the installer lists them.

use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tool {
    /// The name without the `vbsd-` prefix.
    pub key: &'static str,
    /// What `--list` and the menu say.
    pub blurb: &'static str,
}

impl Tool {
    #[must_use]
    pub fn program(&self) -> String {
        format!("vbsd-{}", self.key)
    }
}

pub const TOOLS: [Tool; 7] = [
    Tool { key: "net", blurb: "network setup: interfaces, addresses, routes" },
    Tool { key: "fw", blurb: "firewall: NAT, port forwards, a basic pf policy" },
    Tool { key: "vpn", blurb: "WireGuard tunnels, and Tailscale" },
    Tool { key: "dhcp", blurb: "DHCP server: subnets, pools, gateway and DNS for clients" },
    Tool { key: "dns", blurb: "DNS resolver: who may ask, upstreams, local names, blocked domains" },
    Tool { key: "devices", blurb: "DHCP reservations and DNS names for the devices on your networks" },
    Tool { key: "ids", blurb: "Suricata alerts and rules" },
];

/// The tool with this name (the `vbsd-` prefix is optional).
#[must_use]
pub fn find(name: &str) -> Option<&'static Tool> {
    let key = name.strip_prefix("vbsd-").unwrap_or(name);
    TOOLS.iter().find(|t| t.key == key)
}

/// The numbered list `--list` and the menu print.
#[must_use]
pub fn list_text() -> String {
    let mut out = String::new();
    for (i, t) in TOOLS.iter().enumerate() {
        let _ = writeln!(out, "{:2})  {:<9}{:<14}{}", i + 1, t.key, t.program(), t.blurb);
    }
    out
}

pub const USAGE: &str = "usage: sh vbsd-install [options]
  --all               install every tool
  --apps LIST         comma separated: net,fw,vpn,dhcp,dns,devices,ids
  --account NAME      the unix account that will run the tools (default: you)
  --jail NAME         also set the tools up for this vnet jail (repeatable; not for ids)
  --from DIR          take the sources from DIR/vbsd-net, DIR/vbsd-fw, ... (a clone of the
                      repository) instead of fetching
  --ref REF           a tag or branch to fetch (default: the default branch)
  --uninstall         remove the chosen tools instead (needs the sources kept in the work folder)
  --ask               ask which tools even when options are given
  --dry-run           show what would run and stop
  --yes               do not ask for the final go-ahead
  --list              list the tools and exit
";
