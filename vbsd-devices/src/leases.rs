//! Reader for Kea's DHCPv4 lease file (the memfile CSV).

use crate::net::Mac;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// One active lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub hostname: Option<String>,
    /// Seconds since the epoch when the lease runs out.
    pub expires: u64,
    pub subnet_id: u32,
}

/// The active leases in a Kea lease CSV, at time `now` (seconds since the epoch). Kea appends a
/// new row whenever a lease changes, so the newest row for an address wins; only rows in state 0
/// (default) that have not expired are active. Lines that cannot be read are skipped. Kea writes a
/// comma inside a field as `&#x2c;`.
#[must_use]
pub fn parse_leases(csv: &str, now: u64) -> Vec<Lease> {
    let mut newest: BTreeMap<Ipv4Addr, (Lease, u8)> = BTreeMap::new();
    for line in csv.lines().skip(1) {
        if let Some((lease, state)) = row(line) {
            newest.insert(lease.ip, (lease, state));
        }
    }
    newest.into_values().filter(|(l, state)| *state == 0 && l.expires > now).map(|(l, _)| l).collect()
}

fn row(line: &str) -> Option<(Lease, u8)> {
    let f: Vec<&str> = line.split(',').collect();
    let ip = f.first()?.parse().ok()?;
    let mac = f.get(1)?.parse().ok()?;
    let expires = f.get(4)?.parse().ok()?;
    let subnet_id = f.get(5)?.parse().ok()?;
    let hostname = Some(f.get(8)?.replace("&#x2c;", ",").replace("&#x2c", ",")).filter(|h| !h.is_empty());
    let state = f.get(9)?.parse().ok()?;
    Some((Lease { ip, mac, hostname, expires, subnet_id }, state))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n";

    fn row(ip: &str, mac: &str, expire: u64, host: &str, state: u8) -> String {
        format!("{ip},{mac},,600,{expire},1,0,0,{host},{state},,0\n")
    }

    #[test]
    fn leases_newest_row_wins_and_expired_are_dropped() {
        let csv = format!(
            "{HEADER}{}{}{}{}",
            row("192.0.2.101", "aa:bb:cc:00:00:01", 5_000, "old-name", 0),
            row("192.0.2.102", "aa:bb:cc:00:00:02", 900, "expired", 0),
            row("192.0.2.101", "aa:bb:cc:00:00:01", 6_000, "laptop", 0),
            row("192.0.2.103", "aa:bb:cc:00:00:03", 7_000, "", 0),
        );
        let leases = parse_leases(&csv, 1_000);
        assert_eq!(leases.len(), 2, "{leases:?}");
        let laptop = leases.iter().find(|l| l.ip.to_string() == "192.0.2.101").unwrap();
        assert_eq!((laptop.expires, laptop.hostname.as_deref(), laptop.subnet_id), (6_000, Some("laptop"), 1));
        let blank = leases.iter().find(|l| l.ip.to_string() == "192.0.2.103").unwrap();
        assert_eq!(blank.hostname, None, "an empty hostname is None");
    }

    #[test]
    fn declined_and_reclaimed_states_are_ignored() {
        let csv = format!(
            "{HEADER}{}{}{}",
            row("192.0.2.110", "aa:bb:cc:00:00:01", 9_000, "x", 1),
            row("192.0.2.111", "aa:bb:cc:00:00:02", 9_000, "y", 2),
            row("192.0.2.112", "aa:bb:cc:00:00:03", 9_000, "z", 0),
        );
        let leases = parse_leases(&csv, 1_000);
        assert_eq!(leases.iter().map(|l| l.ip.to_string()).collect::<Vec<_>>(), vec!["192.0.2.112"]);
    }

    #[test]
    fn a_later_declined_row_cancels_an_earlier_good_one() {
        let csv = format!(
            "{HEADER}{}{}",
            row("192.0.2.120", "aa:bb:cc:00:00:01", 9_000, "a", 0),
            row("192.0.2.120", "aa:bb:cc:00:00:01", 9_000, "a", 1),
        );
        assert!(parse_leases(&csv, 1_000).is_empty());
    }

    #[test]
    fn kea_escapes_a_comma_in_a_field_and_it_stays_one_field() {
        let csv = format!("{HEADER}{}", row("192.0.2.130", "aa:bb:cc:00:00:01", 9_000, "a&#x2c;b", 0));
        let leases = parse_leases(&csv, 1_000);
        assert_eq!(leases[0].hostname.as_deref(), Some("a,b"));
    }

    #[test]
    fn the_comma_escape_without_a_semicolon_is_read_too() {
        let csv = format!("{HEADER}{}", row("192.0.2.131", "aa:bb:cc:00:00:01", 9_000, "a&#x2cb", 0));
        assert_eq!(parse_leases(&csv, 1_000)[0].hostname.as_deref(), Some("a,b"));
    }

    #[test]
    fn garbage_and_short_lines_are_ignored_not_fatal() {
        let csv = format!(
            "{HEADER}nonsense\n,,,\n{}192.0.2.1,not-a-mac,,600,9000,1,0,0,h,0,,0\n{}",
            row("999.0.2.1", "aa:bb:cc:00:00:01", 9_000, "h", 0),
            row("192.0.2.140", "aa:bb:cc:00:00:04", 9_000, "ok", 0),
        );
        let leases = parse_leases(&csv, 1_000);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip.to_string(), "192.0.2.140");
    }

    #[test]
    fn a_lease_without_a_mac_is_skipped() {
        let csv = format!("{HEADER}192.0.2.150,,01:02:03,600,9000,1,0,0,h,0,,0\n");
        assert!(parse_leases(&csv, 1_000).is_empty());
    }
}
