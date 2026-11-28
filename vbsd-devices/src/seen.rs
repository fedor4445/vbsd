//! A small memory of when each device was last seen on the network. It records sightings only;
//! it is not a database of devices (Kea and the names backend stay the truth).

use crate::net::Mac;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// MAC address to the time (seconds since the epoch) it was last seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    at: BTreeMap<Mac, u64>,
}

impl Seen {
    /// Read the store. A missing or damaged file gives an empty store, and entries that make no
    /// sense are skipped: losing a sighting is harmless, refusing to start is not.
    #[must_use]
    pub fn load(path: &Path) -> Seen {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Seen::default();
        };
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Seen::default();
        };
        let at = map.iter().filter_map(|(k, v)| Some((k.parse::<Mac>().ok()?, v.as_u64()?))).collect();
        Seen { at }
    }

    /// Note that these devices were seen at `now`. An older time never replaces a newer one.
    pub fn record(&mut self, macs: &[Mac], now: u64) {
        for mac in macs {
            let slot = self.at.entry(*mac).or_insert(0);
            *slot = (*slot).max(now);
        }
    }

    #[must_use]
    pub fn last(&self, mac: &Mac) -> Option<u64> {
        self.at.get(mac).copied()
    }

    /// Write the store atomically with mode 0600 (a temp file in the same folder, then a rename).
    ///
    /// # Errors
    /// Any I/O error from creating the folder or writing the file.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text: BTreeMap<String, u64> = self.at.iter().map(|(m, t)| (m.to_string(), *t)).collect();
        let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
        tmp_name.push(".tmp");
        let tmp = path.with_file_name(tmp_name);
        let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        file.write_all(serde_json::to_string_pretty(&text).map_err(std::io::Error::other)?.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vbsd-devices-seen-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mac(n: u8) -> Mac {
        format!("aa:bb:cc:00:00:{n:02x}").parse().unwrap()
    }

    #[test]
    fn record_and_last_round_trip_through_a_file() {
        let d = dir("roundtrip");
        let file = d.join("seen.json");
        let mut s = Seen::load(&file);
        assert_eq!(s.last(&mac(1)), None, "a missing file is an empty store");
        s.record(&[mac(1), mac(2)], 1_000);
        s.record(&[mac(1)], 2_000);
        s.save(&file).unwrap();
        let again = Seen::load(&file);
        assert_eq!((again.last(&mac(1)), again.last(&mac(2)), again.last(&mac(3))), (Some(2_000), Some(1_000), None));
    }

    #[test]
    fn an_older_sighting_never_replaces_a_newer_one() {
        let mut s = Seen::default();
        s.record(&[mac(1)], 2_000);
        s.record(&[mac(1)], 1_000);
        assert_eq!(s.last(&mac(1)), Some(2_000));
    }

    #[test]
    fn seen_store_survives_a_corrupt_file() {
        let d = dir("corrupt");
        let file = d.join("seen.json");
        std::fs::write(&file, "{ this is not json").unwrap();
        let s = Seen::load(&file);
        assert_eq!(s.last(&mac(1)), None);
        let file2 = d.join("seen2.json");
        std::fs::write(&file2, r#"{"aa:bb:cc:00:00:01": 5, "not a mac": 7, "aa:bb:cc:00:00:02": "x"}"#).unwrap();
        let s = Seen::load(&file2);
        assert_eq!((s.last(&mac(1)), s.last(&mac(2))), (Some(5), None), "bad entries are skipped, good ones kept");
    }

    #[test]
    fn seen_save_is_0600_and_atomic() {
        let d = dir("save");
        let file = d.join("seen.json");
        let mut s = Seen::default();
        s.record(&[mac(1)], 10);
        s.save(&file).unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let left: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        assert_eq!(left, vec!["seen.json".to_string()], "no temp file may be left behind");
    }

    #[test]
    fn save_creates_the_folder_when_needed() {
        let d = dir("mkdir");
        let file = d.join("a/b/seen.json");
        Seen::default().save(&file).unwrap();
        assert!(file.exists());
    }
}
