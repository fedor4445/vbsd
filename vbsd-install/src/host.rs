//! What the engine asks of the machine it runs on. The real answers come from `main`; tests use
//! [`FakeHost`].

pub trait Host {
    fn is_freebsd(&self) -> bool;
    fn uid(&self) -> u32;
    /// The login name of the person running it.
    fn user(&self) -> String;
    /// `sudo` or `doas`, whichever is installed (`sudo` first).
    fn privilege_tool(&self) -> Option<&'static str>;
    fn home(&self) -> String;
    fn env(&self, name: &str) -> Option<String>;
    fn account_exists(&self, name: &str) -> bool;
    fn stdin_is_tty(&self) -> bool;
    fn has_program(&self, name: &str) -> bool;
    /// Physical memory in bytes, 0 when unknown.
    fn physmem(&self) -> u64;
}

#[cfg(test)]
pub use fake::FakeHost;

#[cfg(test)]
mod fake {
    use super::Host;
    use std::collections::BTreeMap;

    pub struct FakeHost {
        pub freebsd: bool,
        pub uid: u32,
        pub user: String,
        pub privilege: Option<&'static str>,
        pub home: String,
        pub env: BTreeMap<String, String>,
        pub accounts: Vec<String>,
        pub tty: bool,
        pub programs: Vec<String>,
        pub mem: u64,
    }

    impl Default for FakeHost {
        fn default() -> Self {
            FakeHost {
                freebsd: true,
                uid: 1001,
                user: "admin".into(),
                privilege: Some("sudo"),
                home: "/home/admin".into(),
                env: BTreeMap::new(),
                accounts: vec!["admin".into(), "root".into()],
                tty: false,
                programs: vec!["cargo".into(), "git".into()],
                mem: 8 << 30,
            }
        }
    }

    impl Host for FakeHost {
        fn is_freebsd(&self) -> bool {
            self.freebsd
        }
        fn uid(&self) -> u32 {
            self.uid
        }
        fn user(&self) -> String {
            self.user.clone()
        }
        fn privilege_tool(&self) -> Option<&'static str> {
            self.privilege
        }
        fn home(&self) -> String {
            self.home.clone()
        }
        fn env(&self, name: &str) -> Option<String> {
            self.env.get(name).cloned()
        }
        fn account_exists(&self, name: &str) -> bool {
            self.accounts.iter().any(|a| a == name)
        }
        fn stdin_is_tty(&self) -> bool {
            self.tty
        }
        fn has_program(&self, name: &str) -> bool {
            self.programs.iter().any(|p| p == name)
        }
        fn physmem(&self) -> u64 {
            self.mem
        }
    }
}
