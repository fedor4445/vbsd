//! vbsd-fw: firewall and NAT setup for a plain FreeBSD router.

#![allow(clippy::doc_markdown, clippy::format_push_string)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

pub mod admin;
pub mod app;
pub mod change;
pub mod config;
pub mod edit;
#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod keyfuzz;
pub mod guard;
pub mod input;
pub mod live;
pub mod model;
pub mod ui;
pub mod wizard;
pub mod names;
pub mod packet;
pub mod ptest;
pub mod nics;
pub mod pffile;
pub mod rules;
pub mod status;
pub mod sudoers;
pub mod transport;

#[cfg(test)]
pub mod testutil;

/// The tool's name, in one place so a rename is mechanical.
pub const TOOL: &str = "vbsd-fw";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_is_vbsd_fw() {
        assert_eq!(TOOL, "vbsd-fw");
    }
}
