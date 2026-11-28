//! vbsd-vpn: WireGuard tunnel setup for a plain FreeBSD router.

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
pub mod keys;
pub mod live;
pub mod model;
pub mod model_wg;
pub mod names;
pub mod runner;
pub mod sudoers;
pub mod status;
pub mod transport;
pub mod ts;
pub mod tsadmin;
pub mod tsui;
pub mod ui;
pub mod wgconf;
pub mod wizard;

#[cfg(test)]
pub mod testutil;

/// The tool's name, in one place so a rename is mechanical.
pub const TOOL: &str = "vbsd-vpn";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_is_vbsd_vpn() {
        assert_eq!(TOOL, "vbsd-vpn");
    }
}
