//! vbsd-net: network setup for a plain FreeBSD router.

#![allow(clippy::doc_markdown, clippy::format_push_string)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

pub mod admin;
pub mod app;
pub mod arplog;
pub mod change;
pub mod config;
pub mod edit;
#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod keyfuzz;
pub mod guard;
pub mod ifmodel;
pub mod input;
pub mod live;
pub mod model;
pub mod net;
pub mod nics;
pub mod rcconf;
pub mod status;
pub mod sudoers;
#[cfg(test)]
pub mod testutil;
pub mod transport;
pub mod ui;
pub mod wizard;

/// The tool's name, in one place so a rename is mechanical.
pub const TOOL: &str = "vbsd-net";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_is_vbsd_net() {
        assert_eq!(TOOL, "vbsd-net");
    }
}
