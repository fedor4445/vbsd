//! vbsd-devices: a guided TUI for DHCP reservations and local names on a FreeBSD router.

#![allow(clippy::doc_markdown, clippy::format_push_string)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

/// The tool's name, used for config paths and messages (one place, so a rename is mechanical).
pub const TOOL: &str = "vbsd-devices";
pub mod net;
pub mod kea_blocks;
pub mod kea_conf;
pub mod leases;
pub mod neigh;
pub mod adguard;
pub mod names;
#[cfg(test)]
pub mod testutil;
pub mod devices;
pub mod seen;
pub mod tidy;
pub mod reserve;
pub mod change;
pub mod sudoers;
pub mod setup;
pub mod admin;
pub mod wake;
pub mod job;
pub mod config;
#[cfg(test)]
mod keyfuzz;
pub mod input;
pub mod model;
pub mod app;
pub mod ui;
pub mod sudo;
pub mod hostuser;
pub mod transport;
pub mod wizard;
pub mod status;
