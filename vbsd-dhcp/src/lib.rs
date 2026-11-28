//! vbsd-dhcp: DHCP server (Kea DHCPv4) subnet setup for a plain FreeBSD router.

#![allow(clippy::doc_markdown, clippy::format_push_string)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

pub mod admin;
pub mod app;
pub mod change;
pub mod config;
pub mod edit;
pub mod hostuser;
#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod keyfuzz;
pub mod input;
pub mod kea_blocks;
pub mod kea_conf;
pub mod leases;
pub mod model;
pub mod net;
pub mod setup;
pub mod span;
pub mod subnets;
pub mod status;
pub mod sudoers;
pub mod textdiff;
pub mod transport;
pub mod ui;
pub mod warnings;

#[cfg(test)]
pub mod testutil;

/// The tool's name, in one place so a rename is mechanical.
pub const TOOL: &str = "vbsd-dhcp";
