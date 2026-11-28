//! vbsd-dns: resolver (Unbound) setup for a plain FreeBSD router.

#![allow(clippy::doc_markdown, clippy::format_push_string)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

pub mod admin;
pub mod change;
pub mod app;
pub mod config;
pub mod dnsconf;
pub mod edit;
pub mod hostuser;
#[cfg(test)]
mod fuzz;
#[cfg(test)]
mod keyfuzz;
pub mod input;
pub mod model;
pub mod runner;
pub mod status;
pub mod sudoers;
pub mod transport;
pub mod ui;
pub mod warnings;

#[cfg(test)]
pub mod testutil;

/// The tool's name, in one place so a rename is mechanical.
pub const TOOL: &str = "vbsd-dns";
