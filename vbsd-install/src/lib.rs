//! vbsd-install: the engine of the chooser. It knows the tools, reads the options, checks the host,
//! builds the exact list of actions a choice would run, and finds which tools are installed. It
//! prints through the writers it is given and runs nothing itself, so tests drive it with fakes.

pub mod app;
pub mod args;
pub mod cli;
pub mod detect;
pub mod health;
pub mod host;
pub mod plan;
pub mod tools;
pub mod run;
pub mod session;
pub mod why;
pub mod tui;
pub mod ui;
