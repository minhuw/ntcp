//! Owner-authorized local path administration (RFC 1191 section 6.6, RFC
//! 8201 section 5.6): the bounded local control server served from a Host
//! owner loop, its wire codec, client, and `ntcp-pathctl` CLI.

pub mod cli;
pub mod client;
pub mod protocol;
pub mod server;

pub use server::{ControlConfig, Server};
