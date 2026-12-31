//! Axion is a Rust-native deep packet inspection engine. The library exposes
//! the capture-independent analysis pipeline so it can be reused by the CLI,
//! the console and offline pcap inspection.

#![recursion_limit = "512"]

pub mod api;
pub mod audit;
pub mod capture;
pub mod config;
pub mod detection;
pub mod diagnostics;
pub mod dpi;
pub mod engine;
pub mod flow;
pub mod inspect;
pub mod logbuf;
pub mod packet;
pub mod pcap_jobs;
pub mod protocols;
pub mod rules;
pub mod runtime;
pub mod samples;
pub mod telemetry;
pub mod util;
