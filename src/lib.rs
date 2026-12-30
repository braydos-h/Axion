//! Axion is a Rust-native deep packet inspection and network enforcement
//! engine. The library exposes the capture-independent analysis pipeline so it
//! can be reused by the CLI, the dashboard and offline pcap inspection.

#![recursion_limit = "512"]

pub mod alerts;
pub mod api;
pub mod audit;
pub mod capture;
pub mod config;
pub mod demo;
pub mod detection;
pub mod devices;
pub mod diagnostics;
pub mod dpi;
pub mod engine;
pub mod firewall;
pub mod flow;
pub mod gateway;
pub mod history;
pub mod inspect;
pub mod integrations;
pub mod logbuf;
pub mod packet;
pub mod pcap_jobs;
pub mod protocols;
pub mod rules;
pub mod runtime;
pub mod samples;
pub mod telemetry;
pub mod updates;
pub mod util;
pub mod wireguard;
