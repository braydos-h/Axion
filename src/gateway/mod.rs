//! Opt-in managed gateway: typed zones/interfaces, deterministic nftables
//! compiler, privileged recovery helper and runtime control plane.

pub mod compiler;
pub mod helper;
pub mod interfaces;

pub use compiler::{
    compile, diff_specs, normalized_table_hash, parse_nft_counters, CompiledGateway,
    ConntrackImpact, GatewayPreview, GatewaySpec, ManagementAccessPreview, QueuePlan, RuleMeta,
};
pub use interfaces::{
    discover_interfaces, discover_live_state, evaluate_zones, read_forwarding_sysctls, LiveState,
    ZoneSnapshot,
};
