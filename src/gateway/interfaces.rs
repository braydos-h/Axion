//! Live Linux interface discovery and zone binding evaluation.
//!
//! Interfaces are read from `getifaddrs` plus `/sys/class/net`; nothing is
//! mutated and the gateway never infers a trusted role from an interface name.
//! An interface receives privileges only through an explicit zone binding.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::{GatewayConfig, ZoneKind};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkInterface {
    pub name: String,
    pub index: u32,
    pub mac: String,
    pub mtu: u32,
    /// `/sys/class/net/<name>/operstate` (up, down, unknown, ...).
    pub operstate: String,
    pub up: bool,
    pub carrier: Option<bool>,
    /// Addresses with prefix, e.g. `192.168.10.1/24` or `fd00::1/64`.
    pub addresses: Vec<String>,
    pub wireguard: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ForwardingReadiness {
    pub configured_ipv4: bool,
    pub configured_ipv6: bool,
    pub managed: bool,
    pub live_ipv4_forward: bool,
    pub live_ipv6_forward: bool,
    pub ready: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZoneBindingView {
    pub name: String,
    pub zone: String,
    pub bound: bool,
    pub present: bool,
    pub link_state: String,
    pub wireguard: bool,
    pub addresses: Vec<String>,
    pub declared_addresses: Vec<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZoneView {
    pub name: String,
    pub kind: ZoneKind,
    pub description: String,
    pub interfaces: Vec<String>,
    pub observed: Vec<LinkInterface>,
    pub networks: Vec<String>,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ZoneSnapshot {
    pub interfaces: Vec<ZoneBindingView>,
    pub zones: Vec<ZoneView>,
    /// Configured bindings whose interface is not currently present (unknown,
    /// unplugged or renamed). They never inherit a different zone's policy.
    pub unresolved_bindings: Vec<ZoneBindingView>,
    /// Live interfaces with no configured zone binding. They have no zone
    /// privileges and are denied gateway forwarding/input by default.
    pub unassigned_interfaces: Vec<LinkInterface>,
    pub overlapping_networks: Vec<String>,
    pub forwarding: ForwardingReadiness,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveState {
    pub interfaces: Vec<LinkInterface>,
    pub live_ipv4_forward: bool,
    pub live_ipv6_forward: bool,
    /// True when the legacy standalone `inet axion_dpi` queue table exists.
    pub legacy_dpi_table_present: bool,
}

fn read_sys(base: &std::path::Path, file: &str) -> String {
    std::fs::read_to_string(base.join(file))
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

fn format_v4(addr: &libc::sockaddr_in, prefix: u8) -> String {
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    format!("{ip}/{prefix}")
}

fn format_v6(addr: &libc::sockaddr_in6, prefix: u8) -> String {
    let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
    format!("{ip}/{prefix}")
}

fn mask_prefix_v4(mask: u32) -> u8 {
    mask.count_ones().min(32) as u8
}

fn mask_prefix_v6(mask: &[u8; 16]) -> u8 {
    mask.iter().map(|b| b.count_ones()).sum::<u32>().min(128) as u8
}

/// Discover live interfaces without mutating any state. The result is sorted
/// by name for deterministic previews.
pub fn discover_interfaces() -> Vec<LinkInterface> {
    let mut by_name: BTreeMap<String, LinkInterface> = BTreeMap::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            names.insert(entry.file_name().to_string_lossy().to_string());
        }
    }
    for name in &names {
        let base = std::path::Path::new("/sys/class/net").join(name);
        let flags = u32::from_str_radix(
            read_sys(&base, "flags")
                .trim_start_matches("0x")
                .to_string()
                .as_str(),
            16,
        )
        .unwrap_or(0);
        let operstate = read_sys(&base, "operstate");
        let carrier_text = read_sys(&base, "carrier");
        let carrier = match carrier_text.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        };
        let uevent = read_sys(&base, "uevent");
        let wireguard = uevent.lines().any(|line| {
            line.eq_ignore_ascii_case("DEVTYPE=wireguard")
                || line.eq_ignore_ascii_case("driver=wireguard")
        }) || uevent.to_ascii_lowercase().contains("wireguard");
        let index = std::ffi::CString::new(name.as_str())
            .ok()
            .map(|c| {
                // SAFETY: if_nametoindex reads the NUL-terminated interface name.
                unsafe { libc::if_nametoindex(c.as_ptr()) }
            })
            .unwrap_or(0);
        by_name.insert(
            name.clone(),
            LinkInterface {
                name: name.clone(),
                index,
                mac: read_sys(&base, "address"),
                mtu: read_sys(&base, "mtu").parse().unwrap_or(0),
                operstate: operstate.clone(),
                up: flags & 0x1 != 0 && operstate != "down",
                carrier,
                addresses: Vec::new(),
                wireguard,
            },
        );
    }

    // SAFETY: getifaddrs allocates a linked list released by freeifaddrs; all
    // pointers are checked before dereference.
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } == 0 {
        let mut current = head;
        while !current.is_null() {
            let ifa = unsafe { &*current };
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                    .to_string_lossy()
                    .to_string();
                if let Some(entry) = by_name.get_mut(&name) {
                    let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                    if !ifa.ifa_netmask.is_null() {
                        match family {
                            libc::AF_INET => {
                                let addr = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                                let mask =
                                    unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                                let prefix = mask_prefix_v4(u32::from_be(mask.sin_addr.s_addr));
                                entry.addresses.push(format_v4(addr, prefix));
                            }
                            libc::AF_INET6 => {
                                let addr = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                                let mask =
                                    unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in6) };
                                let prefix = mask_prefix_v6(&mask.sin6_addr.s6_addr);
                                entry.addresses.push(format_v6(addr, prefix));
                            }
                            _ => {}
                        }
                    }
                }
            }
            current = unsafe { (*current).ifa_next };
        }
        // SAFETY: head is the list returned by getifaddrs.
        unsafe { libc::freeifaddrs(head) };
    }
    for iface in by_name.values_mut() {
        iface.addresses.sort();
        iface.addresses.dedup();
        // Drop link-local IPv6 from display when a routable address exists?
        // Keep all observed addresses; harmless and useful for diagnosis.
    }
    by_name.into_values().collect()
}

pub fn read_forwarding_sysctls() -> (bool, bool) {
    let v4 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|text| text.trim() == "1")
        .unwrap_or(false);
    let v6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
        .map(|text| text.trim() == "1")
        .unwrap_or(false);
    (v4, v6)
}

/// Detect the legacy standalone NFQUEUE helper table (read-only). Used to
/// prevent duplicate queueing when gateway DPI is enabled.
pub fn legacy_dpi_table_present() -> bool {
    std::process::Command::new("nft")
        .args(["list", "table", "inet", "axion_dpi"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

pub fn discover_live_state(wireguard_interface: Option<&str>) -> LiveState {
    let (v4, v6) = read_forwarding_sysctls();
    let mut interfaces = discover_interfaces();
    if let Some(wg) = wireguard_interface {
        for iface in &mut interfaces {
            if iface.name == wg {
                iface.wireguard = true;
            }
        }
    }
    LiveState {
        interfaces,
        live_ipv4_forward: v4,
        live_ipv6_forward: v6,
        legacy_dpi_table_present: legacy_dpi_table_present(),
    }
}

fn network_of(address: &str) -> Option<ipnet::IpNet> {
    if let Ok(net) = address.parse::<ipnet::IpNet>() {
        return Some(net);
    }
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Some(ipnet::IpNet::V4(ipnet::Ipv4Net::new(ip, 32).ok()?)),
        Ok(IpAddr::V6(ip)) => Some(ipnet::IpNet::V6(ipnet::Ipv6Net::new(ip, 128).ok()?)),
        Err(_) => None,
    }
}

fn nets_overlap(a: &ipnet::IpNet, b: &ipnet::IpNet) -> bool {
    match (a, b) {
        (ipnet::IpNet::V4(va), ipnet::IpNet::V4(vb)) => {
            va.contains(&vb.network()) || vb.contains(&va.network())
        }
        (ipnet::IpNet::V6(va), ipnet::IpNet::V6(vb)) => {
            va.contains(&vb.network()) || vb.contains(&va.network())
        }
        _ => false,
    }
}

/// Evaluate configured interface/zone bindings against live Linux state.
pub fn evaluate_zones(gateway: &GatewayConfig, live: &LiveState) -> ZoneSnapshot {
    let live_by_name: BTreeMap<&str, &LinkInterface> = live
        .interfaces
        .iter()
        .map(|iface| (iface.name.as_str(), iface))
        .collect();
    let configured_names: BTreeSet<&str> = gateway
        .interfaces
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();

    let mut bindings = Vec::new();
    let mut unresolved = Vec::new();
    for binding in &gateway.interfaces {
        let live_iface = live_by_name.get(binding.name.as_str()).copied();
        let addresses = match live_iface {
            Some(iface) if !iface.addresses.is_empty() => iface.addresses.clone(),
            _ => binding.addresses.clone(),
        };
        let present = live_iface.is_some();
        let link_state = match live_iface {
            Some(iface) if iface.up => "up".to_string(),
            Some(iface) if iface.operstate == "down" => "down".to_string(),
            Some(_) => "unknown".to_string(),
            None => "unresolved".to_string(),
        };
        let reason = if present {
            None
        } else {
            Some(format!(
                "interface {:?} is not present (unknown, unplugged, renamed or not created yet); the {} zone binding is unresolved",
                binding.name, binding.zone
            ))
        };
        let view = ZoneBindingView {
            name: binding.name.clone(),
            zone: binding.zone.clone(),
            bound: present,
            present,
            link_state,
            wireguard: binding.wireguard
                || live_iface.map(|iface| iface.wireguard).unwrap_or(false),
            addresses,
            declared_addresses: binding.addresses.clone(),
            reason,
        };
        if view.bound {
            bindings.push(view);
        } else {
            unresolved.push(view.clone());
            bindings.push(view);
        }
    }

    let unassigned: Vec<LinkInterface> = live
        .interfaces
        .iter()
        .filter(|iface| {
            iface.name != "lo"
                && !configured_names.contains(iface.name.as_str())
                && !iface.name.starts_with("axion-")
        })
        .cloned()
        .collect();

    // Build zones in configuration order.
    let mut zones = Vec::new();
    let mut overlapping = Vec::new();
    let mut zone_networks: Vec<(String, String, ipnet::IpNet)> = Vec::new();
    for zone in &gateway.zones {
        let zone_bindings: Vec<&ZoneBindingView> = bindings
            .iter()
            .filter(|b| b.zone == zone.name && b.bound)
            .collect();
        let mut observed = Vec::new();
        let mut networks = Vec::new();
        let mut addresses = Vec::new();
        for binding in &zone_bindings {
            if let Some(iface) = live_by_name.get(binding.name.as_str()) {
                observed.push((*iface).clone());
            }
            for address in &binding.addresses {
                if !addresses.contains(address) {
                    addresses.push(address.clone());
                }
                if let Some(net) = network_of(address) {
                    // Link-local IPv6 (fe80::/64) and IPv4 link-local
                    // addresses are per-interface scopes and routinely repeat
                    // across every interface; they are not ambiguous zone
                    // networks.
                    let network_addr = net.network();
                    let link_local = match network_addr {
                        IpAddr::V4(ip) => ip.is_link_local() || ip.is_loopback(),
                        IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.is_loopback(),
                    };
                    if link_local {
                        continue;
                    }
                    let net_text = net.trunc().to_string();
                    if !networks.contains(&net_text) {
                        networks.push(net_text);
                    }
                    zone_networks.push((zone.name.clone(), binding.name.clone(), net));
                }
            }
        }
        let resolved = !zone_bindings.is_empty();
        zones.push(ZoneView {
            name: zone.name.clone(),
            kind: zone.kind.clone(),
            description: zone.description.clone(),
            interfaces: zone_bindings.iter().map(|b| b.name.clone()).collect(),
            observed,
            networks,
            resolved,
        });
    }
    for i in 0..zone_networks.len() {
        for j in (i + 1)..zone_networks.len() {
            let (za, ia, na) = &zone_networks[i];
            let (zb, ib, nb) = &zone_networks[j];
            if za != zb && nets_overlap(na, nb) {
                let entry = format!(
                    "overlapping live networks across zones {za:?} ({ia} {na}) and {zb:?} ({ib} {nb}) are ambiguous"
                );
                if !overlapping.contains(&entry) {
                    overlapping.push(entry);
                }
            }
        }
    }

    let mut warnings = Vec::new();
    for zone in &gateway.host.management_zones {
        if let Some(view) = zones.iter().find(|z| &z.name == zone) {
            if !view.resolved {
                warnings.push(format!(
                    "management zone {zone:?} has no resolved interface; only loopback management access is active"
                ));
            }
        }
    }
    if !gateway.interfaces.is_empty() {
        for iface in &unassigned {
            warnings.push(format!(
                "interface {:?} is unassigned; it has no zone privileges and is denied forwarding/input by default",
                iface.name
            ));
        }
    }
    for binding in &unresolved {
        warnings.push(
            binding
                .reason
                .clone()
                .unwrap_or_else(|| "unresolved binding".to_string()),
        );
    }
    for overlap in &overlapping {
        warnings.push(overlap.clone());
    }
    if !gateway.enabled {
        warnings.push("gateway is disabled (opt-in); no nftables rules are applied".to_string());
    }
    if gateway.dpi.enabled && live.legacy_dpi_table_present {
        warnings.push(
            "legacy inet axion_dpi queue table is present; remove it before enabling gateway DPI to prevent duplicate queueing"
                .to_string(),
        );
    }

    let mut reasons = Vec::new();
    let mut ready = true;
    if gateway.forward_ipv4 && !live.live_ipv4_forward {
        if gateway.manage_forwarding {
            reasons.push(
                "IPv4 forwarding is currently disabled and will be enabled by the managed transaction"
                    .to_string(),
            );
        } else {
            ready = false;
            reasons.push(
                "IPv4 forwarding is disabled; enable net.ipv4.ip_forward or gateway.manage_forwarding"
                    .to_string(),
            );
        }
    }
    if gateway.forward_ipv6 && !live.live_ipv6_forward {
        if gateway.manage_forwarding {
            reasons.push(
                "IPv6 forwarding is currently disabled and will be enabled by the managed transaction"
                    .to_string(),
            );
        } else {
            ready = false;
            reasons.push(
                "IPv6 forwarding is disabled; enable net.ipv6.conf.all.forwarding or gateway.manage_forwarding"
                    .to_string(),
            );
        }
    }
    if !unresolved.is_empty() {
        ready = false;
        reasons.push(format!(
            "{} interface binding(s) unresolved",
            unresolved.len()
        ));
    }
    if !overlapping.is_empty() {
        ready = false;
        reasons.push(format!(
            "{} overlapping zone network conflict(s)",
            overlapping.len()
        ));
    }
    let forwarding = ForwardingReadiness {
        configured_ipv4: gateway.forward_ipv4,
        configured_ipv6: gateway.forward_ipv6,
        managed: gateway.manage_forwarding,
        live_ipv4_forward: live.live_ipv4_forward,
        live_ipv6_forward: live.live_ipv6_forward,
        ready,
        reasons,
    };

    ZoneSnapshot {
        interfaces: bindings,
        zones,
        unresolved_bindings: unresolved,
        unassigned_interfaces: unassigned,
        overlapping_networks: overlapping,
        forwarding,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;

    fn live_iface(name: &str, addrs: &[&str]) -> LinkInterface {
        LinkInterface {
            name: name.to_string(),
            index: 1,
            mac: "02:00:00:00:00:01".to_string(),
            mtu: 1500,
            operstate: "up".to_string(),
            up: true,
            carrier: Some(true),
            addresses: addrs.iter().map(|s| s.to_string()).collect(),
            wireguard: false,
        }
    }

    #[test]
    fn unassigned_interface_never_inherits_lan() {
        let mut gw = GatewayConfig::default();
        gw.interfaces.push(crate::config::InterfaceBindingConfig {
            name: "lan0".into(),
            zone: "lan".into(),
            addresses: vec!["192.168.10.1/24".into()],
            ..Default::default()
        });
        let live = LiveState {
            interfaces: vec![
                live_iface("lan0", &["192.168.10.1/24"]),
                live_iface("eth9", &["192.168.10.2/24"]),
            ],
            ..Default::default()
        };
        let snapshot = evaluate_zones(&gw, &live);
        assert_eq!(snapshot.unassigned_interfaces.len(), 1);
        assert_eq!(snapshot.unassigned_interfaces[0].name, "eth9");
        assert!(snapshot
            .warnings
            .iter()
            .any(|w| w.contains("unassigned") && w.contains("no zone privileges")));
    }

    #[test]
    fn unresolved_binding_is_visible_and_not_ready() {
        let mut gw = GatewayConfig::default();
        gw.interfaces.push(crate::config::InterfaceBindingConfig {
            name: "wan0".into(),
            zone: "wan".into(),
            ..Default::default()
        });
        let live = LiveState {
            interfaces: vec![live_iface("lan0", &["10.0.0.1/24"])],
            ..Default::default()
        };
        let snapshot = evaluate_zones(&gw, &live);
        assert_eq!(snapshot.unresolved_bindings.len(), 1);
        assert!(!snapshot.forwarding.ready);
        assert!(snapshot.zones[0].interfaces.is_empty());
    }

    #[test]
    fn overlapping_live_networks_are_refused_not_merged() {
        let mut gw = GatewayConfig::default();
        gw.interfaces.push(crate::config::InterfaceBindingConfig {
            name: "lan0".into(),
            zone: "lan".into(),
            ..Default::default()
        });
        gw.interfaces.push(crate::config::InterfaceBindingConfig {
            name: "guest0".into(),
            zone: "guest".into(),
            ..Default::default()
        });
        let live = LiveState {
            interfaces: vec![
                live_iface("lan0", &["192.168.1.1/24"]),
                live_iface("guest0", &["192.168.1.2/24"]),
            ],
            ..Default::default()
        };
        let snapshot = evaluate_zones(&gw, &live);
        assert_eq!(snapshot.overlapping_networks.len(), 1);
        assert!(!snapshot.forwarding.ready);
    }

    #[test]
    fn wireguard_interface_is_recognized() {
        let mut gw = GatewayConfig::default();
        gw.interfaces.push(crate::config::InterfaceBindingConfig {
            name: "axion-wg".into(),
            zone: "vpn".into(),
            wireguard: true,
            ..Default::default()
        });
        let mut wg = live_iface("axion-wg", &["10.66.0.1/24"]);
        wg.wireguard = true;
        let live = LiveState {
            interfaces: vec![wg],
            ..Default::default()
        };
        let snapshot = evaluate_zones(&gw, &live);
        let vpn = snapshot.zones.iter().find(|z| z.name == "vpn").unwrap();
        assert!(vpn.resolved);
        assert!(vpn.observed[0].wireguard);
    }
}
