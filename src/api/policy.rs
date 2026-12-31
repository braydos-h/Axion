//! Configuration and policy endpoints: validated TOML writes, catalog and
//! embedded sample metadata.

use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item};

use crate::config::{Config, ValidationIssue};
use crate::rules::Rules;
use crate::runtime::{ConfigApplyError, Runtime};

use super::{ApiError, ApiState, AuthInfo};

const REDACTED: &str = "__AXION_REDACTED__";

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/config", get(get_config).put(put_config))
        .route("/api/v1/config/validate", post(validate_config))
        .route("/api/v1/catalog", get(catalog))
        .route("/api/v1/samples", get(samples))
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("this endpoint requires the full runtime"))
}

pub(crate) fn map_apply_error(err: ConfigApplyError) -> ApiError {
    match err {
        ConfigApplyError::Invalid(issues) => {
            ApiError::unprocessable("configuration is invalid", json!({ "issues": issues }))
        }
        ConfigApplyError::Conflict(current) => ApiError::conflict(format!(
            "configuration changed (current version {current}); reload and retry"
        ))
        .with_details(json!({ "current_version": current })),
        ConfigApplyError::ReadOnly => ApiError::forbidden(
            "the configuration file is not writable by this process; console edits are read-only",
        ),
        ConfigApplyError::Io(message) => ApiError::internal(message),
        ConfigApplyError::Runtime(message) => ApiError::internal(message),
    }
}

fn parse_config_document(raw: &str) -> anyhow::Result<DocumentMut> {
    raw.parse::<DocumentMut>()
        .map_err(|_| anyhow::anyhow!("invalid TOML configuration document"))
}

pub(crate) fn current_document(runtime: &Runtime) -> Result<DocumentMut, ApiError> {
    let raw = runtime.raw_config_text().map_err(ApiError::from_anyhow)?;
    parse_config_document(&raw).map_err(ApiError::from_anyhow)
}

fn redact_config_text(raw: &str) -> anyhow::Result<String> {
    let mut doc = parse_config_document(raw)?;
    if let Some(api) = doc.get_mut("api") {
        match api {
            Item::Table(table) if table.get("token").is_some() => {
                table["token"] = toml_edit::value(REDACTED);
            }
            Item::Value(toml_edit::Value::InlineTable(table)) if table.get("token").is_some() => {
                table.insert("token", toml_edit::Value::from(REDACTED));
            }
            _ => {}
        }
    }
    Ok(doc.to_string())
}

fn file_token_in_doc(doc: &DocumentMut) -> Option<String> {
    let api = doc.get("api")?;
    match api {
        Item::Table(table) => table
            .get("token")
            .and_then(Item::as_str)
            .map(str::to_string),
        Item::Value(toml_edit::Value::InlineTable(table)) => table
            .get("token")
            .and_then(toml_edit::Value::as_str)
            .map(str::to_string),
        _ => None,
    }
}

/// Token stored in the config file itself (ignoring environment overrides).
fn file_config_token(runtime: &Runtime) -> Option<String> {
    std::fs::read_to_string(&runtime.config_path)
        .ok()
        .and_then(|raw| raw.parse::<DocumentMut>().ok())
        .and_then(|doc| file_token_in_doc(&doc))
}

fn unredact_config_text(raw: &str, file_token: Option<&str>) -> String {
    let Ok(mut doc) = raw.parse::<DocumentMut>() else {
        return raw.to_string();
    };
    if let Some(api) = doc.get_mut("api") {
        match api {
            Item::Table(table) if table.get("token").and_then(Item::as_str) == Some(REDACTED) => {
                match file_token {
                    Some(token) => table["token"] = toml_edit::value(token),
                    None => {
                        table.remove("token");
                    }
                }
            }
            Item::Value(toml_edit::Value::InlineTable(table))
                if table.get("token").and_then(toml_edit::Value::as_str) == Some(REDACTED) =>
            {
                match file_token {
                    Some(token) => {
                        table.insert("token", toml_edit::Value::from(token));
                    }
                    None => {
                        table.remove("token");
                    }
                }
            }
            _ => {}
        }
    }
    doc.to_string()
}

async fn get_config(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let raw = runtime.raw_config_text().map_err(ApiError::from_anyhow)?;
    let redacted = redact_config_text(&raw).map_err(ApiError::from_anyhow)?;
    let current = runtime.engine.config();
    let token_configured = current.api.token.is_some();
    let mut clean = (*current).clone();
    clean.api.token = None;
    let env_sources = ["AXION_API_TOKEN", "AXION_API_BIND", "AXION_INTERFACE"]
        .into_iter()
        .filter(|name| std::env::var(name).is_ok_and(|value| !value.is_empty()))
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "version": runtime.config_revision(),
        "path": runtime.config_path.display().to_string(),
        "writable": runtime.config_writable,
        "state_dir": runtime.state_dir.as_ref().map(|p| p.display().to_string()),
        "raw": redacted,
        "config": clean,
        "token_configured": token_configured,
        "environment_overrides": env_sources,
    })))
}

#[derive(Debug, Deserialize)]
struct ConfigRequest {
    raw: String,
    #[serde(default)]
    expected_version: Option<u64>,
}

fn validate_candidate(
    runtime: &Runtime,
    raw: &str,
) -> std::result::Result<Config, Vec<ValidationIssue>> {
    let file_token = file_config_token(runtime);
    let effective = unredact_config_text(raw, file_token.as_deref());
    let config = Config::validate_toml(&effective)?;
    if let Err(err) = Rules::from_config(&config) {
        return Err(vec![ValidationIssue {
            field: "rules".to_string(),
            message: format!("{err:#}"),
        }]);
    }
    Ok(config)
}

async fn validate_config(
    State(state): State<ApiState>,
    Json(request): Json<ConfigRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    match validate_candidate(&runtime, &request.raw) {
        Ok(_) => Ok(Json(json!({"valid": true, "issues": []}))),
        Err(issues) => Ok(Json(json!({"valid": false, "issues": issues}))),
    }
}

async fn put_config(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<ConfigRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let file_token = file_config_token(&runtime);
    let effective = unredact_config_text(&request.raw, file_token.as_deref());
    let outcome = runtime
        .apply_config_text(
            &effective,
            request.expected_version,
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    Ok(Json(json!(outcome)))
}

async fn catalog(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let _ = require_runtime(&state).ok();
    let registry = crate::protocols::registry::catalog_json();
    let protocols = crate::protocols::registry::ids();
    Ok(Json(json!({
        "actions": ["allow", "log", "monitor"],
        "transports": ["tcp", "udp", "icmp", "icmpv6", "ip-50"],
        "directions": ["either", "client_to_server", "server_to_client"],
        "protocols": protocols,
        "protocol_registry": registry,
        "legacy_aliases": crate::protocols::registry::legacy_aliases_json(),
        "proxy_coverage": crate::protocols::coverage::catalog_json(),
        "categories": ["proxy", "proxy_transport", "obfuscation", "encrypted", "http", "dns", "application"],
        "finding_fields": [
            "protocol", "family", "category", "observed_layer", "direction",
            "handshake_stage", "evidence_strength", "confidence", "score",
            "reason_codes", "limitation", "time_first_seen_ms",
            "auto_action_eligible", "evidence"
        ],
        "match_semantics": {
            "finding_scoped": "When protocols or categories are set, one finding must satisfy the protocol selector, category selector and min/max confidence together.",
            "legacy": "Rules without protocol/category selectors compare min/max confidence to the flow-level maximum and never borrow a finding confidence for a protocol claim."
        },
        "match_fields": [
            {"key": "src_cidrs", "type": "cidr_list"},
            {"key": "dst_cidrs", "type": "cidr_list"},
            {"key": "ports", "type": "port_list", "help": "Matches either endpoint port"},
            {"key": "src_ports", "type": "port_list"},
            {"key": "transports", "type": "enum_list"},
            {"key": "protocols", "type": "enum_list"},
            {"key": "categories", "type": "enum_list"},
            {"key": "sni", "type": "glob_list"},
            {"key": "tls_ja3", "type": "string_list", "help": "Exact JA3 MD5 fingerprints"},
            {"key": "tls_ja3s", "type": "string_list", "help": "Exact JA3S MD5 fingerprints"},
            {"key": "tls_ja4", "type": "string_list", "help": "Exact TCP JA4 fingerprints"},
            {"key": "quic_ja4", "type": "string_list", "help": "Exact QUIC JA4 fingerprints"},
            {"key": "dns", "type": "glob_list"},
            {"key": "direction", "type": "enum"},
            {"key": "min_confidence", "type": "float_0_1"},
            {"key": "max_confidence", "type": "float_0_1"},
            {"key": "min_bytes", "type": "u64"},
            {"key": "min_duration_ms", "type": "u64"}
        ],
    })))
}

async fn samples(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let _ = require_runtime(&state).ok();
    Ok(Json(json!({"samples": crate::samples::summaries()})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_and_unredacts_api_token() {
        let raw = "[api]\ntoken = \"super-secret-token\"\n";
        let redacted = redact_config_text(raw).unwrap();
        assert!(!redacted.contains("super-secret-token"));
        assert!(redacted.contains(REDACTED));
        let restored = unredact_config_text(&redacted, Some("file-token"));
        assert!(restored.contains("file-token"));
        let inline = r#"api = { token = "super-secret-token", bind = "127.0.0.1:8787" }"#;
        let redacted = redact_config_text(inline).unwrap();
        assert!(!redacted.contains("super-secret-token"));
        assert!(redacted.contains(REDACTED));
    }
}
