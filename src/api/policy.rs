//! Configuration and policy endpoints: validated writes, rule CRUD, backups,
//! catalog and draft-policy simulation.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use toml_edit::{DocumentMut, Item, Value as TomlValue};

use crate::config::{Config, EndpointPolicyConfig, PolicyConfig, RuleConfig, ValidationIssue};
use crate::flow::FlowSnapshot;
use crate::rules::{Decision, RuleStatView, Rules};
use crate::runtime::{ConfigApplyError, Runtime};

use super::query::select_rule_context;
use super::{ApiError, ApiState, AuthInfo};

const REDACTED: &str = "__AXION_REDACTED__";

pub(crate) fn router() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/config", get(get_config).put(put_config))
        .route("/api/v1/config/validate", post(validate_config))
        .route("/api/v1/config/backups", get(list_backups))
        .route(
            "/api/v1/config/backups/{name}/restore",
            post(restore_backup),
        )
        .route(
            "/api/v1/rules",
            get(get_rules).post(create_rule).put(replace_rules),
        )
        .route("/api/v1/rules/lint", post(lint_rules))
        .route("/api/v1/rules/simulate", post(simulate))
        .route("/api/v1/rules/{name}", put(update_rule).delete(delete_rule))
        .route("/api/v1/rules/{name}/toggle", post(toggle_rule))
        .route("/api/v1/policy", put(update_policy))
        .route("/api/v1/catalog", get(catalog))
        .route("/api/v1/samples", get(samples))
        .route(
            "/api/v1/endpoint-policies",
            get(list_endpoint_policies).post(create_endpoint_policy),
        )
        .route(
            "/api/v1/endpoint-policies/{id}",
            put(update_endpoint_policy).delete(delete_endpoint_policy),
        )
}

fn require_runtime(state: &ApiState) -> Result<Arc<Runtime>, ApiError> {
    state.runtime.clone().ok_or_else(|| {
        ApiError::forbidden("this endpoint requires the full runtime (not demo-only mode)")
    })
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
        ConfigApplyError::BadRequest(message) => ApiError::bad_request(message),
        ConfigApplyError::Io(message) => ApiError::internal(message),
        ConfigApplyError::Runtime(message) => ApiError::internal(message),
    }
}

fn parse_config_document(raw: &str) -> anyhow::Result<DocumentMut> {
    raw.parse::<DocumentMut>()
        .map_err(|_| anyhow::anyhow!("invalid TOML configuration document"))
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
    if let Some(integrations) = doc.get_mut("integrations") {
        match integrations {
            Item::Table(table) => {
                if let Some(pihole) = table.get_mut("pihole") {
                    redact_pihole_item(pihole);
                }
            }
            Item::Value(toml_edit::Value::InlineTable(table)) => {
                if let Some(toml_edit::Value::InlineTable(pihole)) = table.get_mut("pihole") {
                    if pihole.get("password").is_some() {
                        pihole.insert("password", toml_edit::Value::from(REDACTED));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(doc.to_string())
}

fn redact_pihole_item(item: &mut Item) {
    match item {
        Item::Table(table) if table.get("password").is_some() => {
            table["password"] = toml_edit::value(REDACTED);
        }
        Item::Value(toml_edit::Value::InlineTable(table)) if table.get("password").is_some() => {
            table.insert("password", toml_edit::Value::from(REDACTED));
        }
        _ => {}
    }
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

fn file_pihole_password_in_doc(doc: &DocumentMut) -> Option<String> {
    let integrations = doc.get("integrations")?;
    match integrations {
        Item::Table(table) => {
            let pihole = table.get("pihole")?;
            match pihole {
                Item::Table(table) => table
                    .get("password")
                    .and_then(Item::as_str)
                    .map(str::to_string),
                Item::Value(toml_edit::Value::InlineTable(table)) => table
                    .get("password")
                    .and_then(toml_edit::Value::as_str)
                    .map(str::to_string),
                _ => None,
            }
        }
        Item::Value(toml_edit::Value::InlineTable(table)) => {
            let pihole = table.get("pihole")?;
            match pihole {
                toml_edit::Value::InlineTable(table) => table
                    .get("password")
                    .and_then(toml_edit::Value::as_str)
                    .map(str::to_string),
                _ => None,
            }
        }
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

fn file_config_pihole_password(runtime: &Runtime) -> Option<String> {
    std::fs::read_to_string(&runtime.config_path)
        .ok()
        .and_then(|raw| raw.parse::<DocumentMut>().ok())
        .and_then(|doc| file_pihole_password_in_doc(&doc))
}

fn unredact_pihole_item(item: &mut Item, file_password: Option<&str>) {
    match item {
        Item::Table(table) if table.get("password").and_then(Item::as_str) == Some(REDACTED) => {
            match file_password {
                Some(password) => table["password"] = toml_edit::value(password),
                None => {
                    table.remove("password");
                }
            }
        }
        Item::Value(toml_edit::Value::InlineTable(table))
            if table.get("password").and_then(toml_edit::Value::as_str) == Some(REDACTED) =>
        {
            match file_password {
                Some(password) => {
                    table.insert("password", toml_edit::Value::from(password));
                }
                None => {
                    table.remove("password");
                }
            }
        }
        _ => {}
    }
}

fn unredact_config_text(
    raw: &str,
    file_token: Option<&str>,
    file_pihole_password: Option<&str>,
) -> String {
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
    if let Some(integrations) = doc.get_mut("integrations") {
        match integrations {
            Item::Table(table) => {
                if let Some(pihole) = table.get_mut("pihole") {
                    unredact_pihole_item(pihole, file_pihole_password);
                }
            }
            Item::Value(toml_edit::Value::InlineTable(table)) => {
                if let Some(toml_edit::Value::InlineTable(pihole)) = table.get_mut("pihole") {
                    if pihole.get("password").and_then(toml_edit::Value::as_str) == Some(REDACTED) {
                        match file_pihole_password {
                            Some(password) => {
                                pihole.insert("password", toml_edit::Value::from(password));
                            }
                            None => {
                                pihole.remove("password");
                            }
                        }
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
    clean.integrations.pihole.password = None;
    let pihole_password_configured = current.integrations.pihole.password.is_some();
    let env_sources = [
        "AXION_API_TOKEN",
        "AXION_API_BIND",
        "AXION_INTERFACE",
        "AXION_PIHOLE_PASSWORD",
    ]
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
        "pihole_password_configured": pihole_password_configured,
        "environment_overrides": env_sources,
        "restart_required_hint": runtime.enforcement_state().running,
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
    let file_pihole_password = file_config_pihole_password(runtime);
    let effective =
        unredact_config_text(raw, file_token.as_deref(), file_pihole_password.as_deref());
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
    let file_pihole_password = file_config_pihole_password(&runtime);
    let effective = unredact_config_text(
        &request.raw,
        file_token.as_deref(),
        file_pihole_password.as_deref(),
    );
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

async fn list_backups(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    Ok(Json(json!({"backups": runtime.backups()})))
}

async fn restore_backup(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let outcome = runtime
        .restore_backup(&name, &auth.actor, auth.remote.clone())
        .map_err(map_apply_error)?;
    Ok(Json(json!(outcome)))
}

fn rules_payload(runtime: &Runtime) -> Value {
    let snapshot = runtime.engine.rules().snapshot();
    let stats: Vec<RuleStatView> = snapshot.rules.stats();
    let by_name: BTreeMap<&str, &RuleStatView> = stats
        .iter()
        .map(|stat| (stat.name.as_str(), stat))
        .collect();
    let rules: Vec<Value> = snapshot
        .config
        .rules
        .iter()
        .map(|rule| {
            let stat = by_name.get(rule.name.as_str());
            let mut value = serde_json::to_value(rule).unwrap_or_else(|_| json!({}));
            value["compiled"] = json!(rule.enabled && stat.is_some());
            value["hits"] = json!(stat.map(|s| s.hits).unwrap_or(0));
            value["last_hit_ms"] = json!(stat.and_then(|s| s.last_hit_ms));
            value
        })
        .collect();
    json!({
        "version": snapshot.version,
        "rules": rules,
        "policy": snapshot.config.policy,
        "thresholds": {
            "auto_block_confidence": snapshot.config.general.auto_block_confidence,
            "monitor_confidence": snapshot.config.general.monitor_confidence,
            "detection_enabled": snapshot.config.detection.enabled,
        },
        "allow_overrides": snapshot.config.policy.allow_overrides,
        "compiled_count": snapshot.rules.rule_count(),
    })
}

async fn get_rules(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    Ok(Json(rules_payload(&runtime)))
}

#[derive(Serialize)]
struct RulesDoc<'a> {
    rules: &'a [RuleConfig],
}

#[derive(Serialize)]
struct PolicyDoc<'a> {
    policy: &'a PolicyConfig,
}

fn set_rules_in_doc(doc: &mut DocumentMut, rules: &[RuleConfig]) -> Result<(), ApiError> {
    let serialized = toml::to_string(&RulesDoc { rules })
        .map_err(|err| ApiError::internal(format!("serialize rules: {err}")))?;
    let parsed: DocumentMut = serialized
        .parse()
        .map_err(|err| ApiError::internal(format!("parse serialized rules: {err}")))?;
    match parsed.get("rules") {
        Some(item) => {
            doc["rules"] = item.clone();
        }
        None => {
            doc.remove("rules");
        }
    }
    Ok(())
}

pub(crate) fn current_document(runtime: &Runtime) -> Result<DocumentMut, ApiError> {
    let raw = runtime.raw_config_text().map_err(ApiError::from_anyhow)?;
    parse_config_document(&raw).map_err(ApiError::from_anyhow)
}

async fn create_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(rule): Json<RuleConfig>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    if config
        .rules
        .iter()
        .any(|existing| existing.name == rule.name)
    {
        return Err(ApiError::conflict(format!(
            "rule {:?} already exists",
            rule.name
        )));
    }
    config.rules.push(rule.clone());
    let mut doc = current_document(&runtime)?;
    set_rules_in_doc(&mut doc, &config.rules)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    let mut payload = rules_payload(&runtime);
    payload["outcome"] = json!(outcome);
    Ok(Json(payload))
}

#[derive(Debug, Deserialize)]
struct BulkRulesRequest {
    rules: Vec<RuleConfig>,
    #[serde(default)]
    policy: Option<PolicyConfig>,
    #[serde(default)]
    auto_block_confidence: Option<f32>,
    #[serde(default)]
    monitor_confidence: Option<f32>,
    #[serde(default)]
    detection_enabled: Option<bool>,
    #[serde(default)]
    expected_version: Option<u64>,
}

async fn replace_rules(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<BulkRulesRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut doc = current_document(&runtime)?;
    set_rules_in_doc(&mut doc, &request.rules)?;
    if let Some(policy) = &request.policy {
        let serialized = toml::to_string(&PolicyDoc { policy })
            .map_err(|err| ApiError::internal(format!("serialize policy: {err}")))?;
        let parsed: DocumentMut = serialized
            .parse()
            .map_err(|err| ApiError::internal(format!("parse policy: {err}")))?;
        if let Some(parsed_policy) = parsed.get("policy") {
            doc["policy"] = parsed_policy.clone();
        }
    }
    if request.auto_block_confidence.is_some()
        || request.monitor_confidence.is_some()
        || request.detection_enabled.is_some()
    {
        if doc.get("general").is_none() {
            doc["general"] = Item::Table(toml_edit::Table::new());
        }
        if doc.get("detection").is_none() {
            doc["detection"] = Item::Table(toml_edit::Table::new());
        }
        if let Some(value) = request.auto_block_confidence {
            doc["general"]["auto_block_confidence"] = toml_edit::value(f64::from(value));
        }
        if let Some(value) = request.monitor_confidence {
            doc["general"]["monitor_confidence"] = toml_edit::value(f64::from(value));
        }
        if let Some(value) = request.detection_enabled {
            doc["detection"]["enabled"] = toml_edit::value(value);
        }
    }
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            request.expected_version.or(Some(expected_version)),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    runtime.audit.record(
        &auth.actor,
        "policy.apply",
        "rules",
        format!(
            "applied policy draft: {} rules, version {}",
            request.rules.len(),
            outcome.version
        ),
        "ok",
        auth.remote.clone(),
    );
    let mut payload = rules_payload(&runtime);
    payload["outcome"] = json!(outcome);
    Ok(Json(payload))
}

async fn update_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(name): Path<String>,
    Json(rule): Json<RuleConfig>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    let Some(index) = config.rules.iter().position(|r| r.name == name) else {
        return Err(ApiError::not_found(format!("rule {name:?} not found")));
    };
    if rule.name != name && config.rules.iter().any(|r| r.name == rule.name) {
        return Err(ApiError::conflict(format!(
            "rule {:?} already exists",
            rule.name
        )));
    }
    config.rules[index] = rule;
    let mut doc = current_document(&runtime)?;
    set_rules_in_doc(&mut doc, &config.rules)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    let mut payload = rules_payload(&runtime);
    payload["outcome"] = json!(outcome);
    Ok(Json(payload))
}

async fn delete_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    let before = config.rules.len();
    config.rules.retain(|rule| rule.name != name);
    if config.rules.len() == before {
        return Err(ApiError::not_found(format!("rule {name:?} not found")));
    }
    let mut doc = current_document(&runtime)?;
    set_rules_in_doc(&mut doc, &config.rules)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    let mut payload = rules_payload(&runtime);
    payload["outcome"] = json!(outcome);
    Ok(Json(payload))
}

#[derive(Debug, Deserialize)]
struct ToggleRequest {
    enabled: bool,
}

async fn toggle_rule(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(name): Path<String>,
    Json(request): Json<ToggleRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    let Some(rule) = config.rules.iter_mut().find(|rule| rule.name == name) else {
        return Err(ApiError::not_found(format!("rule {name:?} not found")));
    };
    rule.enabled = request.enabled;
    let mut doc = current_document(&runtime)?;
    set_rules_in_doc(&mut doc, &config.rules)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    let mut payload = rules_payload(&runtime);
    payload["outcome"] = json!(outcome);
    Ok(Json(payload))
}

#[derive(Debug, Deserialize)]
struct PolicyUpdateRequest {
    policy: PolicyConfig,
    #[serde(default)]
    auto_block_confidence: Option<f32>,
    #[serde(default)]
    monitor_confidence: Option<f32>,
    #[serde(default)]
    detection_enabled: Option<bool>,
    #[serde(default)]
    expected_version: Option<u64>,
}

async fn update_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(request): Json<PolicyUpdateRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut doc = current_document(&runtime)?;
    let serialized = toml::to_string(&PolicyDoc {
        policy: &request.policy,
    })
    .map_err(|err| ApiError::internal(format!("serialize policy: {err}")))?;
    let parsed: DocumentMut = serialized
        .parse()
        .map_err(|err| ApiError::internal(format!("parse policy: {err}")))?;
    if let Some(policy) = parsed.get("policy") {
        doc["policy"] = policy.clone();
    }
    if request.auto_block_confidence.is_some()
        || request.monitor_confidence.is_some()
        || request.detection_enabled.is_some()
    {
        if doc.get("general").is_none() {
            doc["general"] = Item::Table(toml_edit::Table::new());
        }
        if doc.get("detection").is_none() {
            doc["detection"] = Item::Table(toml_edit::Table::new());
        }
        if let Some(value) = request.auto_block_confidence {
            doc["general"]["auto_block_confidence"] = toml_edit::value(f64::from(value));
        }
        if let Some(value) = request.monitor_confidence {
            doc["general"]["monitor_confidence"] = toml_edit::value(f64::from(value));
        }
        if let Some(value) = request.detection_enabled {
            doc["detection"]["enabled"] = toml_edit::value(value);
        }
    }
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            request.expected_version.or(Some(expected_version)),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    let mut payload = rules_payload(&runtime);
    payload["outcome"] = json!(outcome);
    Ok(Json(payload))
}

fn matcher_is_empty(rule: &RuleConfig) -> bool {
    let m = &rule.matcher;
    m.src_cidrs.is_empty()
        && m.dst_cidrs.is_empty()
        && m.ports.is_empty()
        && m.src_ports.is_empty()
        && m.transports.is_empty()
        && m.protocols.is_empty()
        && m.categories.is_empty()
        && m.sni.is_empty()
        && m.fingerprint_selectors()
            .iter()
            .all(|(_, values)| values.is_empty())
        && m.dns.is_empty()
        && m.min_confidence <= f32::EPSILON
        && m.max_confidence.is_none()
        && m.min_bytes.is_none()
        && m.min_duration_ms.is_none()
}

fn lint_rule_set(rules: &[RuleConfig], allow_overrides: bool) -> Vec<Value> {
    let mut warnings = Vec::new();
    let mut seen_matchers: BTreeMap<String, String> = BTreeMap::new();
    for rule in rules {
        if !rule.enabled {
            warnings.push(json!({
                "rule": rule.name, "severity": "info",
                "message": "rule is disabled and will not be compiled"
            }));
            continue;
        }
        if matcher_is_empty(rule) {
            warnings.push(json!({
                "rule": rule.name,
                "severity": if rule.action.is_blocking() || rule.action == crate::config::Action::Allow { "warning" } else { "info" },
                "message": format!("rule matches all traffic with action {}", rule.action)
            }));
        }
        if rule.action == crate::config::Action::Allow && allow_overrides {
            warnings.push(json!({
                "rule": rule.name, "severity": "info",
                "message": "ALLOW rules are evaluated before higher-priority rules because allow_overrides is enabled"
            }));
        }
        if let Ok(serialized) = toml::to_string(&rule.matcher) {
            if let Some(other) = seen_matchers.get(&serialized) {
                warnings.push(json!({
                    "rule": rule.name, "severity": "warning",
                    "message": format!("same match clauses as {:?}; priority/order decides which fires first", other)
                }));
            } else {
                seen_matchers.insert(serialized, rule.name.clone());
            }
        }
    }
    warnings
}

#[derive(Debug, Deserialize)]
struct LintRequest {
    rules: Vec<RuleConfig>,
    #[serde(default)]
    allow_overrides: Option<bool>,
}

async fn lint_rules(
    State(state): State<ApiState>,
    Json(request): Json<LintRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let allow_overrides = request
        .allow_overrides
        .unwrap_or_else(|| runtime.engine.config().policy.allow_overrides);
    Ok(Json(json!({
        "warnings": lint_rule_set(&request.rules, allow_overrides)
    })))
}

#[derive(Debug, Deserialize)]
struct SimulateRequest {
    #[serde(default)]
    rules: Option<Vec<RuleConfig>>,
    #[serde(default)]
    policy: Option<PolicyConfig>,
    /// Optional candidate endpoint policies (e.g. previewing a new enrollment
    /// before writing it). When omitted the active endpoint policies are kept.
    #[serde(default)]
    endpoint_policies: Option<Vec<EndpointPolicyConfig>>,
    #[serde(default)]
    auto_block_confidence: Option<f32>,
    #[serde(default)]
    monitor_confidence: Option<f32>,
    #[serde(default)]
    detection_enabled: Option<bool>,
    /// recent_flows | fixture | pcap_job
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    sample_id: Option<String>,
    #[serde(default)]
    job_id: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

fn summarize_decision(decision: &Decision) -> Value {
    json!({
        "action": decision.action,
        "matched_rule": decision.matched_rule,
        "reason": decision.reason,
        "log": decision.log,
    })
}

fn simulate_flow(flow: &FlowSnapshot, active: &Rules, candidate: &Rules) -> Option<Value> {
    let ctx = select_rule_context(flow, active).ok()?;
    let current = active.evaluate_with_trace(&ctx);
    let proposed = candidate.evaluate_with_trace(&ctx);
    let changed = current.decision.action != proposed.decision.action;
    let rule_changed = current.decision.matched_rule != proposed.decision.matched_rule;
    Some(json!({
        "flow": {
            "id": flow.id,
            "client": flow.client,
            "server": flow.server,
            "protocol": flow.protocol,
            "transport": flow.protocol,
            "protocols": flow.detected_protocols,
            "findings": flow.findings,
            "sni": flow.sni,
            "tls_ja3": flow.tls_ja3,
            "tls_ja3s": flow.tls_ja3s,
            "tls_ja4": flow.tls_ja4,
            "quic_ja4": flow.quic_ja4,
            "confidence": flow.confidence,
            "bytes": flow.total_bytes,
            "current_action": flow.action,
            "current_blocked": flow.blocked,
        },
        "current": summarize_decision(&current.decision),
        "candidate": summarize_decision(&proposed.decision),
        "changed": changed,
        "rule_changed": rule_changed,
        "candidate_trace": proposed.steps,
        "current_trace": current.steps,
    }))
}

async fn simulate(
    State(state): State<ApiState>,
    Json(request): Json<SimulateRequest>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let engine = runtime.engine.clone();
    let pcap = runtime.pcap.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let current = engine.config();
        let mut candidate_config = (*current).clone();
        if let Some(rules) = request.rules {
            candidate_config.rules = rules;
        }
        if let Some(policy) = request.policy {
            candidate_config.policy = policy;
        }
        if let Some(endpoint_policies) = request.endpoint_policies {
            candidate_config.endpoint_policies = endpoint_policies;
        }
        if let Some(value) = request.auto_block_confidence {
            candidate_config.general.auto_block_confidence = value;
        }
        if let Some(value) = request.monitor_confidence {
            candidate_config.general.monitor_confidence = value;
        }
        if let Some(value) = request.detection_enabled {
            candidate_config.detection.enabled = value;
        }
        let issues = candidate_config.issues();
        if !issues.is_empty() {
            return Err(ApiError::unprocessable(
                "draft policy is invalid",
                json!({"issues": issues}),
            ));
        }
        let candidate_rules = Rules::from_config(&candidate_config)
            .map_err(|err| ApiError::unprocessable("draft policy could not compile", json!({"issues": [{"field": "rules", "message": format!("{err:#}")}]})))?;
        let active_rules = engine.rules().snapshot().rules.clone();
        let source = request.source.unwrap_or_else(|| "recent_flows".to_string());
        if !matches!(source.as_str(), "recent_flows" | "fixture" | "pcap_job") {
            return Err(ApiError::bad_request(format!(
                "unknown simulation source {source:?}; expected recent_flows, fixture or pcap_job"
            )));
        }
        let limit = request.limit.unwrap_or(200).clamp(1, 1_000);
        let flows: Vec<FlowSnapshot> = match source.as_str() {
            "fixture" => {
                let sample_id = request.sample_id.as_deref().unwrap_or("benign-tls");
                let sample = crate::samples::find(sample_id)
                    .ok_or_else(|| ApiError::not_found(format!("sample capture {sample_id:?} not found")))?;
                let report = crate::inspect::inspect_bytes(
                    sample.bytes,
                    sample.name,
                    candidate_config.clone(),
                    limit,
                )
                .map_err(|err| ApiError::bad_request(format!("capture replay failed: {err:#}")))?;
                // Re-classify with the candidate rules on the recorded flows so
                // simulation and live evaluation use identical finding context.
                report.flows
            }
            "pcap_job" => {
                let job_id = request
                    .job_id
                    .as_deref()
                    .ok_or_else(|| ApiError::bad_request("job_id is required for pcap_job simulation"))?;
                let detail = pcap
                    .get(job_id)
                    .ok_or_else(|| ApiError::not_found(format!("pcap job {job_id:?} not found")))?;
                let report = detail
                    .report
                    .ok_or_else(|| ApiError::conflict("pcap job has no completed report yet"))?;
                report.flows.iter().take(limit).cloned().collect()
            }
            _ => engine.flows().snapshots(limit),
        };
        let evaluated = flows.len();
        let mut items: Vec<Value> = flows
            .iter()
            .filter_map(|flow| simulate_flow(flow, &active_rules, &candidate_rules))
            .collect();
        let changed_count = items
            .iter()
            .filter(|item| item["changed"].as_bool().unwrap_or(false))
            .count();
        let rule_changed_count = items
            .iter()
            .filter(|item| item["rule_changed"].as_bool().unwrap_or(false))
            .count();
        let truncated = items.len() > 200;
        items.truncate(200);
        Ok(json!({
            "source": source,
            "evaluated": evaluated,
            "changed": changed_count,
            "rule_changed": rule_changed_count,
            "truncated": truncated,
            "items": items,
            "lint": lint_rule_set(&candidate_config.rules, candidate_config.policy.allow_overrides),
            "candidate": {
                "rule_count": candidate_config.rules.len(),
                "endpoint_policy_count": candidate_config.endpoint_policies.len(),
                "allow_overrides": candidate_config.policy.allow_overrides,
                "default_action": candidate_config.policy.default_action,
                "auto_block_confidence": candidate_config.general.auto_block_confidence,
                "monitor_confidence": candidate_config.general.monitor_confidence,
            },
            "what_this_does_not_prove": [
                "Simulation evaluates only the observed flows in this sample window, fixture or capture.",
                "It does not predict traffic that has not been observed.",
                "Fixture traffic is synthetic and is not evidence of Internet-wide accuracy."
            ],
        }))
    })
    .await
    .map_err(|err| ApiError::internal(format!("simulation task failed: {err}")))??;
    Ok(Json(result))
}

async fn catalog(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let _ = require_runtime(&state).ok();
    let registry = crate::protocols::registry::catalog_json();
    let protocols = crate::protocols::registry::ids();
    Ok(Json(json!({
        "actions": ["allow", "drop", "reject", "log", "monitor"],
        "transports": ["tcp", "udp", "icmp", "icmpv6", "ip-50"],
        "directions": ["either", "client_to_server", "server_to_client"],
        "protocols": protocols,
        "protocol_registry": registry,
        "legacy_aliases": crate::protocols::registry::legacy_aliases_json(),
        "proxy_coverage": crate::protocols::coverage::catalog_json(),
        "categories": ["proxy", "proxy_transport", "obfuscation", "encrypted", "http", "dns"],
        "finding_fields": [
            "protocol", "family", "category", "observed_layer", "direction",
            "handshake_stage", "evidence_strength", "confidence", "score",
            "reason_codes", "limitation", "time_first_seen_ms",
            "auto_action_eligible", "evidence"
        ],
        "match_semantics": {
            "finding_scoped": "When protocols or categories are set, one finding must satisfy the protocol selector, category selector and min/max confidence together.",
            "legacy": "Rules without protocol/category selectors compare min/max confidence to the flow-level maximum and never borrow a finding confidence for a protocol claim.",
            "endpoint_policies": "Explicit operator-supplied endpoint deny with scope, source, destination CIDRs/ports, optional TCP/UDP transport selector, owner, provenance and expiry; separate from protocol detection and earns no protocol-detection credit. Global allowlist and ALLOW rules (when allow_overrides is on) take precedence."
        },
        "endpoint_policy_fields": [
            {"key": "id", "type": "string"},
            {"key": "description", "type": "string"},
            {"key": "enabled", "type": "bool"},
            {"key": "action", "type": "enum", "values": ["drop", "reject"]},
            {"key": "dst_cidrs", "type": "cidr_list"},
            {"key": "dst_ports", "type": "port_list"},
            {"key": "transports", "type": "enum_list", "values": ["tcp", "udp"], "help": "Empty/omitted = any transport (backwards compatible)"},
            {"key": "src_cidrs", "type": "cidr_list"},
            {"key": "source", "type": "string"},
            {"key": "owner", "type": "string"},
            {"key": "scope", "type": "string"},
            {"key": "created_ms", "type": "u64"},
            {"key": "expires_ms", "type": "u64_nullable"},
            {"key": "reason", "type": "string"}
        ],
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

#[derive(Serialize)]
struct EndpointPoliciesDoc<'a> {
    endpoint_policies: &'a [EndpointPolicyConfig],
}

fn set_endpoint_policies_in_doc(
    doc: &mut DocumentMut,
    policies: &[EndpointPolicyConfig],
) -> Result<(), ApiError> {
    let serialized = toml::to_string(&EndpointPoliciesDoc {
        endpoint_policies: policies,
    })
    .map_err(|err| ApiError::internal(format!("serialize endpoint policies: {err}")))?;
    let parsed: DocumentMut = serialized
        .parse()
        .map_err(|err| ApiError::internal(format!("parse serialized endpoint policies: {err}")))?;
    match parsed.get("endpoint_policies") {
        Some(item) => doc["endpoint_policies"] = item.clone(),
        None => {
            doc.remove("endpoint_policies");
        }
    }
    Ok(())
}

async fn list_endpoint_policies(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let snapshot = runtime.engine.rules().snapshot();
    let config = runtime.engine.config();
    let stats: BTreeMap<String, crate::rules::EndpointPolicyStatView> = snapshot
        .rules
        .endpoint_policy_stats()
        .into_iter()
        .map(|stat| (stat.id.clone(), stat))
        .collect();
    let now = crate::flow::unix_ms();
    let enforcement_active = runtime.engine.enforcement_active();
    let mode = runtime.engine.mode().to_string();
    let dry_run = runtime.engine.dry_run();
    let policies: Vec<Value> = config
        .endpoint_policies
        .iter()
        .map(|policy| {
            let expired = policy.expires_ms.is_some_and(|expires| now > expires);
            let status = if !policy.enabled {
                "disabled"
            } else if expired {
                "expired"
            } else {
                "active"
            };
            let mut value = serde_json::to_value(policy).unwrap_or_else(|_| json!({}));
            value["state"] = json!(status);
            let stat = stats.get(&policy.id);
            value["hits"] = json!(stat.map(|s| s.hits).unwrap_or(0));
            value["matched_flows"] = json!(stat.map(|s| s.matched_flows).unwrap_or(0));
            value["blocked_flows"] = json!(stat.map(|s| s.blocked_flows).unwrap_or(0));
            value["would_block_flows"] = json!(stat.map(|s| s.would_block_flows).unwrap_or(0));
            value["last_hit_ms"] = json!(stat.and_then(|s| s.last_hit_ms));
            value["enforcement_active"] = json!(enforcement_active);
            value
        })
        .collect();
    Ok(Json(json!({
        "policies": policies,
        "now_ms": now,
        "mode": mode,
        "dry_run": dry_run,
        "enforcement_active": enforcement_active,
        "semantics": "Operator-supplied endpoint deny (TCP/UDP, IPv4/IPv6, optional source/port/transport scope, expiry and rollback). This earns no protocol-detection credit; blocked_flows counts actual enforced drops while would_block_flows counts monitor/dry-run outcomes. scope/source/owner/expiry/rollback are recorded in the audit trail.",
    })))
}

async fn create_endpoint_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Json(policy): Json<EndpointPolicyConfig>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    if config
        .endpoint_policies
        .iter()
        .any(|existing| existing.id == policy.id)
    {
        return Err(ApiError::conflict(format!(
            "endpoint policy {:?} already exists",
            policy.id
        )));
    }
    let mut policy = policy;
    if policy.created_ms == 0 {
        policy.created_ms = crate::flow::unix_ms();
    }
    config.endpoint_policies.push(policy);
    let mut doc = current_document(&runtime)?;
    set_endpoint_policies_in_doc(&mut doc, &config.endpoint_policies)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    runtime.audit.record(
        &auth.actor,
        "endpoint_policy.enroll",
        config
            .endpoint_policies
            .last()
            .map(|policy| policy.id.clone())
            .unwrap_or_default(),
        format!(
            "enrolled endpoint deny scope={} owner={} source={} transports={} dst_ports={} expires_ms={:?}",
            config
                .endpoint_policies
                .last()
                .map(|p| p.scope.as_str())
                .unwrap_or(""),
            config
                .endpoint_policies
                .last()
                .map(|p| p.owner.as_str())
                .unwrap_or(""),
            config
                .endpoint_policies
                .last()
                .map(|p| p.source.as_str())
                .unwrap_or(""),
            config
                .endpoint_policies
                .last()
                .map(|p| if p.transports.is_empty() {
                    "any".to_string()
                } else {
                    p.transports.join(",")
                })
                .unwrap_or_default(),
            config
                .endpoint_policies
                .last()
                .map(|p| p
                    .dst_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(","))
                .unwrap_or_default(),
            config.endpoint_policies.last().and_then(|p| p.expires_ms)
        ),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "message": "endpoint policy enrolled",
        "outcome": outcome,
        "policies": runtime.engine.config().endpoint_policies,
    })))
}

async fn update_endpoint_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
    Json(mut policy): Json<EndpointPolicyConfig>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    let Some(index) = config
        .endpoint_policies
        .iter()
        .position(|existing| existing.id == id)
    else {
        return Err(ApiError::not_found(format!(
            "endpoint policy {id:?} not found"
        )));
    };
    if policy.id != id {
        return Err(ApiError::bad_request(
            "endpoint policy id in body must match the path id",
        ));
    }
    if policy.created_ms == 0 {
        policy.created_ms = config.endpoint_policies[index].created_ms;
    }
    config.endpoint_policies[index] = policy;
    let mut doc = current_document(&runtime)?;
    set_endpoint_policies_in_doc(&mut doc, &config.endpoint_policies)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    runtime.audit.record(
        &auth.actor,
        "endpoint_policy.update",
        &id,
        format!(
            "updated endpoint deny enabled={} action={} transports={} dst_ports={} expires_ms={:?}",
            config.endpoint_policies[index].enabled,
            config.endpoint_policies[index].action,
            if config.endpoint_policies[index].transports.is_empty() {
                "any".to_string()
            } else {
                config.endpoint_policies[index].transports.join(",")
            },
            config.endpoint_policies[index]
                .dst_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(","),
            config.endpoint_policies[index].expires_ms
        ),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "message": "endpoint policy updated",
        "outcome": outcome,
        "policies": runtime.engine.config().endpoint_policies,
    })))
}

async fn delete_endpoint_policy(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = require_runtime(&state)?;
    let expected_version = runtime.config_revision();
    let mut config = (*runtime.engine.config()).clone();
    let before = config.endpoint_policies.len();
    config.endpoint_policies.retain(|policy| policy.id != id);
    if config.endpoint_policies.len() == before {
        return Err(ApiError::not_found(format!(
            "endpoint policy {id:?} not found"
        )));
    }
    let mut doc = current_document(&runtime)?;
    set_endpoint_policies_in_doc(&mut doc, &config.endpoint_policies)?;
    let outcome = runtime
        .apply_config_text(
            &doc.to_string(),
            Some(expected_version),
            &auth.actor,
            auth.remote.clone(),
        )
        .map_err(map_apply_error)?;
    runtime.audit.record(
        &auth.actor,
        "endpoint_policy.rollback",
        &id,
        "endpoint policy removed (rollback)".to_string(),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({
        "message": "endpoint policy removed (rollback)",
        "outcome": outcome,
        "policies": runtime.engine.config().endpoint_policies,
    })))
}

async fn samples(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let _ = require_runtime(&state).ok();
    Ok(Json(json!({"samples": crate::samples::summaries()})))
}

#[allow(dead_code)]
fn _response_placeholder(_: Response, _: StatusCode) {}

#[allow(dead_code)]
fn _item_placeholder(_: Item, _: TomlValue) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_and_unredacts_pihole_password() {
        let table = r#"
[integrations.pihole]
enabled = true
url = "https://pihole.example.local"
password = "pihole-super-secret"
"#;
        let redacted = redact_config_text(table).unwrap();
        assert!(!redacted.contains("pihole-super-secret"));
        assert!(redacted.contains(REDACTED));
        let restored = unredact_config_text(&redacted, None, Some("file-pihole-secret"));
        assert!(restored.contains("file-pihole-secret"));
        assert!(!restored.contains(REDACTED));
        let removed = unredact_config_text(&redacted, None, None);
        assert!(!removed.contains("password"));
        assert!(!removed.contains(REDACTED));

        let inline = r#"integrations = { pihole = { enabled = true, url = "https://pihole.example.local", password = "pihole-super-secret" } }"#;
        let redacted = redact_config_text(inline).unwrap();
        assert!(!redacted.contains("pihole-super-secret"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn redacts_table_and_inline_table_tokens() {
        let table = "[api]\ntoken = \"super-secret\"\n";
        let redacted = redact_config_text(table).unwrap();
        assert!(!redacted.contains("super-secret"));
        assert!(redacted.contains(REDACTED));

        let inline = "api = { token = \"super-secret\", bind = \"127.0.0.1:8787\" }\n";
        let redacted = redact_config_text(inline).unwrap();
        assert!(!redacted.contains("super-secret"));
        assert!(redacted.contains(REDACTED));
    }

    #[test]
    fn unredacts_with_file_token_not_effective_env_token() {
        let raw = "[api]\ntoken = \"__AXION_REDACTED__\"\nbind = \"127.0.0.1:8787\"\n";
        let restored = unredact_config_text(raw, Some("file-secret"), None);
        assert!(restored.contains("file-secret"));
        assert!(!restored.contains(REDACTED));

        let inline = "api = { token = \"__AXION_REDACTED__\" }\n";
        let restored = unredact_config_text(inline, Some("file-secret"), None);
        assert!(restored.contains("file-secret"));

        let removed = unredact_config_text(raw, None, None);
        assert!(!removed.contains("token"));
    }

    #[test]
    fn invalid_toml_fails_closed_when_redacting() {
        let error = redact_config_text("api = { token = \"fixture-secret\"")
            .unwrap_err()
            .to_string();
        assert_eq!(error, "invalid TOML configuration document");
    }
}
