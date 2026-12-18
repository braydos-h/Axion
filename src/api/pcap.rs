//! PCAP Lab endpoints: bounded uploads, sample jobs, listing and lifecycle.

use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::pcap_jobs::{PcapJobDetail, PcapJobSummary};

use super::{ApiError, ApiState, AuthInfo};

/// Hard cap for browser uploads. Larger captures should be analysed from the
/// CLI (`axion inspect --pcap ...`).
pub const MAX_PCAP_UPLOAD: usize = 64 * 1024 * 1024;

pub(crate) fn router() -> Router<ApiState> {
    let upload = Router::new()
        .route("/api/v1/pcap/jobs", post(upload_job))
        .layer(DefaultBodyLimit::max(MAX_PCAP_UPLOAD + 1024 * 1024));
    Router::new()
        .merge(upload)
        .route("/api/v1/pcap/jobs", get(list_jobs))
        .route("/api/v1/pcap/jobs/{id}", get(get_job).delete(delete_job))
        .route("/api/v1/pcap/jobs/{id}/cancel", post(cancel_job))
        .route("/api/v1/pcap/samples/{id}", post(sample_job))
}

async fn upload_job(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    mut multipart: Multipart,
) -> Result<Json<PcapJobSummary>, ApiError> {
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("PCAP Lab requires the full runtime"))?;
    let path = runtime
        .pcap
        .new_upload_path()
        .map_err(ApiError::from_anyhow)?;
    let mut file = tokio::fs::File::create(&path)
        .await
        .map_err(|err| ApiError::internal(format!("create upload file: {err}")))?;
    let mut filename: Option<String> = None;
    let mut written: usize = 0;
    let mut failed: Option<ApiError> = None;
    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(err) => {
                failed = Some(ApiError::bad_request(format!(
                    "invalid multipart upload: {err}"
                )));
                break;
            }
        };
        let field_name = field.name().unwrap_or("").to_string();
        if field_name != "file" && field.file_name().is_none() {
            continue;
        }
        if filename.is_some() {
            failed = Some(ApiError::bad_request(
                "upload exactly one capture file per job",
            ));
            break;
        }
        filename = Some(field.file_name().unwrap_or("upload.pcap").to_string());
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    written = written.saturating_add(chunk.len());
                    if written > MAX_PCAP_UPLOAD {
                        failed = Some(ApiError::payload_too_large(format!(
                            "capture exceeds the {} MiB upload limit",
                            MAX_PCAP_UPLOAD / (1024 * 1024)
                        )));
                        break;
                    }
                    if let Err(err) = file.write_all(&chunk).await {
                        failed = Some(ApiError::internal(format!("write upload: {err}")));
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    failed = Some(ApiError::bad_request(format!(
                        "could not read uploaded capture: {err}"
                    )));
                    break;
                }
            }
        }
        if failed.is_some() {
            break;
        }
    }
    let _ = file.flush().await;
    drop(file);
    if let Some(err) = failed {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(err);
    }
    let Some(filename) = filename else {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(ApiError::bad_request(
            "multipart field 'file' with a pcap/pcapng upload is required",
        ));
    };
    if written == 0 {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(ApiError::bad_request("uploaded capture is empty"));
    }
    let config = (*runtime.engine.config()).clone();
    let summary = match runtime.pcap.submit(path.clone(), filename.clone(), config) {
        Ok(summary) => summary,
        Err(err) => {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(ApiError::bad_request(format!("{err:#}")));
        }
    };
    runtime.audit.record(
        &auth.actor,
        "pcap.upload",
        &filename,
        format!("queued capture analysis ({} bytes)", written),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(summary))
}

async fn sample_job(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
) -> Result<Json<PcapJobSummary>, ApiError> {
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("PCAP Lab requires the full runtime"))?;
    let sample = crate::samples::find(&id)
        .ok_or_else(|| ApiError::not_found(format!("sample capture {id:?} not found")))?;
    let config = (*runtime.engine.config()).clone();
    let summary = runtime
        .pcap
        .submit_bytes(sample.bytes, sample.name, config)
        .map_err(|err| ApiError::bad_request(format!("{err:#}")))?;
    runtime.audit.record(
        &auth.actor,
        "pcap.sample",
        sample.name,
        "queued embedded sample capture analysis",
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(summary))
}

async fn list_jobs(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("PCAP Lab requires the full runtime"))?;
    Ok(Json(json!({"jobs": runtime.pcap.list()})))
}

async fn get_job(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<PcapJobDetail>, ApiError> {
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("PCAP Lab requires the full runtime"))?;
    runtime
        .pcap
        .get(&id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("pcap job {id:?} not found")))
}

async fn cancel_job(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("PCAP Lab requires the full runtime"))?;
    if !runtime.pcap.cancel(&id) {
        return Err(ApiError::not_found(format!("pcap job {id:?} not found")));
    }
    runtime.audit.record(
        &auth.actor,
        "pcap.cancel",
        &id,
        "requested cancellation of PCAP analysis",
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({"cancelled": true, "id": id})))
}

async fn delete_job(
    State(state): State<ApiState>,
    Extension(auth): Extension<AuthInfo>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let runtime = state
        .runtime
        .clone()
        .ok_or_else(|| ApiError::forbidden("PCAP Lab requires the full runtime"))?;
    let deleted = runtime.pcap.delete(&id);
    if !deleted {
        return Err(ApiError::not_found(format!("pcap job {id:?} not found")));
    }
    runtime.audit.record(
        &auth.actor,
        "pcap.delete",
        &id,
        "deleted PCAP analysis and temporary upload",
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(json!({"deleted": true, "id": id})))
}
