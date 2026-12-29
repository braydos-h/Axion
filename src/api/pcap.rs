//! PCAP Lab endpoints: bounded uploads, sample jobs, listing and lifecycle.

use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::pcap_jobs::{PcapJobDetail, PcapJobSummary};

use super::{ApiError, ApiState, AuthInfo};

/// Hard cap for browser uploads. Larger captures should be analysed from the
/// CLI (`axion inspect --pcap ...`).
pub const MAX_PCAP_UPLOAD: usize = 64 * 1024 * 1024;
const PCAP_UPLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);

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
    let (upload, file) = runtime
        .pcap
        .begin_upload()
        .map_err(|err| ApiError::bad_request(format!("{err:#}")))?;
    let mut file = tokio::fs::File::from_std(file);
    let (filename, written) =
        tokio::time::timeout(PCAP_UPLOAD_TIMEOUT, read_upload(&mut multipart, &mut file))
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "capture upload took too long",
                    "upload_timeout",
                )
            })??;
    drop(file);
    let config = (*runtime.engine.config()).clone();
    let summary = runtime
        .pcap
        .submit_upload(upload, filename, config)
        .map_err(|err| ApiError::bad_request(format!("{err:#}")))?;
    runtime.audit.record(
        &auth.actor,
        "pcap.upload",
        &summary.name,
        format!("queued capture analysis ({} bytes)", written),
        "ok",
        auth.remote.clone(),
    );
    Ok(Json(summary))
}

async fn read_upload(
    multipart: &mut Multipart,
    file: &mut tokio::fs::File,
) -> Result<(String, usize), ApiError> {
    let mut filename = None;
    let mut written: usize = 0;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|err| ApiError::bad_request(format!("invalid multipart upload: {err}")))?
    {
        if field.name() != Some("file") && field.file_name().is_none() {
            continue;
        }
        if filename.is_some() {
            return Err(ApiError::bad_request(
                "upload exactly one capture file per job",
            ));
        }
        filename = Some(field.file_name().unwrap_or("upload.pcap").to_string());
        while let Some(chunk) = field.chunk().await.map_err(|err| {
            ApiError::bad_request(format!("could not read uploaded capture: {err}"))
        })? {
            written = written.saturating_add(chunk.len());
            if written > MAX_PCAP_UPLOAD {
                return Err(ApiError::payload_too_large(format!(
                    "capture exceeds the {} MiB upload limit",
                    MAX_PCAP_UPLOAD / (1024 * 1024)
                )));
            }
            file.write_all(&chunk)
                .await
                .map_err(|err| ApiError::internal(format!("write upload: {err}")))?;
        }
    }
    let Some(filename) = filename else {
        return Err(ApiError::bad_request(
            "multipart field 'file' with a pcap/pcapng upload is required",
        ));
    };
    if written == 0 {
        return Err(ApiError::bad_request("uploaded capture is empty"));
    }
    file.flush()
        .await
        .map_err(|err| ApiError::internal(format!("flush upload: {err}")))?;
    Ok((filename, written))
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
