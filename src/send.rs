// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Email8:MTA
// SPDX-License-Identifier: Apache-2.0

//! `POST /v1/send` - the service-to-service transactional send
//! (email8-mta DESIGN.md §4.1 "Transactional send").
//!
//! A platform service (Sentin8:Post) delivers a notification email without
//! being a mail client: the request carries the message inline (from, to,
//! subject, text/html) and the MTA builds the RFC 5322 message, signs it
//! with the env's active DKIM key, and enqueues it through the SAME queue
//! writer the SMTP submission path uses. The delivery queue, retries, DSN,
//! expiry and outbound relay are unchanged.
//!
//! Authentication is the M2M workload certificate with the granular
//! `email8:message:send` scope - deliberately NOT the user-mail submission
//! scope, so a workload cannot impersonate a mailbox owner. The tenant
//! rides `x-sentin8-target-env-id` (the platform tenancy contract).

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::server::AppState;

/// A transactional send request (service-to-service; one message per call).
#[derive(Debug, Clone, Deserialize, Serialize, utoipa::ToSchema)]
pub struct SendRequest {
    /// Sender address; its domain must be an enabled mail domain of the
    /// env with an active DKIM key (`email8_sender_address_rejected` 403
    /// otherwise).
    pub from: String,
    /// Optional display name for the From header.
    #[serde(default)]
    pub from_name: Option<String>,
    /// One or more recipient addresses.
    pub to: Vec<String>,
    /// Optional Reply-To address.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Subject line.
    pub subject: String,
    /// Plain-text body (at least one of text/html is required).
    #[serde(default)]
    pub text: Option<String>,
    /// HTML body (at least one of text/html is required).
    #[serde(default)]
    pub html: Option<String>,
    /// Category the message belongs to (`transaction|security|marketing|system`
    /// - carried into the queue metadata for audit and reporting).
    #[serde(default = "default_category")]
    pub category: String,
    /// Additional RFC 5322 headers (allow-listed: Reply-To, List-Unsubscribe,
    /// Auto-Submitted are accepted; anything that could forge routing is
    /// refused).
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    /// Caller-supplied dedupe key. A repeat of the same key for the same
    /// env returns the original message id (effectively-once).
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Free-form caller metadata, stored on the queue row.
    #[serde(default)]
    pub metadata: serde_json::Value,
}

fn default_category() -> String {
    "system".to_string()
}

/// A transactional send response.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SendResponse {
    /// The queued message id (correlation id for delivery events).
    pub id: Uuid,
    /// The queue message id.
    pub queue_id: Uuid,
    /// When the message was accepted.
    pub accepted_at: chrono::DateTime<Utc>,
}

/// Refused RFC 5322 headers: anything that could rewrite routing or
/// identity. The caller may set only the additive headers below.
const ALLOWED_EXTRA_HEADERS: &[&str] = &["Reply-To", "List-Unsubscribe", "Auto-Submitted"];

/// Build the raw RFC 5322 message from the request fields.
///
/// Kept as a pure function so the wire shape is testable without a DB: the
/// endpoint's contract is "we build the message, the caller never sees MIME".
///
/// # Errors
/// Returns a message when the From address is malformed or neither body is
/// present (a 400 at the endpoint).
pub fn build_message(req: &SendRequest, message_id: &str) -> Result<Vec<u8>, String> {
    let from = req.from.trim();
    if !from.contains('@') {
        return Err("from must be an email address".to_string());
    }
    if req.to.is_empty() {
        return Err("at least one recipient is required".to_string());
    }
    let text = req.text.as_deref().unwrap_or("");
    let html = req.html.as_deref().unwrap_or("");
    if text.is_empty() && html.is_empty() {
        return Err("at least one of text or html is required".to_string());
    }
    for name in req.headers.keys() {
        if !ALLOWED_EXTRA_HEADERS
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
        {
            return Err(format!("header {name} is not allowed"));
        }
    }

    let from_header = match req.from_name.as_deref().filter(|n| !n.is_empty()) {
        Some(name) => format!("{name} <{from}>"),
        None => from.to_string(),
    };
    let mut out = String::new();
    out.push_str(&format!("From: {from_header}\r\n"));
    out.push_str(&format!("To: {}\r\n", req.to.join(", ")));
    if let Some(reply_to) = req.reply_to.as_deref().filter(|r| !r.is_empty()) {
        out.push_str(&format!("Reply-To: {reply_to}\r\n"));
    }
    out.push_str(&format!("Subject: {}\r\n", header_safe(&req.subject)));
    out.push_str(&format!("Date: {}\r\n", Utc::now().to_rfc2822()));
    out.push_str(&format!("Message-ID: {message_id}\r\n"));
    out.push_str("Auto-Submitted: auto-generated\r\n");
    for (name, value) in &req.headers {
        out.push_str(&format!("{name}: {}\r\n", header_safe(value)));
    }

    if !html.is_empty() && !text.is_empty() {
        let boundary = format!("e8-{}", Uuid::new_v4().simple());
        out.push_str("MIME-Version: 1.0\r\n");
        out.push_str(&format!(
            "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n"
        ));
        out.push_str("\r\n");
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
        out.push_str(text);
        out.push_str("\r\n");
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str("Content-Type: text/html; charset=utf-8\r\n");
        out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
        out.push_str(html);
        out.push_str("\r\n");
        out.push_str(&format!("--{boundary}--\r\n"));
    } else if !html.is_empty() {
        out.push_str("MIME-Version: 1.0\r\n");
        out.push_str("Content-Type: text/html; charset=utf-8\r\n");
        out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
        out.push_str(html);
    } else {
        out.push_str("MIME-Version: 1.0\r\n");
        out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
        out.push_str(text);
    }
    Ok(out.into_bytes())
}

/// Strip CR/LF from a header value so a caller cannot inject headers.
fn header_safe(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

/// Resolve the tenant for this request.
///
/// The platform tenancy contract (`x-sentin8-target-env-id`) is mandatory:
/// a transactional send is always addressed to one tenant, and a request
/// that cannot resolve one is rejected, never defaulted.
fn require_env(headers: &HeaderMap) -> Result<Uuid, (StatusCode, String)> {
    headers
        .get("x-sentin8-target-env-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "missing or invalid tenant context (x-sentin8-target-env-id)".to_string(),
        ))
}

/// Validate the sender: the address domain must be an enabled mail domain
/// of the env AND have an active DKIM key. Returns the domain on success.
async fn validate_sender(
    state: &AppState,
    env_id: Uuid,
    from: &str,
) -> Result<String, (StatusCode, String)> {
    let domain = from.rsplit('@').next().unwrap_or("").to_ascii_lowercase();
    if domain.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "sender address has no domain".to_string(),
        ));
    }
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    // Domain must be enabled for this env.
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT is_enabled FROM email8.domains WHERE env_id = $1 AND lower(name) = $2",
    )
    .bind(env_id)
    .bind(&domain)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(enabled) = enabled else {
        return Err((
            StatusCode::FORBIDDEN,
            format!("email8_domain_not_found: sender domain {domain} is not a mail domain of this environment"),
        ));
    };
    if !enabled {
        return Err((
            StatusCode::FORBIDDEN,
            format!("email8_sender_address_rejected: sender domain {domain} is disabled"),
        ));
    }
    // An active DKIM key is the prerequisite for signing.
    let has_key: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM email8.dkim_keys \
            WHERE env_id = $1 AND lower(domain) = $2 AND stage = 'active')",
    )
    .bind(env_id)
    .bind(&domain)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !has_key {
        return Err((
            StatusCode::FORBIDDEN,
            format!("email8_dkim_key_not_found: no active DKIM key for sender domain {domain}"),
        ));
    }
    Ok(domain)
}

/// `POST /v1/send` - transactional service-to-service email.
///
/// # Errors
///
/// 400 when the tenant or message is invalid, 401 when the caller is not an
/// enrolled workload, 403 when the workload lacks `email8:message:send` or
/// the sender domain is not signable, 402 when the queue is full.
#[utoipa::path(
    post,
    operation_id = "email8.message.send",
    path = "/v1/send",
    request_body = SendRequest,
    responses(
        (status = 202, description = "Queued", body = SendResponse),
        (status = 400, description = "Invalid message or tenant"),
        (status = 401, description = "Certificate workload not enrolled"),
        (status = 403, description = "Missing email8:message:send scope or sender domain refused"),
        (status = 402, description = "Queue full"),
    ),
    security(("email8:message:send" = [])),
    tag = "email8-mta",
)]
pub async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SendRequest>,
) -> Result<(StatusCode, Json<SendResponse>), (StatusCode, String)> {
    // Workload-certificate identity ONLY: a transactional send is a machine
    // operation. A bearer caller has no business here (users submit through
    // the mailbox path).
    let identity =
        sentin8::auth::client::resolve_workload_identity(&state.workload_registry, &headers)
            .await?
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "POST /v1/send requires an enrolled workload certificate".to_string(),
            ))?;
    let env_id = require_env(&headers)?;
    let auth = sentin8::auth::client::AuthContext::from_workload(identity, Some(env_id));
    sentin8::shell::policy::require(
        &state.core.admin.policy,
        &auth,
        &headers,
        sentin8::shield::EvalTarget::new("email8:message:send"),
    )
    .await?;

    let domain = validate_sender(&state, env_id, &req.from).await?;
    let message_id = match req.idempotency_key.as_deref().filter(|k| !k.is_empty()) {
        Some(key) => format!("<{}@{}>", stable_message_id(env_id, key), domain),
        None => format!("<{}@{}>", Uuid::new_v4(), domain),
    };

    // Idempotency: a repeat of the same key for the same env returns the
    // original queue row (the caller's retry is a no-op, not a second
    // message).
    if let Some(key) = req.idempotency_key.as_deref().filter(|k| !k.is_empty()) {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        let existing: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM email8.queue_messages \
              WHERE env_id = $1 AND metadata->>'idempotency_key' = $2 \
              ORDER BY created_at LIMIT 1",
        )
        .bind(env_id)
        .bind(key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if let Some(queue_id) = existing {
            tracing::info!(queue_id = %queue_id, "email8:mta: send replayed (idempotent)");
            return Ok((
                StatusCode::OK,
                Json(SendResponse {
                    id: queue_id,
                    queue_id,
                    accepted_at: Utc::now(),
                }),
            ));
        }
    }

    let mut raw = build_message(&req, &message_id).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    // DKIM-sign the built message with the env's active key for the sender
    // domain (same signer loader and header injection the SMTP path uses -
    // the envelope domain signs its own mail).
    if let Ok(mut tx) = state.pool.begin().await {
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        if let Ok(signers) = crate::dkim_manager::load_active_signers(&mut tx, env_id).await {
            let _ = tx.commit().await;
            let blocks = crate::dkim_manager::sign_message(&signers, &domain, &raw);
            for block in blocks {
                let header_text = block.trim_end_matches("\r\n").to_string();
                let header_line = format!("{header_text}\r\n");
                let sep = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| p + 2)
                    .unwrap_or(raw.len());
                let mut signed = Vec::with_capacity(header_line.len() + raw.len());
                signed.extend_from_slice(&raw[..sep]);
                signed.extend_from_slice(header_line.as_bytes());
                signed.extend_from_slice(&raw[sep..]);
                raw = signed;
            }
        }
    }

    let mut metadata = req.metadata.clone();
    if !metadata.is_object() {
        metadata = serde_json::json!({});
    }
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert("category".into(), serde_json::json!(req.category));
        if let Some(key) = req.idempotency_key.as_deref().filter(|k| !k.is_empty()) {
            obj.insert("idempotency_key".into(), serde_json::json!(key));
        }
        obj.insert("message_id".into(), serde_json::json!(message_id));
    }

    // Enqueue through the SAME queue writer the SMTP/JMAP paths use: quota,
    // blob put-if-absent, message + recipients + one due event, outbox event
    // - all unchanged. `authenticated = true` so quotas and the pipeline
    // treat this as our own outbound mail; `sender = None` because there is
    // no mailbox owner to file a Sent copy for.
    let queue_id = state
        .queue_writer
        .enqueue_with_spam(
            &env_id,
            &req.from.trim().to_ascii_lowercase(),
            &req.to
                .iter()
                .map(|r| r.trim().to_string())
                .collect::<Vec<_>>(),
            &raw,
            true,
            None,
            None,
        )
        .await
        .map_err(|e| {
            if e.contains("quota") || e.contains("Mail system full") {
                (StatusCode::PAYMENT_REQUIRED, e)
            } else {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("enqueue failed: {e}"),
                )
            }
        })?;

    // Record the caller metadata on the queue row (the writer stores the
    // sender-binding metadata; the caller's fields ride the same column).
    if let Ok(mut tx) = state.pool.begin().await {
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        let _ = sqlx::query(
            "UPDATE email8.queue_messages SET metadata = metadata || $2::jsonb WHERE id = $1",
        )
        .bind(queue_id)
        .bind(serde_json::Value::Object(
            metadata.as_object().cloned().unwrap_or_default(),
        ))
        .execute(&mut *tx)
        .await;
        let _ = tx.commit().await;
    }

    tracing::info!(queue_id = %queue_id, env_id = %env_id, category = %req.category, "email8:mta: transactional send queued");
    Ok((
        StatusCode::ACCEPTED,
        Json(SendResponse {
            id: queue_id,
            queue_id,
            accepted_at: Utc::now(),
        }),
    ))
}

/// Deterministic message id from (env, idempotency key) so a retry of the
/// same request produces the same Message-ID.
fn stable_message_id(env_id: Uuid, key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(env_id.as_bytes());
    hasher.update(b"|");
    hasher.update(key.as_bytes());
    hex_encode(&hasher.finalize()[..16])
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> SendRequest {
        SendRequest {
            from: "no-reply@mail.acme.example".into(),
            from_name: Some("Acme".into()),
            to: vec!["user@example.com".into()],
            reply_to: None,
            subject: "Hello".into(),
            text: Some("Body".into()),
            html: None,
            category: "transaction".into(),
            headers: Default::default(),
            idempotency_key: Some("key-1".into()),
            metadata: serde_json::json!({}),
        }
    }

    #[test]
    fn builds_a_plain_message() {
        let raw = build_message(&req(), "<id@mail.acme.example>").expect("build");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(text.contains("From: Acme <no-reply@mail.acme.example>\r\n"));
        assert!(text.contains("To: user@example.com\r\n"));
        assert!(text.contains("Subject: Hello\r\n"));
        assert!(text.contains("Content-Type: text/plain; charset=utf-8"));
        assert!(text.ends_with("Body"));
    }

    #[test]
    fn builds_a_multipart_alternative_for_text_and_html() {
        let mut r = req();
        r.html = Some("<p>Body</p>".into());
        let raw = build_message(&r, "<id@mail.acme.example>").expect("build");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(text.contains("multipart/alternative"));
        assert!(text.contains("Content-Type: text/plain"));
        assert!(text.contains("Content-Type: text/html"));
    }

    #[test]
    fn rejects_a_message_with_no_body() {
        let mut r = req();
        r.text = None;
        assert!(build_message(&r, "<id@mail.acme.example>").is_err());
    }

    #[test]
    fn rejects_a_malformed_from() {
        let mut r = req();
        r.from = "no-at-sign".into();
        assert!(build_message(&r, "<id@mail.acme.example>").is_err());
    }

    #[test]
    fn rejects_disallowed_headers() {
        let mut r = req();
        r.headers.insert("Bcc".into(), "spy@example.com".into());
        assert!(build_message(&r, "<id@mail.acme.example>").is_err());
    }

    #[test]
    fn header_injection_is_neutralised() {
        let mut r = req();
        r.subject = "Hi\r\nBcc: spy@example.com".into();
        let raw = build_message(&r, "<id@mail.acme.example>").expect("build");
        let text = String::from_utf8(raw).expect("utf8");
        assert!(!text.contains("\r\nBcc:"));
    }

    #[test]
    fn idempotent_message_id_is_stable() {
        let env = Uuid::nil();
        assert_eq!(stable_message_id(env, "k"), stable_message_id(env, "k"));
        assert_ne!(
            stable_message_id(env, "k"),
            stable_message_id(Uuid::from_u128(1), "k")
        );
    }
}
