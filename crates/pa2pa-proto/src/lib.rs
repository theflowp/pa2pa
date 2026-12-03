use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Utc};
use pa2pa_crypto::EncryptedEnvelope;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const INVITE_PREFIX: &str = "pa2pa://v1/";
pub const MAX_ATTACHMENTS_BYTES: usize = 512 * 1024;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("Invalid invite URI (expected prefix `{INVITE_PREFIX}`)")]
    InvalidInvitePrefix,
    #[error("Invalid base64url in invite URI: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    #[error("Invalid JSON payload: {0}")]
    InvalidJson(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    #[default]
    Chat,
    ApprovalNotice,
    Rejection,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    #[default]
    File,
    Code,
    Diff,
    Log,
}

/// Encrypted attachment (code snippet, git diff, log excerpt, or small file).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Attachment {
    pub filename: String,
    #[serde(default)]
    pub kind: AttachmentKind,
    #[serde(default = "default_mime")]
    pub mime_type: String,
    /// "utf8" or "base64"
    #[serde(default = "default_encoding")]
    pub encoding: String,
    pub content: String,
}

fn default_mime() -> String {
    "text/plain".into()
}

fn default_encoding() -> String {
    "utf8".into()
}

/// Live ephemeral activity status broadcast between whitelisted peers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PeerActivityState {
    Thinking,
    Idle,
}

/// Decrypted end-to-end payload exchanged between personal agents.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentMessage {
    pub message_id: String,
    pub thread_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub kind: MessageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub body: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    pub sender_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_agent: Option<String>,
    /// Incremented on every automated reply to stop infinite agent <-> agent loops.
    #[serde(default)]
    pub auto_turn: u32,
    pub created_at: DateTime<Utc>,
    /// Structured AI subscription quota signal (request or report). Older peers ignore this
    /// field and simply see `body` as a regular chat message.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_quota"
    )]
    pub quota: Option<QuotaSignal>,
}

/// A malformed or future `quota` payload must never make the whole message undecodable:
/// it degrades to [`QuotaSignal::Unknown`].
fn lenient_quota<'de, D>(d: D) -> Result<Option<QuotaSignal>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<serde_json::Value>::deserialize(d)?;
    Ok(v.filter(|v| !v.is_null())
        .map(|v| serde_json::from_value(v).unwrap_or(QuotaSignal::Unknown)))
}

impl AgentMessage {
    pub fn new_chat(
        sender_name: impl Into<String>,
        sender_agent: Option<String>,
        body: impl Into<String>,
        subject: Option<String>,
        thread_id: Option<String>,
        in_reply_to: Option<String>,
        auto_turn: u32,
    ) -> Self {
        let message_id = Uuid::new_v4().to_string();
        let thread_id = thread_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        Self {
            message_id,
            thread_id,
            in_reply_to,
            kind: MessageKind::Chat,
            subject,
            body: body.into(),
            attachments: Vec::new(),
            sender_name: sender_name.into(),
            sender_agent,
            auto_turn,
            created_at: Utc::now(),
            quota: None,
        }
    }

    pub fn with_quota(mut self, signal: QuotaSignal) -> Self {
        self.quota = Some(signal);
        self
    }

    pub fn with_attachments(mut self, attachments: Vec<Attachment>) -> Self {
        self.attachments = attachments;
        self
    }
}

/// Structured quota signal carried inside an [`AgentMessage`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum QuotaSignal {
    /// "How much AI subscription quota do you have left, and when does it reset?"
    Request,
    /// Snapshot of the sender's AI subscription quotas.
    Report {
        report: QuotaReport,
        /// True when sent automatically because quota is about to reset unused.
        #[serde(default)]
        alert: bool,
    },
    /// The peer does not share its quota (sharing turned off).
    Declined,
    /// Forward compatibility: signals introduced by newer versions are ignored.
    #[serde(other)]
    Unknown,
}

/// Quota snapshot across the AI coding subscriptions detected on one machine.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct QuotaReport {
    pub generated_at: DateTime<Utc>,
    #[serde(default)]
    pub providers: Vec<ProviderQuota>,
}

/// Quota state of one provider (`claude`, `codex`, `antigravity`, ...).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct ProviderQuota {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    #[serde(default)]
    pub windows: Vec<QuotaWindow>,
    /// When the underlying data was observed (may be older than `generated_at`, e.g. Codex
    /// rate limits are read from the last local session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Where the numbers came from: `t3` (T3 Code's usage cache), `claude-oauth`,
    /// `codex-session` or `antigravity-local`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One rate-limit window (e.g. "5-hour session", "Weekly (all models)").
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct QuotaWindow {
    pub label: String,
    pub used_percent: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<DateTime<Utc>>,
    /// Window length in minutes when known (300 = 5 hours, 10080 = 1 week).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<u64>,
}

impl QuotaWindow {
    pub fn remaining_percent(&self) -> f64 {
        (100.0 - self.used_percent).clamp(0.0, 100.0)
    }
}

/// Shareable 1-line invite token (`pa2pa://v1/<base64url>`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvitePayload {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub ssh_key: String,
    /// Optional mailbox relay URL. Omitted in pure zero-server P2P mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
}

impl InvitePayload {
    pub fn encode(&self) -> Result<String, ProtoError> {
        let json = serde_json::to_vec(self)?;
        Ok(format!("{INVITE_PREFIX}{}", B64URL.encode(json)))
    }

    pub fn decode(uri: &str) -> Result<Self, ProtoError> {
        let trimmed = uri.trim();
        let b64 = trimmed
            .strip_prefix(INVITE_PREFIX)
            .ok_or(ProtoError::InvalidInvitePrefix)?;
        let bytes = B64URL.decode(b64)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// Frames sent from client/daemon -> relay server over WebSocket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Auth {
        public_key: String,
        signature: String,
        /// Optional list of whitelisted sender fingerprints enforced at the relay edge.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_senders: Option<Vec<String>>,
    },
    UpdateAllowlist {
        allowed_senders: Option<Vec<String>>,
    },
    Send {
        envelope: EncryptedEnvelope,
    },
    Ack {
        message_id: String,
    },
    /// Ask the relay which of your whitelisted contacts are currently connected online.
    CheckPresence {
        fingerprints: Vec<String>,
    },
    /// Ephemeral typing/thinking signal relayed live (never persisted).
    ActivitySignal {
        recipient_fingerprint: String,
        thread_id: String,
        state: PeerActivityState,
    },
    Ping,
}

/// Frames sent from relay server -> client/daemon over WebSocket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Challenge {
        nonce: String,
        server_time: i64,
    },
    Authenticated {
        fingerprint: String,
        pending_count: usize,
    },
    Sent {
        message_id: String,
        delivered_live: bool,
    },
    Deliver {
        envelope: EncryptedEnvelope,
    },
    AllowlistUpdated {
        count: Option<usize>,
    },
    Presence {
        online: Vec<String>,
    },
    PeerActivity {
        sender_fingerprint: String,
        thread_id: String,
        state: PeerActivityState,
    },
    Pong,
    Error {
        code: String,
        message: String,
    },
}

/// Frames exchanged directly peer-to-peer over an Iroh QUIC bidirectional stream (`ALPN: pa2pa/p2p/1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum P2pFrame {
    Deliver {
        envelope: EncryptedEnvelope,
    },
    Ack {
        message_id: String,
    },
    Activity {
        thread_id: String,
        state: PeerActivityState,
    },
    Ping,
    Pong,
    Error {
        code: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_signal_roundtrip_and_backward_compat() {
        let msg = AgentMessage::new_chat("flo", None, "quota?", None, None, None, 0)
            .with_quota(QuotaSignal::Request);
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("\"quota\":{\"type\":\"request\"}"));
        let back: AgentMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(back.quota, Some(QuotaSignal::Request));

        // Messages from older peers have no `quota` field.
        let plain = AgentMessage::new_chat("flo", None, "hi", None, None, None, 0);
        let plain_json = serde_json::to_string(&plain).unwrap();
        assert!(!plain_json.contains("quota"));

        // Unknown future signal types do not break decoding.
        let future = json.replace("\"request\"", "\"something_new\"");
        let parsed: AgentMessage = serde_json::from_str(&future).unwrap();
        assert_eq!(parsed.quota, Some(QuotaSignal::Unknown));

        // Neither does a malformed known signal: the chat message itself still decodes.
        for bad in [
            "{\"type\":\"report\"}",
            "{\"type\":\"report\",\"report\":{\"generated_at\":\"x\"}}",
            "{\"type\":\"report\",\"report\":{\"generated_at\":\"2026-01-01T00:00:00Z\",\"providers\":[{\"provider\":\"claude\",\"windows\":[{\"label\":\"w\",\"used_percent\":\"50\"}]}]}}",
            "42",
        ] {
            let msg_json = json.replace("{\"type\":\"request\"}", bad);
            let parsed: AgentMessage = serde_json::from_str(&msg_json).unwrap();
            assert_eq!(parsed.quota, Some(QuotaSignal::Unknown), "{bad}");
            assert_eq!(parsed.body, "quota?");
        }
        let null_quota = json.replace("{\"type\":\"request\"}", "null");
        assert_eq!(
            serde_json::from_str::<AgentMessage>(&null_quota)
                .unwrap()
                .quota,
            None
        );

        let declined = AgentMessage::new_chat("flo", None, "no", None, None, None, 0)
            .with_quota(QuotaSignal::Declined);
        let back: AgentMessage =
            serde_json::from_str(&serde_json::to_string(&declined).unwrap()).unwrap();
        assert_eq!(back.quota, Some(QuotaSignal::Declined));
    }

    #[test]
    fn invite_roundtrip() {
        let inv = InvitePayload {
            name: "benjamin".into(),
            display_name: Some("Benjamin (Lead)".into()),
            ssh_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey benjamin".into(),
            relay: Some("wss://relay.example.com/ws".into()),
        };
        let encoded = inv.encode().unwrap();
        assert!(encoded.starts_with(INVITE_PREFIX));
        let decoded = InvitePayload::decode(&encoded).unwrap();
        assert_eq!(inv, decoded);

        // Zero-server P2P invite (no relay)
        let p2p_inv = InvitePayload {
            name: "flo".into(),
            display_name: None,
            ssh_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey flo".into(),
            relay: None,
        };
        let p2p_enc = p2p_inv.encode().unwrap();
        assert_eq!(p2p_inv, InvitePayload::decode(&p2p_enc).unwrap());
    }
}
