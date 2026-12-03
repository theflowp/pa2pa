//! AI subscription quota: read how much of the Claude Code / Codex / Antigravity subscription
//! is left and when it resets, format it for peers, and decide when to broadcast a
//! "quota about to reset unused" alert.
//!
//! Sources (all local to this machine, nothing is ever sent to a third party except the
//! provider's own usage endpoint):
//! - T3 Code, when running: its provider cache (`~/.t3/caches/<provider>.json`, key
//!   `usageLimits`) is refreshed every few minutes and is used first when under 15 minutes old.
//!   Otherwise each provider is read directly:
//! - Claude Code: the OAuth token Claude Code stores (macOS Keychain item
//!   `Claude Code-credentials`, or `~/.claude/.credentials.json`) is used to call
//!   `https://api.anthropic.com/api/oauth/usage`, the endpoint behind `/usage`.
//!   The token is never refreshed or written back.
//! - Codex: the `rate_limits` snapshot written into the most recent
//!   `~/.codex/sessions/**/rollout-*.jsonl` file (what `/status` shows).
//! - Antigravity: the `GetUserStatus` RPC of the locally running Antigravity language
//!   server (loopback only), which exposes per-model `remainingFraction` / `resetTime`.

use crate::config::{Pa2paPaths, QuotaConfig};
use crate::contacts::{Contact, TrustLevel};
use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, TimeZone, Utc};
use pa2pa_proto::{AgentMessage, ProviderQuota, QuotaReport, QuotaSignal, QuotaWindow};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CLAUDE_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
const CLAUDE_OAUTH_BETA: &str = "oauth-2025-04-20";
const WEEK_MINUTES: u64 = 7 * 24 * 60;
const FIVE_HOURS_MINUTES: u64 = 5 * 60;

pub const KNOWN_PROVIDERS: &[&str] = &["claude", "codex", "antigravity"];

/// Largest allowed alert horizon. A window only alerts when it is longer than the horizon
/// (so 5-hour sessions never do), hence the horizon must stay well under a week.
pub const MAX_ALERT_HOURS: u32 = 72;

/// Quota data older than this never triggers an alert (e.g. a days-old Codex snapshot).
const MAX_ALERT_DATA_AGE_HOURS: i64 = 6;

// Bounds applied to reports received from peers.
const MAX_PEER_PROVIDERS: usize = 8;
const MAX_PEER_WINDOWS: usize = 24;
const MAX_PEER_TEXT: usize = 80;

pub fn provider_label(provider: &str) -> &str {
    match provider {
        "claude" => "Claude Code",
        "codex" => "Codex",
        "antigravity" => "Antigravity",
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Collection
// ---------------------------------------------------------------------------

/// Read the quota of every enabled provider that is installed on this machine.
/// Providers that are not installed at all are omitted; installed providers whose quota
/// cannot be read are returned with `error` set.
pub async fn collect_local_quota(providers: &[String]) -> QuotaReport {
    let wants = |p: &str| providers.iter().any(|x| x.eq_ignore_ascii_case(p));
    // T3 Code (when installed and running) refreshes every provider's usage limits every few
    // minutes: prefer that fresh cache, and fall back to reading each provider directly.
    let now = Utc::now();
    let from_t3 = |p: &str| read_t3_usage(p, now);
    let (claude, codex, antigravity) = tokio::join!(
        async {
            if !wants("claude") {
                return None;
            }
            match from_t3("claude") {
                Some(q) => Some(q),
                None => probe_claude().await,
            }
        },
        async {
            if !wants("codex") {
                return None;
            }
            match from_t3("codex") {
                Some(q) => Some(q),
                None => tokio::task::spawn_blocking(probe_codex)
                    .await
                    .ok()
                    .flatten(),
            }
        },
        async {
            if !wants("antigravity") {
                return None;
            }
            match from_t3("antigravity") {
                Some(q) => Some(q),
                None => probe_antigravity().await,
            }
        },
    );
    QuotaReport {
        generated_at: Utc::now(),
        providers: [claude, codex, antigravity].into_iter().flatten().collect(),
    }
}

/// Copy of a report fit for peers: only providers with readable quota windows, no local errors.
pub fn shareable_report(report: &QuotaReport) -> QuotaReport {
    QuotaReport {
        generated_at: report.generated_at,
        providers: report
            .providers
            .iter()
            .filter(|p| !p.windows.is_empty())
            .map(|p| ProviderQuota {
                error: None,
                source: None,
                ..p.clone()
            })
            .collect(),
    }
}

fn clip(text: &str) -> String {
    let t: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_PEER_TEXT)
        .collect();
    t.trim().to_string()
}

/// Bound a report received from a peer before storing or displaying it: limited number of
/// providers and windows, short single-line strings, finite percentages, no local fields.
pub fn sanitize_peer_report(report: &QuotaReport) -> QuotaReport {
    QuotaReport {
        generated_at: report.generated_at,
        providers: report
            .providers
            .iter()
            .take(MAX_PEER_PROVIDERS)
            .map(|p| ProviderQuota {
                provider: clip(&p.provider),
                plan: p.plan.as_deref().map(clip).filter(|s| !s.is_empty()),
                windows: p
                    .windows
                    .iter()
                    .filter(|w| w.used_percent.is_finite())
                    .take(MAX_PEER_WINDOWS)
                    .map(|w| QuotaWindow {
                        label: clip(&w.label),
                        used_percent: w.used_percent.clamp(0.0, 100.0),
                        resets_at: w.resets_at,
                        window_minutes: w.window_minutes,
                    })
                    .collect(),
                observed_at: p.observed_at,
                error: None,
                source: None,
            })
            .collect(),
    }
}

fn provider_error(provider: &str, err: impl std::fmt::Display) -> ProviderQuota {
    ProviderQuota {
        provider: provider.into(),
        plan: None,
        windows: Vec::new(),
        observed_at: None,
        error: Some(err.to_string()),
        source: None,
    }
}

// --- T3 Code usage cache ----------------------------------------------------

/// T3 Code usage data older than this is considered stale (T3 not running).
const T3_MAX_AGE_MINUTES: i64 = 15;

fn t3_home() -> Option<PathBuf> {
    std::env::var_os("T3CODE_HOME")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".t3")))
}

fn t3_cache_file(provider: &str) -> &str {
    match provider {
        "claude" => "claudeAgent.json",
        "codex" => "codex.json",
        "antigravity" => "antigravity.json",
        other => other,
    }
}

/// Fresh usage limits from T3 Code's provider cache (`~/.t3/caches/<provider>.json`).
/// Returns `None` when T3 is absent, the data is stale, or T3 cannot read this provider,
/// so the caller falls back to reading the provider directly. Only `usageLimits` and the
/// plan name are read from the file.
pub fn read_t3_usage(provider: &str, now: DateTime<Utc>) -> Option<ProviderQuota> {
    let path = t3_home()?.join("caches").join(t3_cache_file(provider));
    let raw = std::fs::read(path).ok()?;
    let v: Value = serde_json::from_slice(&raw).ok()?;
    parse_t3_usage(provider, &v, now)
}

/// Turn T3's `"A · B"` labels into this module's naming so alert keys stay stable whichever
/// source is used.
fn t3_window_label(provider: &str, w: &Value) -> String {
    let kind = w.get("kind").and_then(Value::as_str).unwrap_or("");
    let minutes = w.get("windowDurationMins").and_then(Value::as_u64);
    let raw = w.get("label").and_then(Value::as_str).unwrap_or("Limit");
    let detail = raw.split_once(" · ").map(|(_, d)| d.trim().to_string());
    match provider {
        "claude" if kind == "weekly" => {
            format!("Weekly ({})", detail.as_deref().unwrap_or("all models"))
        }
        "claude" if kind == "session" => match detail {
            Some(d) => format!("5-hour session ({d})"),
            None => "5-hour session".into(),
        },
        "codex" => codex_window_label(minutes, raw),
        _ => match detail {
            Some(d) => format!("{} ({d})", raw.split(" · ").next().unwrap_or(raw)),
            None => raw.to_string(),
        },
    }
}

pub fn parse_t3_usage(provider: &str, v: &Value, now: DateTime<Utc>) -> Option<ProviderQuota> {
    let usage = v.get("usageLimits")?;
    if usage.get("unavailable").is_some_and(|u| !u.is_null()) {
        return None;
    }
    let checked_at = parse_rfc3339(usage.get("checkedAt"))?;
    if (now - checked_at).num_minutes() > T3_MAX_AGE_MINUTES {
        return None;
    }
    let mut windows: Vec<QuotaWindow> = usage
        .get("windows")?
        .as_array()?
        .iter()
        .filter_map(|w| {
            Some(QuotaWindow {
                label: t3_window_label(provider, w),
                used_percent: w.get("usedPercent")?.as_f64()?.clamp(0.0, 100.0),
                resets_at: parse_rfc3339(w.get("resetsAt")),
                window_minutes: w.get("windowDurationMins").and_then(Value::as_u64),
            })
        })
        .collect();
    if windows.is_empty() {
        return None;
    }
    expire_past_resets(&mut windows, now);
    // "Claude Max Subscription" -> "Claude Max"
    let plan = v
        .pointer("/auth/label")
        .and_then(Value::as_str)
        .map(|l| l.trim_end_matches(" Subscription").trim().to_string())
        .or_else(|| {
            v.pointer("/auth/type")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .filter(|p| !p.is_empty());
    Some(ProviderQuota {
        provider: provider.into(),
        plan,
        windows,
        observed_at: Some(checked_at),
        error: None,
        source: Some("t3".into()),
    })
}

// --- Claude Code -----------------------------------------------------------

fn claude_config_dir() -> Option<PathBuf> {
    std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".claude")))
}

/// Unix time until which the macOS Keychain must not be queried again (set after a read
/// timed out, which usually means macOS is showing an access prompt).
#[cfg(target_os = "macos")]
static KEYCHAIN_BACKOFF_UNTIL: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

async fn read_claude_credentials() -> Option<Value> {
    #[cfg(target_os = "macos")]
    'keychain: {
        use std::sync::atomic::Ordering;
        if Utc::now().timestamp() < KEYCHAIN_BACKOFF_UNTIL.load(Ordering::Relaxed) {
            break 'keychain;
        }
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new("/usr/bin/security")
                .args([
                    "find-generic-password",
                    "-s",
                    "Claude Code-credentials",
                    "-w",
                ])
                .stdin(std::process::Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if out.is_err() {
            // Do not stack up Keychain access prompts: wait an hour before asking again.
            KEYCHAIN_BACKOFF_UNTIL.store(Utc::now().timestamp() + 3600, Ordering::Relaxed);
            tracing::warn!(
                "Timed out reading Claude Code credentials from the Keychain; retrying in 1 h"
            );
        }
        if let Ok(Ok(out)) = out {
            if out.status.success() {
                if let Ok(v) = serde_json::from_slice::<Value>(out.stdout.trim_ascii()) {
                    return Some(v);
                }
            }
        }
    }
    let path = claude_config_dir()?.join(".credentials.json");
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

async fn probe_claude() -> Option<ProviderQuota> {
    let creds = read_claude_credentials().await;
    let Some(creds) = creds else {
        // Only report an error when Claude Code is clearly installed.
        let installed = claude_config_dir().map(|d| d.exists()).unwrap_or(false);
        return installed.then(|| {
            provider_error(
                "claude",
                "No Claude Code login found (run `claude` and sign in with your subscription)",
            )
        });
    };
    let oauth = creds.get("claudeAiOauth").unwrap_or(&creds);
    let plan = oauth
        .get("subscriptionType")
        .and_then(Value::as_str)
        .map(str::to_string);
    let Some(token) = oauth.get("accessToken").and_then(Value::as_str) else {
        return Some(provider_error(
            "claude",
            "Claude Code credentials have no OAuth access token",
        ));
    };
    if let Some(exp_ms) = oauth.get("expiresAt").and_then(Value::as_i64) {
        if exp_ms < Utc::now().timestamp_millis() {
            return Some(ProviderQuota {
                plan,
                ..provider_error(
                    "claude",
                    "Claude Code login token expired — open Claude Code once to refresh it",
                )
            });
        }
    }

    let resp = async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        let resp = client
            .get(CLAUDE_USAGE_URL)
            .bearer_auth(token)
            .header("anthropic-beta", CLAUDE_OAUTH_BETA)
            .header(
                reqwest::header::USER_AGENT,
                concat!("pa2pa/", env!("CARGO_PKG_VERSION")),
            )
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            bail!("usage endpoint returned HTTP {status}");
        }
        Ok::<Value, anyhow::Error>(resp.json().await?)
    }
    .await;

    Some(match resp {
        Ok(v) => ProviderQuota {
            provider: "claude".into(),
            plan,
            windows: parse_claude_usage(&v, Utc::now()),
            observed_at: Some(Utc::now()),
            error: None,
            source: Some("claude-oauth".into()),
        },
        Err(e) => ProviderQuota {
            plan,
            ..provider_error("claude", format!("Could not read Claude usage: {e}"))
        },
    })
}

fn parse_rfc3339(v: Option<&Value>) -> Option<DateTime<Utc>> {
    v.and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

fn humanize_kind(kind: &str) -> String {
    let s = kind.replace('_', " ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Parse the `/api/oauth/usage` response. Prefers the `limits` array (one entry per limit,
/// including per-model weekly limits) and falls back to the `five_hour` / `seven_day*` objects.
pub fn parse_claude_usage(v: &Value, now: DateTime<Utc>) -> Vec<QuotaWindow> {
    let mut windows: Vec<QuotaWindow> = Vec::new();

    if let Some(limits) = v.get("limits").and_then(Value::as_array) {
        for item in limits {
            let Some(pct) = item
                .get("percent_precise")
                .and_then(Value::as_f64)
                .or_else(|| item.get("percent").and_then(Value::as_f64))
            else {
                continue;
            };
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("limit");
            let group = item.get("group").and_then(Value::as_str).unwrap_or("");
            let model = item
                .pointer("/scope/model/display_name")
                .and_then(Value::as_str);
            let (label, minutes) = if group == "weekly" || kind.starts_with("weekly") {
                (
                    format!("Weekly ({})", model.unwrap_or("all models")),
                    Some(WEEK_MINUTES),
                )
            } else if group == "session" || kind.contains("five_hour") || kind.contains("session") {
                (
                    match model {
                        Some(m) => format!("5-hour session ({m})"),
                        None => "5-hour session".into(),
                    },
                    Some(FIVE_HOURS_MINUTES),
                )
            } else {
                (
                    match model {
                        Some(m) => format!("{} ({m})", humanize_kind(kind)),
                        None => humanize_kind(kind),
                    },
                    None,
                )
            };
            windows.push(QuotaWindow {
                label,
                used_percent: pct.clamp(0.0, 100.0),
                resets_at: parse_rfc3339(item.get("resets_at")),
                window_minutes: minutes,
            });
        }
    }

    let legacy = [
        ("five_hour", "5-hour session", FIVE_HOURS_MINUTES),
        ("seven_day", "Weekly (all models)", WEEK_MINUTES),
        ("seven_day_opus", "Weekly (Opus)", WEEK_MINUTES),
        ("seven_day_sonnet", "Weekly (Sonnet)", WEEK_MINUTES),
    ];
    for (key, label, minutes) in legacy {
        let Some(obj) = v.get(key).filter(|o| o.is_object()) else {
            continue;
        };
        let Some(util) = obj
            .get("utilization_precise")
            .and_then(Value::as_f64)
            .or_else(|| obj.get("utilization").and_then(Value::as_f64))
        else {
            continue;
        };
        // Skip what the `limits` array already covered.
        if windows.iter().any(|w| w.label == label) {
            continue;
        }
        windows.push(QuotaWindow {
            label: label.into(),
            used_percent: util.clamp(0.0, 100.0),
            resets_at: parse_rfc3339(obj.get("resets_at")),
            window_minutes: Some(minutes),
        });
    }

    expire_past_resets(&mut windows, now);
    windows
}

/// A window whose reset time is already past has been fully replenished since the snapshot.
fn expire_past_resets(windows: &mut [QuotaWindow], now: DateTime<Utc>) {
    for w in windows.iter_mut() {
        if matches!(w.resets_at, Some(r) if r <= now) {
            w.used_percent = 0.0;
            w.resets_at = None;
        }
    }
}

// --- Codex -----------------------------------------------------------------

fn codex_home() -> Option<PathBuf> {
    std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".codex")))
}

fn sorted_subdirs_desc(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.reverse();
    v
}

/// Most recently modified `rollout-*.jsonl`, looking at the 3 most recent `YYYY/MM/DD` folders.
fn latest_codex_rollout(sessions: &Path) -> Option<PathBuf> {
    let mut day_dirs = Vec::new();
    'outer: for year in sorted_subdirs_desc(sessions) {
        for month in sorted_subdirs_desc(&year) {
            for day in sorted_subdirs_desc(&month) {
                day_dirs.push(day);
                if day_dirs.len() >= 3 {
                    break 'outer;
                }
            }
        }
    }
    day_dirs
        .iter()
        .flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("rollout-") && n.ends_with(".jsonl"))
                .unwrap_or(false)
        })
        .filter_map(|p| {
            let m = std::fs::metadata(&p).and_then(|m| m.modified()).ok()?;
            Some((m, p))
        })
        .max_by_key(|(m, _)| *m)
        .map(|(_, p)| p)
}

fn find_key<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(map) => {
            if let Some(found) = map.get(key).filter(|x| !x.is_null()) {
                return Some(found);
            }
            map.values().find_map(|child| find_key(child, key))
        }
        Value::Array(items) => items.iter().find_map(|child| find_key(child, key)),
        _ => None,
    }
}

fn codex_window_label(minutes: Option<u64>, fallback: &str) -> String {
    match minutes {
        Some(m) if m == WEEK_MINUTES => "Weekly".into(),
        Some(m) if m % (24 * 60) == 0 => format!("{}-day", m / (24 * 60)),
        Some(m) if m % 60 == 0 => format!("{}-hour", m / 60),
        Some(m) => format!("{m}-minute"),
        None => fallback.into(),
    }
}

/// Parse one Codex rollout line containing a `rate_limits` snapshot.
pub fn parse_codex_rate_limits(line: &Value, now: DateTime<Utc>) -> Option<ProviderQuota> {
    let rl = find_key(line, "rate_limits")?;
    let observed_at = parse_rfc3339(line.get("timestamp"));
    let mut windows = Vec::new();
    for (key, fallback) in [("primary", "Primary"), ("secondary", "Secondary")] {
        let Some(w) = rl.get(key).filter(|w| w.is_object()) else {
            continue;
        };
        let Some(used) = w.get("used_percent").and_then(Value::as_f64) else {
            continue;
        };
        let minutes = w.get("window_minutes").and_then(Value::as_u64);
        let resets_at = w
            .get("resets_at")
            .and_then(Value::as_i64)
            .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
            .or_else(|| {
                let secs = w.get("resets_in_seconds").and_then(Value::as_i64)?;
                Some(observed_at? + chrono::Duration::seconds(secs))
            });
        windows.push(QuotaWindow {
            label: codex_window_label(minutes, fallback),
            used_percent: used.clamp(0.0, 100.0),
            resets_at,
            window_minutes: minutes,
        });
    }
    if windows.is_empty() {
        return None;
    }
    expire_past_resets(&mut windows, now);
    Some(ProviderQuota {
        provider: "codex".into(),
        plan: rl
            .get("plan_type")
            .and_then(Value::as_str)
            .map(str::to_string),
        windows,
        observed_at,
        error: None,
        source: Some("codex-session".into()),
    })
}

fn probe_codex() -> Option<ProviderQuota> {
    let home = codex_home()?;
    if !home.exists() {
        return None;
    }
    let Some(file) = latest_codex_rollout(&home.join("sessions")) else {
        return Some(provider_error(
            "codex",
            "No recent Codex session found (run Codex once to record your rate limits)",
        ));
    };
    let tail = (|| -> std::io::Result<String> {
        let mut f = std::fs::File::open(&file)?;
        let len = f.metadata()?.len();
        let start = len.saturating_sub(2 * 1024 * 1024);
        f.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    })();
    let Ok(tail) = tail else {
        return Some(provider_error(
            "codex",
            "Could not read the latest Codex session file",
        ));
    };
    let now = Utc::now();
    let found = tail
        .lines()
        .rev()
        .filter(|l| l.contains("\"rate_limits\""))
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find_map(|v| parse_codex_rate_limits(&v, now));
    Some(found.unwrap_or_else(|| {
        provider_error(
            "codex",
            "The latest Codex session has no rate-limit snapshot yet (send one prompt in Codex)",
        )
    }))
}

// --- Antigravity -----------------------------------------------------------

fn antigravity_installed() -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    home.join(".gemini/antigravity").exists()
        || home.join(".antigravity").exists()
        || Path::new("/Applications/Antigravity.app").exists()
}

#[cfg(unix)]
async fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn arg_value(cmdline: &str, flag: &str) -> Option<String> {
    let mut parts = cmdline.split_whitespace();
    while let Some(p) = parts.next() {
        if p == flag {
            return parts.next().map(str::to_string);
        }
        if let Some(v) = p.strip_prefix(&format!("{flag}=")) {
            return Some(v.to_string());
        }
    }
    None
}

/// (pid, csrf_token) of running Antigravity language servers.
#[cfg(unix)]
async fn find_antigravity_servers() -> Vec<(u32, String)> {
    let Some(ps) = run_capture("ps", &["-axww", "-o", "pid=,command="]).await else {
        return Vec::new();
    };
    let mut found: Vec<(bool, u32, String)> = ps
        .lines()
        .filter(|l| l.contains("language_server") && l.contains("--csrf_token"))
        .filter_map(|l| {
            let l = l.trim_start();
            let (pid, cmd) = l.split_once(char::is_whitespace)?;
            let pid: u32 = pid.parse().ok()?;
            let token = arg_value(cmd, "--csrf_token")?;
            Some((cmd.to_ascii_lowercase().contains("antigravity"), pid, token))
        })
        .collect();
    // Other Codeium-based editors (e.g. Windsurf) run a binary with the same name: only keep
    // Antigravity's own server so their quota is never reported as Antigravity's.
    found.retain(|(is_agy, _, _)| *is_agy);
    found.into_iter().map(|(_, pid, tok)| (pid, tok)).collect()
}

#[cfg(unix)]
async fn listening_ports(pid: u32) -> Vec<u16> {
    let pid_s = pid.to_string();
    let Some(out) = run_capture(
        "lsof",
        &["-nP", "-a", "-iTCP", "-sTCP:LISTEN", "-p", &pid_s],
    )
    .await
    else {
        return Vec::new();
    };
    let mut ports: Vec<u16> = out
        .lines()
        .filter_map(|l| {
            let addr = l
                .split_whitespace()
                .find(|t| t.contains(':') && !t.starts_with('('))?;
            let (host, port) = addr.rsplit_once(':')?;
            if !(host.contains("127.0.0.1")
                || host.contains("localhost")
                || host == "[::1]"
                || host == "*")
            {
                return None;
            }
            port.parse().ok()
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

async fn antigravity_user_status(port: u16, csrf: &str) -> Result<Value> {
    // The language server listens on loopback with a self-signed certificate.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .danger_accept_invalid_certs(true)
        // Never forward the CSRF token anywhere but this loopback port.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let body = json!({
        "metadata": { "ideName": "antigravity", "extensionName": "antigravity", "locale": "en" }
    });
    let mut last_err = anyhow!("no response");
    for scheme in ["https", "http"] {
        let url = format!(
            "{scheme}://127.0.0.1:{port}/exa.language_server_pb.LanguageServerService/GetUserStatus"
        );
        match client
            .post(&url)
            .header("Connect-Protocol-Version", "1")
            .header("X-Codeium-Csrf-Token", csrf)
            .json(&body)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => return Ok(r.json().await?),
            Ok(r) => last_err = anyhow!("HTTP {}", r.status()),
            Err(e) => last_err = e.into(),
        }
    }
    Err(last_err)
}

/// Parse a `GetUserStatus` response into one window per model that reports a quota.
pub fn parse_antigravity_status(v: &Value, now: DateTime<Utc>) -> ProviderQuota {
    let status = v.get("userStatus").unwrap_or(v);
    let plan = status
        .pointer("/planStatus/planInfo/planName")
        .or_else(|| status.pointer("/userTier/name"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut windows = Vec::new();
    if let Some(models) = status
        .pointer("/cascadeModelConfigData/clientModelConfigs")
        .and_then(Value::as_array)
    {
        for m in models {
            let Some(q) = m.get("quotaInfo").filter(|q| q.is_object()) else {
                continue;
            };
            // Protobuf JSON omits zero values: no `remainingFraction` means fully used.
            let remaining = q
                .get("remainingFraction")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let label = m
                .get("label")
                .and_then(Value::as_str)
                .or_else(|| m.pointer("/modelOrAlias/model").and_then(Value::as_str))
                .unwrap_or("Model")
                .to_string();
            windows.push(QuotaWindow {
                label,
                used_percent: ((1.0 - remaining) * 100.0).clamp(0.0, 100.0),
                resets_at: parse_rfc3339(q.get("resetTime")),
                window_minutes: None,
            });
        }
    }
    expire_past_resets(&mut windows, now);
    ProviderQuota {
        provider: "antigravity".into(),
        plan,
        windows,
        observed_at: Some(now),
        error: None,
        source: Some("antigravity-local".into()),
    }
}

#[cfg(unix)]
async fn probe_antigravity() -> Option<ProviderQuota> {
    let servers = find_antigravity_servers().await;
    if servers.is_empty() {
        return antigravity_installed().then(|| {
            provider_error(
                "antigravity",
                "Antigravity is not running — open it to read its quota",
            )
        });
    }
    let mut last_err = String::from("no listening port found");
    for (pid, csrf) in servers {
        for port in listening_ports(pid).await {
            match antigravity_user_status(port, &csrf).await {
                Ok(v) => {
                    let pq = parse_antigravity_status(&v, Utc::now());
                    if pq.windows.is_empty() {
                        last_err =
                            "Antigravity reported no model quota (are you signed in?)".into();
                        continue;
                    }
                    return Some(pq);
                }
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Some(provider_error(
        "antigravity",
        format!("Could not read Antigravity quota: {last_err}"),
    ))
}

#[cfg(not(unix))]
async fn probe_antigravity() -> Option<ProviderQuota> {
    antigravity_installed().then(|| {
        provider_error(
            "antigravity",
            "Reading Antigravity quota is not supported on this OS yet",
        )
    })
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

pub fn format_until(target: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = (target - now).num_seconds();
    if secs <= 0 {
        return "now".into();
    }
    let mins = (secs + 59) / 60;
    let (d, h, m) = (mins / 1440, (mins % 1440) / 60, mins % 60);
    if d > 0 {
        format!("in {d}d {h}h")
    } else if h > 0 {
        format!("in {h}h {m:02}m")
    } else {
        format!("in {m} min")
    }
}

pub fn format_window(w: &QuotaWindow, now: DateTime<Utc>) -> String {
    let reset = match w.resets_at {
        Some(r) => format!(
            "resets {} ({})",
            format_until(r, now),
            r.format("%a %d %b %H:%M UTC")
        ),
        None if w.used_percent <= 0.0 => "window has reset, fully available".into(),
        None => "reset time unknown".into(),
    };
    format!(
        "{}: {:.0}% left — {}",
        w.label,
        w.remaining_percent(),
        reset
    )
}

/// Multi-line human summary of a report.
pub fn format_report(report: &QuotaReport, now: DateTime<Utc>) -> String {
    if report.providers.is_empty() {
        return "No AI subscription quota could be read on this machine.".into();
    }
    let mut out = String::new();
    for p in &report.providers {
        out.push_str(provider_label(&p.provider));
        if let Some(plan) = &p.plan {
            out.push_str(&format!(" ({plan})"));
        }
        if let Some(obs) = p.observed_at {
            if (now - obs).num_minutes() >= 30 {
                out.push_str(&format!(" — as of {}", obs.format("%a %d %b %H:%M UTC")));
            }
        }
        out.push('\n');
        if let Some(err) = &p.error {
            out.push_str(&format!("  • {err}\n"));
        }
        for w in &p.windows {
            out.push_str(&format!("  • {}\n", format_window(w, now)));
        }
    }
    out.trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

pub fn build_quota_request(sender_name: &str, thread_id: Option<String>) -> AgentMessage {
    AgentMessage::new_chat(
        sender_name,
        Some("pa2pa-quota".into()),
        format!(
            "{sender_name}'s agent asks: how much of your AI subscription quota (Claude Code, Codex, Antigravity…) is left, and when does it reset?"
        ),
        Some("AI quota check".into()),
        thread_id,
        None,
        0,
    )
    .with_quota(QuotaSignal::Request)
}

/// Build a quota report message. `highlight` lists the windows that triggered an alert.
pub fn build_quota_report(
    sender_name: &str,
    report: &QuotaReport,
    highlight: &[AlertCandidate],
    thread_id: Option<String>,
    in_reply_to: Option<String>,
) -> AgentMessage {
    let now = Utc::now();
    let shared = shareable_report(report);
    let alert = !highlight.is_empty();
    let body = if alert {
        let mut b = format!(
            "{sender_name} has unused AI subscription quota that resets soon — feel free to ask their agent for help:\n"
        );
        for c in highlight {
            b.push_str(&format!(
                "  • {} — {}\n",
                provider_label(&c.provider),
                format_window(&c.window, now)
            ));
        }
        b.push_str("\nFull quota:\n");
        b.push_str(&format_report(&shared, now));
        b
    } else {
        format!(
            "{sender_name}'s AI subscription quota:\n{}",
            format_report(&shared, now)
        )
    };
    let subject = (thread_id.is_none()).then(|| {
        if alert {
            "Spare AI quota available".to_string()
        } else {
            "AI quota".to_string()
        }
    });
    AgentMessage::new_chat(
        sender_name,
        Some("pa2pa-quota".into()),
        body,
        subject,
        thread_id,
        in_reply_to,
        0,
    )
    .with_quota(QuotaSignal::Report {
        report: shared,
        alert,
    })
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertCandidate {
    pub provider: String,
    pub window: QuotaWindow,
    pub key: String,
}

/// Persisted alert bookkeeping (`<pa2pa_home>/quota_alerts.json`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AlertState {
    /// Alert keys already broadcast -> when.
    #[serde(default)]
    pub sent: HashMap<String, DateTime<Utc>>,
    /// Longest time-to-reset ever observed per window (seconds), used to tell long windows
    /// (weekly) from short ones (5-hour) when the provider does not say.
    #[serde(default)]
    pub max_secs_to_reset: HashMap<String, i64>,
}

impl AlertState {
    fn path(paths: &Pa2paPaths) -> PathBuf {
        paths.home.join("quota_alerts.json")
    }

    pub fn load(paths: &Pa2paPaths) -> Self {
        std::fs::read(Self::path(paths))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, paths: &Pa2paPaths) -> Result<()> {
        let body = serde_json::to_vec_pretty(self)?;
        let path = Self::path(paths);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .context("writing quota_alerts.json")?;
            f.write_all(&body)?;
            // `mode` only applies on creation: also tighten a pre-existing file.
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        std::fs::write(&path, body).context("writing quota_alerts.json")?;
        Ok(())
    }

    pub fn mark_sent(&mut self, candidates: &[AlertCandidate], now: DateTime<Utc>) {
        for c in candidates {
            self.sent.insert(c.key.clone(), now);
        }
        self.sent.retain(|_, at| (now - *at).num_days() < 30);
    }
}

fn window_id(provider: &str, label: &str) -> String {
    format!("{provider}|{label}")
}

/// Windows that reset within `alert_hours_before_reset` with at least
/// `alert_min_remaining_percent` unused, not alerted yet for this reset.
/// Windows shorter than the alert horizon (e.g. 5-hour sessions with a 24 h horizon) are
/// ignored: they always reset "soon" and would alert every few hours.
pub fn alert_candidates(
    report: &QuotaReport,
    cfg: &QuotaConfig,
    state: &mut AlertState,
    now: DateTime<Utc>,
) -> Vec<AlertCandidate> {
    let horizon_secs = i64::from(cfg.alert_hours_before_reset.clamp(1, MAX_ALERT_HOURS)) * 3600;
    let min_remaining = f64::from(cfg.alert_min_remaining_percent.min(100));
    let mut out = Vec::new();
    for p in &report.providers {
        let stale = p
            .observed_at
            .is_some_and(|o| (now - o).num_hours() >= MAX_ALERT_DATA_AGE_HOURS);
        if stale {
            continue;
        }
        for w in &p.windows {
            let Some(reset) = w.resets_at else { continue };
            let secs = (reset - now).num_seconds();
            if secs <= 0 {
                continue;
            }
            let id = window_id(&p.provider, &w.label);
            let max_seen = state.max_secs_to_reset.entry(id.clone()).or_insert(0);
            *max_seen = (*max_seen).max(secs);
            let long_window = match w.window_minutes {
                Some(m) => (m as i64) * 60 > horizon_secs,
                None => *max_seen > horizon_secs,
            };
            if !long_window || secs > horizon_secs || w.remaining_percent() < min_remaining {
                continue;
            }
            // Reset timestamps jitter by a few seconds between reads: key on the nearest hour.
            let key = format!("{id}|{}", (reset.timestamp() + 1800) / 3600);
            if state.sent.contains_key(&key) {
                continue;
            }
            out.push(AlertCandidate {
                provider: p.provider.clone(),
                window: w.clone(),
                key,
            });
        }
    }
    out
}

/// Contacts that should receive quota alerts / broadcasts.
pub fn alert_recipients(cfg: &QuotaConfig, contacts: Vec<Contact>) -> Vec<Contact> {
    contacts
        .into_iter()
        .filter(|c| c.trust != TrustLevel::Muted)
        .filter(|c| {
            cfg.alert_all_contacts
                || cfg
                    .alert_recipients
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&c.alias))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn parses_claude_limits_array_and_legacy_fields() {
        let now = ts("2026-12-03T12:00:00Z");
        let v = json!({
            "five_hour": { "utilization": 12.0, "resets_at": "2026-12-03T15:00:00+00:00" },
            "seven_day": { "utilization": 61.0, "resets_at": "2026-12-08T12:00:00.84+00:00" },
            "limits": [
                { "kind": "weekly_all", "group": "weekly", "percent": 61, "percent_precise": 61.0,
                  "resets_at": "2026-12-08T12:00:00.847983+00:00", "scope": null },
                { "kind": "weekly_scoped", "group": "weekly", "percent": 100,
                  "resets_at": "2026-12-08T11:59:59.848143+00:00",
                  "scope": { "model": { "id": null, "display_name": "Opus" } } }
            ]
        });
        let w = parse_claude_usage(&v, now);
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].label, "Weekly (all models)");
        assert_eq!(w[0].remaining_percent(), 39.0);
        assert_eq!(w[1].label, "Weekly (Opus)");
        assert_eq!(w[1].remaining_percent(), 0.0);
        assert_eq!(w[2].label, "5-hour session");
        assert_eq!(w[2].window_minutes, Some(300));
    }

    #[test]
    fn parses_t3_usage_cache() {
        let now = ts("2026-12-03T19:40:00Z");
        let claude = json!({
            "auth": { "status": "authenticated", "type": "Claude Max", "label": "Claude Max Subscription" },
            "usageLimits": { "checkedAt": "2026-12-03T19:37:00.566Z", "windows": [
                { "id": "seven_day", "kind": "weekly", "label": "Weekly", "windowDurationMins": 10080, "usedPercent": 61, "resetsAt": "2026-12-08T12:00:00.309Z" },
                { "id": "seven_day_opus", "kind": "weekly", "label": "Weekly · Opus", "windowDurationMins": 10080, "usedPercent": 100, "resetsAt": "2026-12-08T12:00:00.309Z" }
            ]}
        });
        let p = parse_t3_usage("claude", &claude, now).unwrap();
        assert_eq!(p.plan.as_deref(), Some("Claude Max"));
        assert_eq!(p.source.as_deref(), Some("t3"));
        // Same labels as the direct Claude reader, so alert keys do not change with the source.
        assert_eq!(p.windows[0].label, "Weekly (all models)");
        assert_eq!(p.windows[1].label, "Weekly (Opus)");
        assert_eq!(p.windows[0].remaining_percent(), 39.0);

        let codex = json!({
            "auth": { "type": "chatgpt", "label": "ChatGPT Plus Subscription" },
            "usageLimits": { "checkedAt": "2026-12-03T19:37:30.825Z", "windows": [
                { "id": "primary", "kind": "session", "label": "Session", "usedPercent": 0, "windowDurationMins": 300, "resetsAt": "2026-12-03T20:07:02.000Z" },
                { "id": "secondary", "kind": "weekly", "label": "Weekly", "usedPercent": 0, "windowDurationMins": 10080, "resetsAt": "2026-12-10T08:46:02.000Z" }
            ]}
        });
        let p = parse_t3_usage("codex", &codex, now).unwrap();
        assert_eq!(p.plan.as_deref(), Some("ChatGPT Plus"));
        assert_eq!(p.windows[0].label, "5-hour");
        assert_eq!(p.windows[1].label, "Weekly");

        // Stale data (T3 not running) and unsupported providers fall back to direct reads.
        assert!(parse_t3_usage("codex", &codex, ts("2026-12-03T20:30:00Z")).is_none());
        let agy = json!({ "usageLimits": { "checkedAt": "2026-12-03T19:36:47.509Z", "windows": [], "unavailable": { "reason": "unsupported" } } });
        assert!(parse_t3_usage("antigravity", &agy, now).is_none());
    }

    #[test]
    fn parses_codex_rollout_line() {
        let now = ts("2026-12-02T18:00:00Z");
        let line = json!({
            "timestamp": "2026-12-02T17:09:06.395Z",
            "type": "event_msg",
            "payload": { "type": "token_count", "rate_limits": {
                "primary": { "used_percent": 33.0, "window_minutes": 300, "resets_at": 1796270400 },
                "secondary": { "used_percent": 6.0, "window_minutes": 10080, "resets_at": 1796860800 },
                "plan_type": "plus"
            }}
        });
        let p = parse_codex_rate_limits(&line, now).unwrap();
        assert_eq!(p.plan.as_deref(), Some("plus"));
        assert_eq!(p.windows[0].label, "5-hour");
        assert_eq!(p.windows[1].label, "Weekly");
        assert_eq!(p.windows[1].remaining_percent(), 94.0);

        // A snapshot whose window already reset counts as fully available.
        let later = Utc.timestamp_opt(1796860800 + 10, 0).unwrap();
        let p2 = parse_codex_rate_limits(&line, later).unwrap();
        assert_eq!(p2.windows[1].used_percent, 0.0);
        assert!(p2.windows[1].resets_at.is_none());
    }

    #[test]
    fn parses_antigravity_status() {
        let now = ts("2026-12-03T12:00:00Z");
        let v = json!({ "userStatus": {
            "planStatus": { "planInfo": { "planName": "Pro" } },
            "cascadeModelConfigData": { "clientModelConfigs": [
                { "label": "Gemini 3 Pro", "quotaInfo": { "remainingFraction": 0.8, "resetTime": "2026-12-03T16:00:00Z" } },
                { "label": "Claude Sonnet", "quotaInfo": { "resetTime": "2026-12-03T16:00:00Z" } },
                { "label": "No quota model" }
            ]}
        }});
        let p = parse_antigravity_status(&v, now);
        assert_eq!(p.plan.as_deref(), Some("Pro"));
        assert_eq!(p.windows.len(), 2);
        assert!((p.windows[0].remaining_percent() - 80.0).abs() < 1e-9);
        assert_eq!(p.windows[1].remaining_percent(), 0.0);
    }

    #[test]
    fn alerts_only_long_windows_near_reset_with_spare_quota_once() {
        let now = ts("2026-12-07T14:00:00Z");
        let cfg = QuotaConfig {
            alert_enabled: true,
            ..QuotaConfig::default()
        };
        let report = QuotaReport {
            generated_at: now,
            providers: vec![ProviderQuota {
                provider: "claude".into(),
                plan: None,
                observed_at: Some(now),
                error: None,
                source: None,
                windows: vec![
                    // weekly, resets in 22h, 39% left -> alert
                    QuotaWindow {
                        label: "Weekly (all models)".into(),
                        used_percent: 61.0,
                        resets_at: Some(ts("2026-12-08T12:00:00Z")),
                        window_minutes: Some(WEEK_MINUTES),
                    },
                    // weekly, resets in 22h, nothing left -> no alert
                    QuotaWindow {
                        label: "Weekly (Opus)".into(),
                        used_percent: 100.0,
                        resets_at: Some(ts("2026-12-08T12:00:00Z")),
                        window_minutes: Some(WEEK_MINUTES),
                    },
                    // 5-hour session always resets soon -> never alerts
                    QuotaWindow {
                        label: "5-hour session".into(),
                        used_percent: 0.0,
                        resets_at: Some(ts("2026-12-07T16:00:00Z")),
                        window_minutes: Some(FIVE_HOURS_MINUTES),
                    },
                ],
            }],
        };
        let mut state = AlertState::default();
        let c = alert_candidates(&report, &cfg, &mut state, now);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].window.label, "Weekly (all models)");
        state.mark_sent(&c, now);
        assert!(alert_candidates(&report, &cfg, &mut state, now).is_empty());

        // Too far from reset (30h) with a 24h horizon -> no alert.
        let early = ts("2026-12-07T06:00:00Z");
        let mut fresh = AlertState::default();
        assert!(alert_candidates(&report, &cfg, &mut fresh, early).is_empty());
    }

    #[test]
    fn unknown_length_windows_alert_only_once_seen_long() {
        let cfg = QuotaConfig::default();
        let mk = |reset: &str| QuotaReport {
            generated_at: Utc::now(),
            providers: vec![ProviderQuota {
                provider: "antigravity".into(),
                plan: None,
                observed_at: None,
                error: None,
                source: None,
                windows: vec![QuotaWindow {
                    label: "Gemini 3 Pro".into(),
                    used_percent: 10.0,
                    resets_at: Some(ts(reset)),
                    window_minutes: None,
                }],
            }],
        };
        let mut state = AlertState::default();
        // Short window: only ever seen 4h from reset -> no alert.
        assert!(alert_candidates(
            &mk("2026-12-03T16:00:00Z"),
            &cfg,
            &mut state,
            ts("2026-12-03T12:00:00Z")
        )
        .is_empty());
        // Once the same window was seen 3 days away, it is a long window.
        let mut st2 = AlertState::default();
        assert!(alert_candidates(
            &mk("2026-12-06T12:00:00Z"),
            &cfg,
            &mut st2,
            ts("2026-12-03T12:00:00Z")
        )
        .is_empty());
        assert_eq!(
            alert_candidates(
                &mk("2026-12-06T12:00:00Z"),
                &cfg,
                &mut st2,
                ts("2026-12-05T20:00:00Z")
            )
            .len(),
            1
        );
    }

    #[test]
    fn peer_reports_are_bounded_and_shareable_reports_drop_local_fields() {
        let long = "x".repeat(500);
        let mut providers = Vec::new();
        for i in 0..20 {
            providers.push(ProviderQuota {
                provider: format!("{long}{i}\n<b>"),
                plan: Some(long.clone()),
                windows: (0..100)
                    .map(|_| QuotaWindow {
                        label: long.clone(),
                        used_percent: 250.0,
                        resets_at: None,
                        window_minutes: None,
                    })
                    .collect(),
                error: Some("local path /home/someone".into()),
                source: Some("t3".into()),
                ..Default::default()
            });
        }
        let report = QuotaReport {
            generated_at: Utc::now(),
            providers,
        };
        let clean = sanitize_peer_report(&report);
        assert_eq!(clean.providers.len(), MAX_PEER_PROVIDERS);
        for p in &clean.providers {
            assert!(p.provider.chars().count() <= MAX_PEER_TEXT && !p.provider.contains('\n'));
            assert!(p.plan.as_ref().unwrap().chars().count() <= MAX_PEER_TEXT);
            assert_eq!(p.windows.len(), MAX_PEER_WINDOWS);
            assert!(p
                .windows
                .iter()
                .all(|w| w.used_percent == 100.0 && w.label.len() <= MAX_PEER_TEXT));
            assert!(p.error.is_none() && p.source.is_none());
        }

        let mut mine = report.clone();
        mine.providers.push(ProviderQuota {
            provider: "codex".into(),
            error: Some("not running".into()),
            ..Default::default()
        });
        let shared = shareable_report(&mine);
        assert!(shared
            .providers
            .iter()
            .all(|p| p.error.is_none() && p.source.is_none() && !p.windows.is_empty()));
    }

    #[test]
    fn stale_data_and_oversized_horizons_are_handled() {
        let now = ts("2026-12-07T14:00:00Z");
        let window = QuotaWindow {
            label: "Weekly".into(),
            used_percent: 10.0,
            resets_at: Some(ts("2026-12-08T12:00:00Z")),
            window_minutes: Some(WEEK_MINUTES),
        };
        let mk = |observed: &str| QuotaReport {
            generated_at: now,
            providers: vec![ProviderQuota {
                provider: "codex".into(),
                windows: vec![window.clone()],
                observed_at: Some(ts(observed)),
                ..Default::default()
            }],
        };
        let cfg = QuotaConfig::default();
        // A snapshot from days ago never alerts...
        assert!(alert_candidates(
            &mk("2026-12-05T08:00:00Z"),
            &cfg,
            &mut AlertState::default(),
            now
        )
        .is_empty());
        // ...a fresh one does.
        assert_eq!(
            alert_candidates(
                &mk("2026-12-07T13:50:00Z"),
                &cfg,
                &mut AlertState::default(),
                now
            )
            .len(),
            1
        );
        // A horizon set above a week is capped, so weekly windows still alert.
        let wide = QuotaConfig {
            alert_hours_before_reset: 500,
            ..QuotaConfig::default()
        };
        assert_eq!(
            alert_candidates(
                &mk("2026-12-07T13:50:00Z"),
                &wide,
                &mut AlertState::default(),
                now
            )
            .len(),
            1
        );
    }

    #[test]
    fn recipients_respect_selection_and_mute() {
        // Throwaway public key generated for this test only.
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKbN8UFPPei0USMWp3Oy7HG6ihMldk/ZyjsUirECA5xY";
        let mk = |a: &str, t: TrustLevel| Contact::new(a, key, None, None, t, "").unwrap();
        let all = vec![
            mk("alice", TrustLevel::Ask),
            mk("bob", TrustLevel::AutoRead),
            mk("eve", TrustLevel::Muted),
        ];
        let mut cfg = QuotaConfig::default();
        let names: Vec<_> = alert_recipients(&cfg, all.clone())
            .into_iter()
            .map(|c| c.alias)
            .collect();
        assert_eq!(names, vec!["alice", "bob"]);
        cfg.alert_all_contacts = false;
        cfg.alert_recipients = vec!["bob".into(), "eve".into()];
        let names: Vec<_> = alert_recipients(&cfg, all)
            .into_iter()
            .map(|c| c.alias)
            .collect();
        assert_eq!(names, vec!["bob"]);
    }
}
