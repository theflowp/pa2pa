//! Daemon side of AI quota sharing: answer peers' quota requests without running an agent,
//! surface peers' reports, and broadcast "spare quota before reset" alerts.

use crate::{notify, DaemonEvent, DaemonState};
use anyhow::Result;
use chrono::Utc;
use pa2pa_core::quota::{
    alert_candidates, alert_recipients, build_quota_report, collect_local_quota, format_until,
    provider_label, AlertState,
};
use pa2pa_core::{deliver_message, Config, Contact, ContactStore, Store, TrustLevel};
use pa2pa_crypto::Identity;
use pa2pa_proto::{AgentMessage, QuotaReport, QuotaSignal};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Quota reads hit the providers (an HTTPS call for Claude), so they are cached briefly.
const QUOTA_CACHE_TTL: Duration = Duration::from_secs(120);
const ALERT_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// At most one automatic answer per contact in this interval (extra requests are ignored).
const ANSWER_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// At most one desktop notification per contact for quota events in this interval.
const NOTIFY_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Returns true (and records `now`) when `key` was not allowed within `interval`.
fn allow(map: &mut HashMap<String, Instant>, key: &str, now: Instant, interval: Duration) -> bool {
    map.retain(|_, at| now.duration_since(*at) < interval.max(NOTIFY_INTERVAL));
    match map.get(key) {
        Some(at) if now.duration_since(*at) < interval => false,
        _ => {
            map.insert(key.to_string(), now);
            true
        }
    }
}

impl DaemonState {
    async fn quota_allow(&self, key: String, interval: Duration) -> bool {
        let mut map = self.quota_rate_limits.lock().await;
        allow(&mut map, &key, Instant::now(), interval)
    }
}

impl DaemonState {
    /// Local quota report, cached for two minutes unless `force` is set.
    pub async fn local_quota(&self, cfg: &Config, force: bool) -> QuotaReport {
        let mut cache = self.quota_cache.lock().await;
        if !force {
            if let Some((at, report)) = cache.as_ref() {
                if at.elapsed() < QUOTA_CACHE_TTL {
                    return report.clone();
                }
            }
        }
        let report = collect_local_quota(&cfg.quota.providers).await;
        *cache = Some((Instant::now(), report.clone()));
        report
    }
}

/// Deliver a quota message (built with `build_quota_report`) to one contact.
/// Returns the delivery method as a string.
pub async fn send_quota_message(
    state: &Arc<DaemonState>,
    cfg: &Config,
    identity: &Identity,
    store: &Store,
    contact: &Contact,
    msg: AgentMessage,
) -> Result<String> {
    let warm_ep = state.p2p_endpoint.read().await.clone();
    let outcome = deliver_message(cfg, identity, contact, msg, store, warm_ep.as_ref()).await?;
    state.outbox_notify.notify_one();
    Ok(outcome.method.to_string())
}

/// Handle an inbound message carrying a quota signal. Never invokes an agent runner.
///
/// Requests are answered automatically only for `auto-read` / `auto-exec` contacts (the
/// same contacts whose messages are already answered without asking), at most once per
/// contact every 5 minutes. Requests from `ask` contacts stay unread in the inbox for the
/// owner, who can share from the dashboard or `pa2pa quota share <alias>`.
pub async fn handle_quota_signal(
    state: Arc<DaemonState>,
    cfg: Config,
    identity: Identity,
    store: Store,
    contact: Contact,
    msg: AgentMessage,
) {
    let who = contact
        .display_name
        .as_deref()
        .unwrap_or(&contact.alias)
        .to_string();
    match msg.quota.clone() {
        Some(QuotaSignal::Request) => match contact.trust {
            TrustLevel::Muted => {}
            TrustLevel::Ask => {
                state.emit(DaemonEvent::message(format!(
                    "{} asked for your AI quota",
                    contact.alias
                )));
                if cfg.daemon.notifications
                    && state
                        .quota_allow(format!("notify:{}", contact.alias), NOTIFY_INTERVAL)
                        .await
                {
                    notify::send_desktop_notification(
                        "pa2pa — Quota request",
                        &format!("{who} asked for your AI quota"),
                        &format!(
                            "Share it from the AI Quota tab or with `pa2pa quota share {}`.",
                            contact.alias
                        ),
                    )
                    .await;
                }
            }
            TrustLevel::AutoRead | TrustLevel::AutoExec => {
                if !state
                    .quota_allow(format!("answer:{}", contact.alias), ANSWER_INTERVAL)
                    .await
                {
                    tracing::info!(peer = %contact.alias, "Ignoring repeated quota request (rate limited)");
                    let _ = store.update_message_status(&msg.message_id, "read");
                    return;
                }
                if !cfg.quota.share_on_request {
                    let reply = AgentMessage::new_chat(
                        cfg.name.clone(),
                        Some("pa2pa-quota".into()),
                        format!("{} does not share AI quota information.", cfg.display_name),
                        None,
                        Some(msg.thread_id.clone()),
                        Some(msg.message_id.clone()),
                        0,
                    )
                    .with_quota(QuotaSignal::Declined);
                    let warm_ep = state.p2p_endpoint.read().await.clone();
                    let _ =
                        deliver_message(&cfg, &identity, &contact, reply, &store, warm_ep.as_ref())
                            .await;
                    state.outbox_notify.notify_one();
                    let _ = store.update_message_status(&msg.message_id, "replied");
                    state.emit(DaemonEvent::refresh("quota_request_declined"));
                    return;
                }
                let report = state.local_quota(&cfg, false).await;
                let reply = build_quota_report(
                    &cfg.display_name,
                    &report,
                    &[],
                    Some(msg.thread_id.clone()),
                    Some(msg.message_id.clone()),
                );
                match send_quota_message(&state, &cfg, &identity, &store, &contact, reply).await {
                    Ok(method) => {
                        let _ = store.update_message_status(&msg.message_id, "replied");
                        state.emit(DaemonEvent::message(format!(
                            "Shared your AI quota with {} ({method})",
                            contact.alias
                        )));
                    }
                    Err(e) => {
                        tracing::warn!(peer = %contact.alias, error = %e, "Could not answer quota request")
                    }
                }
            }
        },
        Some(QuotaSignal::Report { report, alert }) => {
            state.emit(DaemonEvent::refresh("peer_quota"));
            if contact.trust == TrustLevel::Muted || !alert || !cfg.daemon.notifications {
                return;
            }
            if !state
                .quota_allow(format!("notify:{}", contact.alias), NOTIFY_INTERVAL)
                .await
            {
                return;
            }
            let report = pa2pa_core::quota::sanitize_peer_report(&report);
            let now = Utc::now();
            let best = report
                .providers
                .iter()
                .flat_map(|p| p.windows.iter().map(move |w| (p, w)))
                .filter(|(_, w)| w.resets_at.is_some())
                .max_by(|a, b| a.1.remaining_percent().total_cmp(&b.1.remaining_percent()));
            let detail = match best {
                Some((p, w)) => format!(
                    "{} — {}: {:.0}% left, resets {}",
                    provider_label(&p.provider),
                    w.label,
                    w.remaining_percent(),
                    format_until(w.resets_at.unwrap_or(now), now)
                ),
                None => "Unused AI quota resets soon".into(),
            };
            notify::send_desktop_notification(
                "pa2pa — Spare AI quota",
                &format!("{who} can help"),
                &detail,
            )
            .await;
        }
        Some(QuotaSignal::Declined) => state.emit(DaemonEvent::refresh("peer_quota_declined")),
        _ => {}
    }
}

/// Periodically checks whether a long quota window (e.g. weekly) resets soon with a lot left,
/// and if so tells the selected contacts once per reset.
pub async fn quota_alert_loop(state: Arc<DaemonState>) {
    // Let transports come up first, unless settings change in the meantime.
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        _ = state.quota_alert_notify.notified() => {}
    }
    loop {
        if let Err(e) = run_alert_check(&state).await {
            tracing::warn!(error = %e, "Quota alert check failed");
        }
        tokio::select! {
            _ = tokio::time::sleep(ALERT_CHECK_INTERVAL) => {}
            _ = state.quota_alert_notify.notified() => {}
        }
    }
}

async fn run_alert_check(state: &Arc<DaemonState>) -> Result<()> {
    let cfg = Config::load(&state.paths)?;
    if !cfg.quota.alert_enabled {
        return Ok(());
    }
    let report = state.local_quota(&cfg, false).await;
    let now = Utc::now();
    let mut alert_state = AlertState::load(&state.paths);
    let candidates = alert_candidates(&report, &cfg.quota, &mut alert_state, now);
    if candidates.is_empty() {
        alert_state.save(&state.paths)?;
        return Ok(());
    }

    let recipients = alert_recipients(&cfg.quota, ContactStore::new(&state.paths).list()?);
    let identity = Identity::load_openssh(&cfg.key_path)?;
    let store = Store::open_encrypted(&state.paths.db_path(), identity.clone())?;
    let mut sent = 0usize;
    for contact in &recipients {
        let msg = build_quota_report(&cfg.display_name, &report, &candidates, None, None);
        match send_quota_message(state, &cfg, &identity, &store, contact, msg).await {
            Ok(_) => sent += 1,
            Err(e) => {
                tracing::warn!(peer = %contact.alias, error = %e, "Could not send quota alert")
            }
        }
    }
    // Mark as sent even with zero recipients so it does not retry every 15 minutes.
    alert_state.mark_sent(&candidates, now);
    alert_state.save(&state.paths)?;
    tracing::info!(
        windows = candidates.len(),
        recipients = sent,
        "Broadcast spare-quota alert"
    );
    state.emit(DaemonEvent::message(format!(
        "Told {sent} contact(s) you have spare AI quota before reset"
    )));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_allows_once_per_interval_per_key() {
        let mut map = HashMap::new();
        let t0 = Instant::now();
        let five = Duration::from_secs(300);
        assert!(allow(&mut map, "answer:bob", t0, five));
        assert!(!allow(
            &mut map,
            "answer:bob",
            t0 + Duration::from_secs(10),
            five
        ));
        assert!(allow(
            &mut map,
            "answer:alice",
            t0 + Duration::from_secs(10),
            five
        ));
        assert!(allow(
            &mut map,
            "answer:bob",
            t0 + Duration::from_secs(301),
            five
        ));
    }
}
