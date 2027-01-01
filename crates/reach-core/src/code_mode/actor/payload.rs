//! Output payload budgeting, reversible spill preparation, and live-tail delta snapshots.
use super::CellActor;
use crate::{
    code_mode::{
        common, output,
        store::{SpillCommit, spill_text_entry_reversible},
        types::{BYTES_PER_TOKEN, MAX_IMAGES_PER_RESPONSE},
    },
    process::{LiveTail, LiveTailSnapshot},
    util::lock_or_recover,
};
use std::sync::Arc;

const LIVE_TAIL_DELTA_BYTES: usize = 1024;

pub(super) type PendingSpill = SpillCommit;

pub(super) fn drain_raw_snapshot(out: &mut output::OutputBuffer) -> output::RawSnapshot {
    out.drain_raw()
}

fn fits_budget_without_mutation(raw: &output::RawSnapshot, max_tokens: usize) -> bool {
    if !raw.collected.gaps.is_empty() {
        return false;
    }
    let max_bytes = max_tokens.saturating_mul(BYTES_PER_TOKEN);
    let wire_cap = output::wire_cap_for_raw_budget(max_bytes);
    let mut total_text_bytes = 0usize;
    let mut total_wire_bytes = 0usize;
    let mut prev_text_needs_nl = false;
    let mut images = 0usize;
    for item in &raw.collected.items {
        match item {
            common::OutputItem::Text { text } => {
                if prev_text_needs_nl {
                    total_text_bytes = total_text_bytes.saturating_add(1);
                    if wire_cap.is_some() {
                        total_wire_bytes = total_wire_bytes.saturating_add(2);
                    }
                }
                total_text_bytes = total_text_bytes.saturating_add(text.len());
                if total_text_bytes > max_bytes {
                    return false;
                }
                if let Some(cap) = wire_cap {
                    total_wire_bytes =
                        total_wire_bytes.saturating_add(output::json_escaped_len(text));
                    if total_wire_bytes > cap {
                        return false;
                    }
                }
                prev_text_needs_nl = !text.ends_with('\n');
            }
            common::OutputItem::Image { .. }
            | common::OutputItem::Audio { .. }
            | common::OutputItem::ResourceBlob { .. } => {
                images += 1;
                if images > MAX_IMAGES_PER_RESPONSE {
                    return false;
                }
            }
        }
    }
    true
}

/// Apply token/image budgeting with deferred spill without cloning `raw` on the common
/// in-budget path. Returns `(items_to_send, truncated, pending_spill, rollback_original)`:
/// - `rollback_original == None` means `items_to_send` is the unmodified `raw.collected.items`
///   (with no collector gaps) and can be recovered from `Err(failed_output.items)` on a failed
///   `oneshot::send`.
/// - `rollback_original == Some(orig)` means truncation/spill or gap rendering ran and `orig`
///   holds the lossless pre-truncation `RawSnapshot` for rollback.
#[cfg(test)]
pub(in crate::code_mode) fn prepare_delivery_snapshot(
    stores: &Arc<std::sync::RwLock<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    raw: output::RawSnapshot,
    max_tokens: usize,
) -> (
    Vec<common::OutputItem>,
    bool,
    Option<PendingSpill>,
    Option<output::RawSnapshot>,
) {
    prepare_delivery_snapshot_with_redaction(stores, store_key, raw, max_tokens, false)
}

pub(in crate::code_mode) fn prepare_delivery_snapshot_with_redaction(
    stores: &Arc<std::sync::RwLock<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    mut raw: output::RawSnapshot,
    max_tokens: usize,
    redact_secrets: bool,
) -> (
    Vec<common::OutputItem>,
    bool,
    Option<PendingSpill>,
    Option<output::RawSnapshot>,
) {
    if redact_secrets {
        for item in &mut raw.collected.items {
            if let common::OutputItem::Text { text } = item
                && let std::borrow::Cow::Owned(clean) = crate::util::redact::redact_secrets(text)
            {
                *text = clean;
            }
        }
    }
    if fits_budget_without_mutation(&raw, max_tokens) {
        return (raw.collected.items, raw.runtime_truncated, None, None);
    }
    let working = raw.collected.clone();
    let mut pending: Option<PendingSpill> = None;
    let mut cb = |text: &str| {
        let commit = spill_text_entry_reversible(stores, store_key, text)?;
        let key = commit.key.clone();
        pending = Some(commit);
        Some(key)
    };
    let (items, truncated) =
        output::render_collected(working, max_tokens, raw.runtime_truncated, Some(&mut cb));
    (items, truncated, pending, Some(raw))
}

#[cfg(test)]
fn drain_snapshot_with_deferred_spill(
    stores: &Arc<std::sync::RwLock<crate::code_mode::store::StoreRegistry>>,
    store_key: &str,
    raw: &output::RawSnapshot,
    max_tokens: usize,
) -> (Vec<common::OutputItem>, bool, Option<PendingSpill>) {
    let (items, truncated, pending, _) =
        prepare_delivery_snapshot(stores, store_key, raw.clone(), max_tokens);
    (items, truncated, pending)
}

pub(in crate::code_mode) fn items_byte_len(items: &[common::OutputItem]) -> usize {
    items
        .iter()
        .map(|i| match i {
            common::OutputItem::Text { text } => text.len(),
            common::OutputItem::Image { bytes, .. }
            | common::OutputItem::Audio { bytes, .. }
            | common::OutputItem::ResourceBlob { bytes, .. } => *bytes,
        })
        .sum()
}

pub(in crate::code_mode) fn saved_delivery_bytes(
    delivered_bytes: usize,
    rollback_snapshot: Option<&output::RawSnapshot>,
) -> u64 {
    rollback_snapshot
        .map(|orig| items_byte_len(&orig.collected.items).saturating_sub(delivered_bytes) as u64)
        .unwrap_or(0)
}

impl CellActor {
    pub(super) fn has_recent_live_tail(&self, max_idle_ms: u64) -> bool {
        let tails = lock_or_recover(&self.active_live_tail);
        let limit = std::time::Duration::from_millis(max_idle_ms);
        tails
            .iter()
            .any(|t| t.last_output_age().is_some_and(|age| age < limit))
    }

    pub(super) fn snapshot_live_tail(&self) -> Option<LiveTailSnapshot> {
        let tails: Vec<Arc<LiveTail>> = lock_or_recover(&self.active_live_tail).clone();
        if tails.is_empty() {
            return None;
        }
        let mut combined_delta = String::new();
        let mut first_warning = None;
        let mut max_elapsed = 0u64;
        let mut sum_bytes = 0u64;
        let per_budget = (LIVE_TAIL_DELTA_BYTES / tails.len()).max(128);
        for lt in &tails {
            let snap = lt.read_delta(per_budget);
            max_elapsed = max_elapsed.max(snap.elapsed_ms);
            sum_bytes = sum_bytes.saturating_add(snap.total_bytes);
            if let Some(d) = snap.delta {
                if !combined_delta.is_empty() {
                    combined_delta.push('\n');
                }
                combined_delta.push_str(&d);
            }
            if first_warning.is_none() {
                first_warning = snap.idle_warning;
            }
        }
        if self.redact_secrets && !combined_delta.is_empty() {
            combined_delta = crate::util::redact::redact_secrets(&combined_delta).into_owned();
        }
        if combined_delta.len() > LIVE_TAIL_DELTA_BYTES {
            let mut end = LIVE_TAIL_DELTA_BYTES;
            while end > 0 && !combined_delta.is_char_boundary(end) {
                end -= 1;
            }
            combined_delta.truncate(end);
        }
        let delta = (!combined_delta.is_empty()).then_some(combined_delta);
        let idle_warning = first_warning;
        if delta.is_some() || idle_warning.is_some() {
            Some(LiveTailSnapshot {
                elapsed_ms: max_elapsed,
                total_bytes: sum_bytes,
                delta,
                idle_warning,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code_mode::store::rollback_spill_commit;
    use crate::code_mode::store::{StoreRegistry, get_spill};
    use crate::util::rwlock_read_or_recover;
    use std::sync::RwLock;

    #[test]
    fn deferred_spill_rollback_preserves_seq_and_raw_snapshot() {
        let stores = Arc::new(RwLock::new(StoreRegistry::default()));
        let mut out = output::OutputBuffer::default();
        let payload = "HEAD_LINE\n".to_string()
            + &"middle_payload_line_0123456789\n".repeat(40)
            + "TAIL_LINE";
        out.push(common::OutputItem::Text {
            text: payload.clone(),
        });

        let raw = drain_raw_snapshot(&mut out);
        assert!(!raw.runtime_truncated);
        let (items, truncated, pending) =
            drain_snapshot_with_deferred_spill(&stores, "cred-rb", &raw, 80);
        assert!(truncated);
        let Some(pending) = pending else {
            panic!("expected pending spill");
        };
        assert_eq!(pending.key, "_out_1");
        assert_eq!(items.len(), 1);
        assert!(get_spill(&stores, "cred-rb", "_out_1").is_some());

        // Simulate failed delivery: rollback spill and restore original untruncated snapshot.
        rollback_spill_commit(&stores, "cred-rb", pending);
        out.restore_front(raw);

        assert!(get_spill(&stores, "cred-rb", "_out_1").is_none());
        let seq = rwlock_read_or_recover(&stores)
            .buckets
            .get("cred-rb")
            .map_or(0, |b| b.spill_seq);
        assert_eq!(seq, 0);

        let (restored, restored_trunc) = out.drain(usize::MAX / 4, None);
        assert!(!restored_trunc);
        assert_eq!(restored.len(), 1);
        match &restored[0] {
            common::OutputItem::Text { text } => {
                assert_eq!(text, &payload);
                assert!(!text.contains("cell spill load(\"_out_"));
            }
            _ => panic!("expected text item"),
        }
    }

    #[test]
    fn drain_raw_snapshot_preserves_all_ten_images_and_truncated_flag() {
        let mut out = crate::code_mode::output::OutputBuffer::default();
        for i in 0..10 {
            out.push(common::OutputItem::Image {
                mime_type: "image/png".to_string(),
                data: format!("img{i}"),
                bytes: 4,
            });
        }
        let raw = drain_raw_snapshot(&mut out);
        assert_eq!(raw.collected.items.len(), 10);
        assert!(!raw.runtime_truncated);
        let stores = Arc::new(RwLock::new(
            crate::code_mode::store::StoreRegistry::default(),
        ));
        let (delivered, delivered_trunc, _) =
            drain_snapshot_with_deferred_spill(&stores, "cred-img", &raw, usize::MAX / 4);
        assert_eq!(delivered.len(), 8);
        assert!(delivered_trunc);
        out.restore_front(raw);
        let restored = drain_raw_snapshot(&mut out);
        assert_eq!(restored.collected.items.len(), 10);
        assert!(!restored.runtime_truncated);
    }

    #[test]
    fn wire_cap_triggers_deferred_spill_for_escaped_heavy_text() {
        let mut out = output::OutputBuffer::default();
        // 8,800 raw bytes with heavy backslashes and newlines (> 13,000 JSON-escaped bytes).
        let text = "a\\b\\c\\d\n".repeat(1_100);
        assert_eq!(text.len(), 8_800);
        assert!(output::json_escaped_len(&text) > output::ANTIGRAVITY_MAX_WIRE_BYTES);
        out.push(common::OutputItem::Text { text });

        let raw = drain_raw_snapshot(&mut out);
        let max_tokens = 8_800 / BYTES_PER_TOKEN; // 2,200
        assert!(!fits_budget_without_mutation(&raw, max_tokens));

        let stores = Arc::new(RwLock::new(StoreRegistry::default()));
        let (items, truncated, pending, rollback) =
            prepare_delivery_snapshot(&stores, "cred-wire", raw, max_tokens);
        assert!(truncated);
        assert!(pending.is_some());
        assert!(rollback.is_some());
        let common::OutputItem::Text { text: rendered } = &items[0] else {
            panic!("expected text item");
        };
        assert!(output::json_escaped_len(rendered) <= output::ANTIGRAVITY_MAX_WIRE_BYTES);
    }
}
