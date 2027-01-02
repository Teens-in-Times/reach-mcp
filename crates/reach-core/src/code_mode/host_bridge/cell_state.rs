use super::*;

/// Generous per-cell streaming text ceiling so rolling HeadTail captures 50+ MiB logs
/// while infinite tight loops cannot flood the unbounded worker->actor IPC channel.
const MAX_STREAMING_TEXT_BYTES: usize = 64 * 1024 * 1024;

pub(in crate::code_mode) struct CellHostState {
    pub(in crate::code_mode) event_sink: EventSink,
    pub(in crate::code_mode) timer_heap: BinaryHeap<Reverse<(Instant, u64)>>,
    pub(in crate::code_mode) initial_store_keys: HashSet<String>,
    pub(in crate::code_mode) stored_values: HashMap<String, (SharedRawJson, usize)>,
    pub(in crate::code_mode) decoded_caches: std::cell::RefCell<
        HashMap<String, (usize, Arc<crate::code_mode::output::SpillDecodedCache>)>,
    >,
    pub(in crate::code_mode) stored_writes: HashMap<String, (Option<(SharedRawJson, usize)>, u64)>,
    pub(in crate::code_mode) stored_write_seq: u64,
    pub(in crate::code_mode) stored_total_bytes: usize,
    pub(in crate::code_mode) spill_reads: Cell<u64>,
    pub(in crate::code_mode) enabled_tools: Arc<Vec<ToolSpecEntry>>,
    pub(in crate::code_mode) next_tool_call_id: u64,
    pub(in crate::code_mode) total_tool_calls: usize,
    pub(in crate::code_mode) next_timeout_id: u64,
    pub(in crate::code_mode) total_timeouts: usize,
    pub(in crate::code_mode) pending_tool_input_bytes: usize,
    pub(in crate::code_mode) emitted_text_bytes: usize,
    pub(in crate::code_mode) emitted_images: usize,
    pub(in crate::code_mode) emitted_image_bytes: usize,
    pub(in crate::code_mode) truncation_notified: bool,
    pub(in crate::code_mode) exit_requested: bool,
    pub(in crate::code_mode) had_error: bool,
    pub(in crate::code_mode) started_at: Instant,
    pub(in crate::code_mode) terminated_flag: Arc<AtomicBool>,
    pub(in crate::code_mode) yield_sent_this_turn: bool,
    pub(in crate::code_mode) yield_queued: Option<Arc<AtomicBool>>,
    pub(in crate::code_mode) next_call_positional: bool,
}

impl CellHostState {
    pub(in crate::code_mode) fn new(
        enabled_tools: Arc<Vec<ToolSpecEntry>>,
        stored_values: HashMap<String, (SharedRawJson, usize)>,
        spill_caches: HashMap<String, Arc<crate::code_mode::output::SpillDecodedCache>>,
        event_sink: EventSink,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Option<Arc<AtomicBool>>,
    ) -> Self {
        let initial_store_keys: HashSet<String> = stored_values
            .keys()
            .filter(|k| !crate::code_mode::store::is_spill_key(k))
            .cloned()
            .collect();
        let stored_total_bytes: usize = stored_values
            .iter()
            .filter(|(k, _)| !crate::code_mode::store::is_spill_key(k))
            .map(|(k, (_, b))| k.len() + *b)
            .sum();
        let mut seeded_caches = HashMap::with_capacity(spill_caches.len());
        for (k, cache) in spill_caches {
            if let Some((raw, _)) = stored_values.get(&k) {
                seeded_caches.insert(k, (Arc::as_ptr(raw) as usize, cache));
            }
        }
        Self {
            event_sink,
            timer_heap: BinaryHeap::new(),
            initial_store_keys,
            stored_values,
            decoded_caches: std::cell::RefCell::new(seeded_caches),
            stored_writes: HashMap::new(),
            stored_write_seq: 0,
            stored_total_bytes,
            spill_reads: Cell::new(0),
            enabled_tools,
            next_tool_call_id: 1,
            total_tool_calls: 0,
            next_timeout_id: 1,
            total_timeouts: 0,
            pending_tool_input_bytes: 0,
            emitted_text_bytes: 0,
            emitted_images: 0,
            emitted_image_bytes: 0,
            truncation_notified: false,
            exit_requested: false,
            had_error: false,
            started_at: Instant::now(),
            terminated_flag,
            yield_sent_this_turn: false,
            yield_queued,
            next_call_positional: false,
        }
    }

    #[inline]
    pub(in crate::code_mode) fn is_terminated(&self) -> bool {
        self.terminated_flag.load(Ordering::Acquire)
    }

    #[inline]
    pub(in crate::code_mode) fn elapsed_ms(&self) -> f64 {
        self.started_at.elapsed().as_secs_f64() * 1000.0
    }

    pub(in crate::code_mode) fn mark_truncated(&mut self) {
        if self.exit_requested {
            return;
        }
        if !self.truncation_notified {
            self.truncation_notified = true;
            self.event_sink.send(RuntimeEvent::OutputTruncated);
        }
    }

    pub(in crate::code_mode) fn remaining_text_budget(&self) -> usize {
        if self.exit_requested {
            0
        } else {
            MAX_STREAMING_TEXT_BYTES
                .saturating_sub(self.emitted_text_bytes)
                .min(MAX_SINGLE_TEXT_BYTES)
        }
    }

    pub(in crate::code_mode) fn take_text_budget(&mut self) -> Option<usize> {
        let r = self.remaining_text_budget();
        if r == 0 {
            self.mark_truncated();
            None
        } else {
            Some(r)
        }
    }

    pub(in crate::code_mode) fn emit_text(&mut self, mut text: String, was_truncated: bool) {
        if self.exit_requested {
            return;
        }
        if was_truncated {
            self.mark_truncated();
        }
        if text.is_empty() && was_truncated {
            return;
        }
        let remain = MAX_STREAMING_TEXT_BYTES
            .saturating_sub(self.emitted_text_bytes)
            .min(MAX_SINGLE_TEXT_BYTES);
        if remain == 0 {
            self.mark_truncated();
            return;
        }
        let cut = truncate_utf8_in_place(&mut text, remain);
        self.emitted_text_bytes = self.emitted_text_bytes.saturating_add(text.len());
        self.event_sink
            .send(RuntimeEvent::Output(OutputItem::Text { text }));
        if cut {
            self.mark_truncated();
        }
    }

    pub(in crate::code_mode) fn emit_image(&mut self, item: OutputItem) {
        if self.exit_requested {
            return;
        }
        let Some(data_len) = item.media_b64_len() else {
            return;
        };
        if self.emitted_images >= MAX_CELL_IMAGES
            || self.emitted_image_bytes + data_len > MAX_CELL_IMAGE_B64_BYTES
        {
            self.mark_truncated();
            return;
        }
        self.emitted_images += 1;
        self.emitted_image_bytes += data_len;
        self.event_sink.send(RuntimeEvent::Output(item));
    }

    pub(in crate::code_mode) fn delete_stored(&mut self, key: String) {
        if crate::code_mode::store::is_spill_key(&key) {
            return;
        }
        self.decoded_caches.borrow_mut().remove(&key);
        if let Some((_, prev_b)) = self.stored_values.remove(&key) {
            self.stored_total_bytes = self.stored_total_bytes.saturating_sub(key.len() + prev_b);
        }
        if self.initial_store_keys.contains(&key) {
            self.stored_write_seq += 1;
            let seq = self.stored_write_seq;
            self.stored_writes.insert(key, (None, seq));
        } else {
            self.stored_writes.remove(&key);
        }
    }

    pub(in crate::code_mode) fn put_stored(
        &mut self,
        key: String,
        val: Box<RawValue>,
        val_bytes: usize,
    ) -> Result<(), String> {
        if crate::code_mode::store::is_spill_key(&key) {
            return Err(
                "store() keys starting with `_out_` are reserved for spilled outputs".to_string(),
            );
        }
        let prev_bytes = self
            .stored_values
            .get(&key)
            .map_or(0, |(_, b)| key.len() + *b);
        let next_bytes = self.stored_total_bytes.saturating_sub(prev_bytes) + key.len() + val_bytes;
        let is_new = !self.stored_values.contains_key(&key);
        let manual_keys = self
            .stored_values
            .keys()
            .filter(|k| !crate::code_mode::store::is_spill_key(k))
            .count();
        if is_new && manual_keys >= MAX_STORE_KEYS_PER_PRINCIPAL {
            return Err(format!(
                "store() key limit exceeded ({MAX_STORE_KEYS_PER_PRINCIPAL} keys)"
            ));
        }
        if next_bytes > MAX_STORE_BYTES_PER_PRINCIPAL {
            return Err("store() total memory limit exceeded (4 MiB)".to_string());
        }
        self.stored_total_bytes = next_bytes;
        self.stored_write_seq += 1;
        let seq = self.stored_write_seq;
        self.decoded_caches.borrow_mut().remove(&key);
        let val = Arc::new(val);
        self.stored_values
            .insert(key.clone(), (Arc::clone(&val), val_bytes));
        self.stored_writes
            .insert(key, (Some((val, val_bytes)), seq));
        Ok(())
    }

    /// Inject a freshly created `_out_N` spill slot into the running cell's view so
    /// `load(r.spill_key)` works immediately in the same cell (bounded to `MAX_SPILL_SLOTS`).
    pub(in crate::code_mode) fn inject_spill(
        &mut self,
        key: String,
        value: SharedRawJson,
        bytes: usize,
    ) {
        if !crate::code_mode::store::is_spill_key(&key) {
            return;
        }
        let ptr_tag = Arc::as_ptr(&value) as usize;
        self.decoded_caches.borrow_mut().insert(
            key.clone(),
            (
                ptr_tag,
                Arc::new(crate::code_mode::output::SpillDecodedCache::default()),
            ),
        );
        self.stored_values.insert(key, (value, bytes));
        let spill_keys: Vec<(u64, String)> = self
            .stored_values
            .keys()
            .filter(|k| crate::code_mode::store::is_spill_key(k))
            .map(|k| {
                (
                    k.strip_prefix("_out_")
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0),
                    k.clone(),
                )
            })
            .collect();
        if spill_keys.len() > crate::code_mode::store::MAX_SPILL_SLOTS {
            let mut sorted = spill_keys;
            sorted.sort_by_key(|(n, _)| *n);
            let drop_count = sorted.len() - crate::code_mode::store::MAX_SPILL_SLOTS;
            let mut caches = self.decoded_caches.borrow_mut();
            for (_, old_key) in sorted.into_iter().take(drop_count) {
                self.stored_values.remove(&old_key);
                caches.remove(&old_key);
            }
        }
    }

    #[inline]
    pub(in crate::code_mode) fn load_stored(&self, key: &str) -> Option<SharedRawJson> {
        let hit = self.stored_values.get(key).map(|(v, _)| Arc::clone(v));
        if hit.is_some() && crate::code_mode::store::is_spill_key(key) {
            self.spill_reads
                .set(self.spill_reads.get().saturating_add(1));
        }
        hit
    }

    pub(in crate::code_mode) fn load_stored_with_cache(
        &self,
        key: &str,
    ) -> Option<(
        SharedRawJson,
        Arc<crate::code_mode::output::SpillDecodedCache>,
    )> {
        let (v, _) = self.stored_values.get(key)?;
        if crate::code_mode::store::is_spill_key(key) {
            self.spill_reads
                .set(self.spill_reads.get().saturating_add(1));
        }
        let raw = Arc::clone(v);
        let ptr_tag = Arc::as_ptr(&raw) as usize;
        let mut caches = self.decoded_caches.borrow_mut();
        if let Some((saved_tag, cache)) = caches.get(key)
            && *saved_tag == ptr_tag
        {
            return Some((raw, Arc::clone(cache)));
        }
        let fresh = Arc::new(crate::code_mode::output::SpillDecodedCache::default());
        caches.insert(key.to_owned(), (ptr_tag, Arc::clone(&fresh)));
        Some((raw, fresh))
    }

    pub(in crate::code_mode) fn sorted_store_keys(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.stored_values.keys().cloned().collect();
        keys.sort();
        keys
    }

    pub(in crate::code_mode) fn check_and_reserve_tool_call(
        &mut self,
        idx: usize,
        input_bytes: usize,
    ) -> Result<(String, String), String> {
        if self.total_tool_calls >= MAX_NESTED_TOOL_CALLS {
            return Err(format!(
                "nested tool call limit exceeded ({MAX_NESTED_TOOL_CALLS})"
            ));
        }
        if self.pending_tool_input_bytes.saturating_add(input_bytes)
            > MAX_PENDING_HOST_BYTES_PER_CELL
        {
            return Err(format!(
                "pending nested tool input buffer exceeded ({MAX_PENDING_HOST_BYTES_PER_CELL} bytes); await existing calls first"
            ));
        }
        let Some(spec) = self.enabled_tools.get(idx) else {
            return Err("tool index out of range".to_string());
        };
        let op_name = spec.op_name.clone();
        let id = format!("t-{}", self.next_tool_call_id);
        self.next_tool_call_id += 1;
        self.total_tool_calls += 1;
        self.pending_tool_input_bytes = self.pending_tool_input_bytes.saturating_add(input_bytes);
        Ok((id, op_name))
    }

    pub(in crate::code_mode) fn send_tool_call(
        &mut self,
        id: String,
        op_name: String,
        input: Box<RawValue>,
        input_bytes: usize,
    ) {
        let positional = std::mem::take(&mut self.next_call_positional);
        self.event_sink.send(RuntimeEvent::ToolCall {
            id,
            op_name,
            input,
            input_bytes,
            positional,
        });
    }

    #[inline]
    pub(in crate::code_mode) fn release_tool_input_bytes(&mut self, bytes: usize) {
        self.pending_tool_input_bytes = self.pending_tool_input_bytes.saturating_sub(bytes);
    }

    pub(in crate::code_mode) fn schedule_timeout(
        &mut self,
        pending_len: usize,
        delay_ms: u64,
    ) -> Result<u64, String> {
        if pending_len >= MAX_PENDING_TIMEOUTS || self.total_timeouts >= MAX_TOTAL_TIMEOUTS {
            return Err(format!(
                "setTimeout limit exceeded (max {MAX_PENDING_TIMEOUTS} pending / {MAX_TOTAL_TIMEOUTS} total)"
            ));
        }
        let id = self.next_timeout_id;
        self.next_timeout_id += 1;
        self.total_timeouts += 1;
        let fire_at = Instant::now() + Duration::from_millis(delay_ms);
        self.timer_heap.push(Reverse((fire_at, id)));
        Ok(id)
    }

    pub(in crate::code_mode) fn pop_due_timer(
        &mut self,
        now: Instant,
        mut is_pending: impl FnMut(u64) -> bool,
    ) -> Option<u64> {
        while let Some(&Reverse((when, id))) = self.timer_heap.peek() {
            if !is_pending(id) {
                self.timer_heap.pop();
                continue;
            }
            if when <= now {
                self.timer_heap.pop();
                return Some(id);
            }
            break;
        }
        None
    }

    pub(in crate::code_mode) fn next_timer_deadline(
        &mut self,
        mut is_pending: impl FnMut(u64) -> bool,
    ) -> Option<Instant> {
        while let Some(&Reverse((when, id))) = self.timer_heap.peek() {
            if is_pending(id) {
                return Some(when);
            }
            self.timer_heap.pop();
        }
        None
    }

    pub(in crate::code_mode) fn request_yield(&mut self) {
        if !self.exit_requested && !self.yield_sent_this_turn {
            self.yield_sent_this_turn = true;
            let should_send = self
                .yield_queued
                .as_ref()
                .is_none_or(|f| !f.swap(true, Ordering::AcqRel));
            if should_send {
                self.event_sink.send(RuntimeEvent::YieldRequested);
            }
        }
    }

    pub(in crate::code_mode) fn send_result(&mut self, error_text: Option<String>, oom: bool) {
        let mut writes: Vec<_> = self
            .stored_writes
            .drain()
            .map(|(k, (val, seq))| (k, val, seq))
            .collect();
        writes.sort_by_key(|(_, _, seq)| *seq);
        let ordered: Vec<StoredWrite> = writes.into_iter().map(|(k, v, _)| (k, v)).collect();
        let error_text = if self.exit_requested {
            None
        } else if oom {
            Some(OOM_ERROR_TEXT.to_string())
        } else {
            error_text.map(format::augment_sandbox_error)
        };
        if error_text.is_some() {
            self.had_error = true;
        }
        self.event_sink.send(RuntimeEvent::Result {
            stored_writes: ordered,
            error_text,
            spill_reads: self.spill_reads.get(),
        });
    }
}

#[cfg(test)]
mod streaming_budget_tests {
    use super::*;

    #[test]
    fn streaming_text_cap_bounds_emitted_bytes_and_marks_truncated() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut host = CellHostState::new(
            Arc::new(Vec::new()),
            HashMap::new(),
            HashMap::new(),
            EventSink::Channel(tx),
            Arc::new(AtomicBool::new(false)),
            None,
        );
        host.emitted_text_bytes = MAX_STREAMING_TEXT_BYTES - 10;
        assert_eq!(host.take_text_budget(), Some(10));
        host.emit_text("0123456789abcdef".to_string(), false);
        assert_eq!(host.emitted_text_bytes, MAX_STREAMING_TEXT_BYTES);
        assert!(host.truncation_notified);
        assert_eq!(host.take_text_budget(), None);
        host.emit_text("overflow".to_string(), false);
        let mut text_chunks = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let RuntimeEvent::Output(OutputItem::Text { text }) = ev {
                text_chunks.push(text);
            }
        }
        assert_eq!(text_chunks, vec!["0123456789"]);
    }
}
