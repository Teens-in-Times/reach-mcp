// Adapted in part from QwinkleTee/fastsh (MIT License)
use super::{record::Delivery, session::Session};
use crate::{
    error::{Code, Failure, Result},
    util::lock_or_recover,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::Notify;
use uuid::Uuid;

pub(super) struct Sent {
    pub(super) fingerprint: String,
    pub(super) delivery: Mutex<(Delivery, Option<Failure>)>,
    pub(super) cancel_write: AtomicBool,
    pub(super) changed: Notify,
}

const USER_INPUT_CAPACITY: usize = 32;
pub(super) const RESPONSE_CAPACITY: usize = 32;

struct InputQueueState {
    user: VecDeque<(Vec<u8>, bool, Arc<Sent>)>,
    responses: VecDeque<Vec<u8>>,
    closed: bool,
}

pub(super) struct InputQueue {
    state: Mutex<InputQueueState>,
    ready: Condvar,
}

impl InputQueue {
    pub(super) fn close_and_drain(&self) {
        let pending: Vec<Arc<Sent>> = {
            let mut q = lock_or_recover(&self.state);
            q.closed = true;
            q.responses.clear();
            self.ready.notify_all();
            q.user.drain(..).map(|(_, _, sent)| sent).collect()
        };
        for sent in pending {
            sent.cancel_write.store(true, Ordering::Release);
            let mut delivery = lock_or_recover(&sent.delivery);
            if matches!(delivery.0, Delivery::Queued) {
                *delivery = (
                    Delivery::Unknown,
                    Some(Failure::new(
                        Code::Interrupted,
                        "Process closed before input could be written",
                        "Inspect the final output; input may have been partly delivered and must not be blindly resent.",
                    )),
                );
                sent.changed.notify_waiters();
            }
        }
    }
}

pub(super) enum TrySendInputError {
    Full,
    Disconnected,
}

pub(super) struct InputSender(pub(super) Arc<InputQueue>);

impl InputSender {
    pub(super) fn try_send(
        &self,
        bytes: Vec<u8>,
        eof: bool,
        sent: Arc<Sent>,
    ) -> std::result::Result<(), TrySendInputError> {
        let mut q = lock_or_recover(&self.0.state);
        if q.closed {
            return Err(TrySendInputError::Disconnected);
        }
        if q.user.len() >= USER_INPUT_CAPACITY {
            return Err(TrySendInputError::Full);
        }
        q.user.push_back((bytes, eof, sent));
        self.0.ready.notify_one();
        Ok(())
    }
}

impl Drop for InputSender {
    fn drop(&mut self) {
        self.0.close_and_drain();
    }
}

pub(super) struct ResponseSender(Arc<InputQueue>);

impl ResponseSender {
    pub(super) fn try_send(&self, bytes: Vec<u8>) -> bool {
        let mut q = lock_or_recover(&self.0.state);
        if q.closed || q.responses.len() >= RESPONSE_CAPACITY {
            return false;
        }
        q.responses.push_back(bytes);
        self.0.ready.notify_one();
        true
    }
}

pub(super) enum Message {
    Input(Vec<u8>, bool, Arc<Sent>),
    Response(Vec<u8>),
}

pub(super) struct InputReceiver(Arc<InputQueue>);

impl InputReceiver {
    pub(super) fn recv(&self) -> Option<Message> {
        let mut q = lock_or_recover(&self.0.state);
        loop {
            if let Some((bytes, eof, sent)) = q.user.pop_front() {
                return Some(Message::Input(bytes, eof, sent));
            }
            if let Some(bytes) = q.responses.pop_front() {
                return Some(Message::Response(bytes));
            }
            if q.closed {
                return None;
            }
            q = self.0.ready.wait(q).unwrap_or_else(|e| {
                self.0.state.clear_poison();
                e.into_inner()
            });
        }
    }
}

impl Drop for InputReceiver {
    fn drop(&mut self) {
        self.0.close_and_drain();
    }
}

pub(super) fn input_channel() -> (InputSender, ResponseSender, InputReceiver) {
    let q = Arc::new(InputQueue {
        state: Mutex::new(InputQueueState {
            user: VecDeque::new(),
            responses: VecDeque::new(),
            closed: false,
        }),
        ready: Condvar::new(),
    });
    (
        InputSender(q.clone()),
        ResponseSender(q.clone()),
        InputReceiver(q),
    )
}

pub(super) fn lookup_input(
    inputs: &HashMap<Uuid, Arc<Sent>>,
    id: Uuid,
    fingerprint: &str,
) -> Result<Option<Arc<Sent>>> {
    if let Some(prev) = inputs.get(&id) {
        if prev.fingerprint != fingerprint {
            return Err(Failure::conflict(
                "input_id belongs to different input arguments",
            ));
        }
        return Ok(Some(prev.clone()));
    }
    Ok(None)
}

pub(super) fn resolve_or_enqueue_input(
    s: &Session,
    explicit_id: Option<Uuid>,
    fingerprint: String,
    normalized: &crate::terminal::protocol::NormalizedInput,
    is_pty: bool,
) -> Result<(Arc<Sent>, bool)> {
    let mut inputs = lock_or_recover(&s.inputs);
    if let Some(explicit) = explicit_id
        && let Some(prev) = lookup_input(&inputs, explicit, &fingerprint)?
    {
        return Ok((prev, false));
    }
    // Fail-closed circuit breaker: reject any new input once a session's stdin pipe is desynchronized.
    s.ensure_stdin_writable()?;
    if explicit_id.is_some() && inputs.len() >= 4096 {
        return Err(Failure::new(
            Code::CapacityExceeded,
            "Process input retry ledger capacity reached",
            "Open a new process session if needed.",
        ));
    }
    // Serialize ConPTY CR-tail state under `s.inputs` so concurrent sends observe and
    // advance `last_conpty_ended_cr` in exact enqueue order, and failed sends never drift it.
    let prev_cr = s
        .last_conpty_ended_cr
        .load(std::sync::atomic::Ordering::Acquire);
    let mut effective = normalized.clone();
    let mut conpty_newline_rewritten = false;
    let next_cr = if let Some(ref text) = effective.text {
        let (rewritten, cr_tail, newline_rewritten) =
            crate::terminal::protocol::normalize_windows_conpty_text_detailed(
                cfg!(windows),
                is_pty,
                effective.paste,
                text,
                prev_cr,
            );
        if let Some(rewritten) = rewritten {
            effective.text = Some(rewritten);
            conpty_newline_rewritten = newline_rewritten;
        }
        if effective.key.is_some() {
            false
        } else {
            cr_tail
        }
    } else {
        false
    };
    let bytes = crate::terminal::protocol::encode(&effective, s)?;
    let (is_active, output_expired) = {
        let r = lock_or_recover(&s.record);
        (r.state.active(), r.output_expired)
    };
    if output_expired {
        return Err(Failure::new(
            Code::OutputExpired,
            "Process output expired or executor restarted",
            "Open a new process with proc_open.",
        ));
    }
    let controls = lock_or_recover(&s.controls);
    let c = controls.as_ref().ok_or_else(|| {
        Failure::new(
            Code::InvalidState,
            "Process is not accepting input",
            "Check process state with proc_read or tasks.",
        )
    })?;
    if !is_active {
        return Err(Failure::new(
            Code::InvalidState,
            "Process is closed",
            "Start a new process with proc_open.",
        ));
    }
    let sent = Arc::new(Sent {
        fingerprint,
        delivery: Mutex::new((Delivery::Queued, None)),
        cancel_write: AtomicBool::new(false),
        changed: Notify::new(),
    });
    match c.sender.try_send(bytes, effective.eof, sent.clone()) {
        Ok(()) => {}
        Err(TrySendInputError::Full) => {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Process input queue is full",
                "Wait for output to drain before sending more input.",
            ));
        }
        Err(TrySendInputError::Disconnected) => {
            return Err(Failure::new(
                Code::InvalidState,
                "Process stdin is closed",
                "Check process state with proc_read or tasks.",
            ));
        }
    }
    s.last_conpty_ended_cr
        .store(next_cr, std::sync::atomic::Ordering::Release);
    if let Some(explicit) = explicit_id {
        inputs.insert(explicit, sent.clone());
    }
    Ok((sent, conpty_newline_rewritten))
}
