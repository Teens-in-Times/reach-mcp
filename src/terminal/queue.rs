use super::{
    record::{Delivery, State},
    session::Session,
};
use crate::{
    error::{Code, Failure, Result},
    util::lock_or_recover,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Condvar, Mutex},
};
use tokio::sync::Notify;
use uuid::Uuid;

pub(super) struct Sent {
    pub(super) fingerprint: String,
    pub(super) delivery: Mutex<(Delivery, Option<Failure>)>,
    pub(super) changed: Notify,
}

const USER_INPUT_CAPACITY: usize = 32;
pub(super) const RESPONSE_CAPACITY: usize = 32;

struct InputQueueState {
    user: VecDeque<(Vec<u8>, Arc<Sent>)>,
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
            q.user.drain(..).map(|(_, sent)| sent).collect()
        };
        for sent in pending {
            let mut delivery = lock_or_recover(&sent.delivery);
            if matches!(delivery.0, Delivery::Queued) {
                *delivery = (
                    Delivery::Unknown,
                    Some(Failure::new(
                        Code::Interrupted,
                        "Terminal closed before input could be written",
                        "Inspect the final screen; input may have been partly delivered and must not be blindly resent.",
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
        sent: Arc<Sent>,
    ) -> std::result::Result<(), TrySendInputError> {
        let mut q = lock_or_recover(&self.0.state);
        if q.closed {
            return Err(TrySendInputError::Disconnected);
        }
        if q.user.len() >= USER_INPUT_CAPACITY {
            return Err(TrySendInputError::Full);
        }
        q.user.push_back((bytes, sent));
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
    Input(Vec<u8>, Arc<Sent>),
    Response(Vec<u8>),
}

pub(super) struct InputReceiver(Arc<InputQueue>);

impl InputReceiver {
    pub(super) fn recv(&self) -> Option<Message> {
        let mut q = lock_or_recover(&self.0.state);
        loop {
            if q.closed {
                return None;
            }
            if let Some((b, s)) = q.user.pop_front() {
                return Some(Message::Input(b, s));
            }
            if let Some(b) = q.responses.pop_front() {
                return Some(Message::Response(b));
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
    let queue = Arc::new(InputQueue {
        state: Mutex::new(InputQueueState {
            user: VecDeque::new(),
            responses: VecDeque::new(),
            closed: false,
        }),
        ready: Condvar::new(),
    });
    (
        InputSender(queue.clone()),
        ResponseSender(queue.clone()),
        InputReceiver(queue),
    )
}

pub(super) fn lookup_input(
    inputs: &HashMap<Uuid, Arc<Sent>>,
    id: Uuid,
    fingerprint: &str,
) -> Result<Option<Arc<Sent>>> {
    let Some(sent) = inputs.get(&id) else {
        return Ok(None);
    };
    if sent.fingerprint != fingerprint {
        return Err(Failure::conflict("input_id belongs to different bytes"));
    }
    Ok(Some(sent.clone()))
}

pub(super) fn resolve_or_enqueue_input(
    s: &Session,
    explicit_id: Option<Uuid>,
    fingerprint: String,
    bytes: Vec<u8>,
) -> Result<Arc<Sent>> {
    let inputs = explicit_id.map(|_| lock_or_recover(&s.inputs));
    if let (Some(id), Some(ledger)) = (explicit_id, inputs.as_deref()) {
        if let Some(sent) = lookup_input(ledger, id, &fingerprint)? {
            return Ok(sent);
        }
        if ledger.len() >= 4096 {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Terminal input retry ledger reached 4096 entries",
                "Open a new terminal when safe; previous input identities are not forgotten.",
            ));
        }
    }
    let r = lock_or_recover(&s.record);
    if r.output_expired {
        return Err(Failure::new(
            Code::OutputExpired,
            "Terminal output expired or executor restarted",
            "Open a new terminal; expired terminals cannot accept input.",
        ));
    }
    if r.state != State::Running {
        return Err(Failure::new(
            Code::InvalidState,
            "Terminal is not running",
            "Read terminal state; input was not queued.",
        ));
    }
    drop(r);
    let sent = Arc::new(Sent {
        fingerprint,
        delivery: Mutex::new((Delivery::Queued, None)),
        changed: Notify::new(),
    });
    let controls = lock_or_recover(&s.controls);
    let c = controls.as_ref().ok_or_else(|| {
        Failure::new(Code::InvalidState, "Terminal is closing", "Read its state.")
    })?;
    c.sender
        .try_send(bytes, sent.clone())
        .map_err(|err| match err {
            TrySendInputError::Full => Failure::new(
                Code::CapacityExceeded,
                "Terminal input queue is full",
                "Read terminal state and retry later with the same input_id; this call was not queued.",
            ),
            TrySendInputError::Disconnected => Failure::new(
                Code::InvalidState,
                "Terminal is closing",
                "Read terminal state; input was not queued.",
            ),
        })?;
    if let (Some(id), Some(mut ledger)) = (explicit_id, inputs) {
        ledger.insert(id, sent.clone());
    }
    Ok(sent)
}
