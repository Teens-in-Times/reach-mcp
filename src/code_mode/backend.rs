//! JS runtime backend dispatch (V8 worker pool in production, in-process V8 isolate in unit tests).
#[cfg(test)]
use super::runtime;
use super::{common, worker};
#[cfg(test)]
use crate::error::{Code, Failure};
use crate::{config::JsEngine, error::Result};
use serde_json::value::RawValue;
use std::sync::{Arc, atomic::AtomicBool};
use tokio::sync::mpsc as tokio_mpsc;

pub(super) enum RuntimeBackend {
    V8Worker(Arc<worker::WorkerPool>),
    #[cfg(test)]
    V8InProcess,
}

impl RuntimeBackend {
    pub(super) fn for_engine(_engine: JsEngine) -> Self {
        Self::for_v8_default()
    }

    fn for_v8_default() -> Self {
        #[cfg(test)]
        {
            Self::V8InProcess
        }
        #[cfg(not(test))]
        {
            Self::V8Worker(worker::WorkerPool::new(None, 4))
        }
    }

    pub(super) fn engine(&self) -> JsEngine {
        match self {
            Self::V8Worker(_) => JsEngine::V8,
            #[cfg(test)]
            Self::V8InProcess => JsEngine::V8,
        }
    }

    pub(super) fn evict_idle(&self) {
        match self {
            Self::V8Worker(pool) => pool.evict_idle(),
            #[cfg(test)]
            Self::V8InProcess => {}
        }
    }

    pub(super) fn shutdown(&self) {
        match self {
            Self::V8Worker(pool) => pool.shutdown(),
            #[cfg(test)]
            Self::V8InProcess => {}
        }
    }

    pub(super) async fn spawn(
        &self,
        owner: String,
        spec: common::RuntimeSpec,
        enabled_tools_raw: &RawValue,
        terminated_flag: Arc<AtomicBool>,
        yield_queued: Arc<AtomicBool>,
        event_tx: tokio_mpsc::UnboundedSender<common::RuntimeEvent>,
    ) -> Result<common::RuntimeSender> {
        let _ = (&owner, enabled_tools_raw);
        match self {
            Self::V8Worker(pool) => {
                worker::spawn_worker(
                    pool,
                    owner,
                    spec,
                    enabled_tools_raw,
                    terminated_flag,
                    yield_queued,
                    event_tx,
                )
                .await
            }
            #[cfg(test)]
            Self::V8InProcess => {
                let (tx, isolate) =
                    runtime::spawn_runtime(spec, terminated_flag, yield_queued, event_tx)
                        .await
                        .map_err(|msg| {
                            Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
                        })?;
                Ok(common::RuntimeSender::V8InProcess { tx, isolate })
            }
        }
    }
}
