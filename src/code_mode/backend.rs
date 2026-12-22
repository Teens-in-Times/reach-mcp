//! JS runtime backend dispatch (QuickJS-NG default, optional V8 worker pool / in-process test).
use super::common;
#[cfg(feature = "js-quickjs")]
use super::quickjs_runtime;
#[cfg(all(test, feature = "js-v8"))]
use super::runtime;
#[cfg(feature = "js-v8")]
use super::worker;
#[cfg(any(feature = "js-quickjs", all(test, feature = "js-v8")))]
use crate::error::{Code, Failure};
use crate::{config::JsEngine, error::Result};
use serde_json::value::RawValue;
use std::sync::{Arc, atomic::AtomicBool};
use tokio::sync::mpsc as tokio_mpsc;

pub(super) enum RuntimeBackend {
    #[cfg(feature = "js-quickjs")]
    QuickJs,
    #[cfg(feature = "js-v8")]
    V8Worker(Arc<worker::WorkerPool>),
    #[cfg(all(test, feature = "js-v8"))]
    V8InProcess,
}

impl RuntimeBackend {
    pub(super) fn for_engine(engine: JsEngine) -> Self {
        match engine {
            JsEngine::QuickJs => {
                #[cfg(feature = "js-quickjs")]
                {
                    Self::QuickJs
                }
                #[cfg(all(not(feature = "js-quickjs"), feature = "js-v8"))]
                {
                    Self::for_v8_default()
                }
            }
            JsEngine::V8 => {
                #[cfg(feature = "js-v8")]
                {
                    Self::for_v8_default()
                }
                #[cfg(all(not(feature = "js-v8"), feature = "js-quickjs"))]
                {
                    Self::QuickJs
                }
            }
        }
    }

    #[cfg(feature = "js-v8")]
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
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => JsEngine::QuickJs,
            #[cfg(feature = "js-v8")]
            Self::V8Worker(_) => JsEngine::V8,
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess => JsEngine::V8,
        }
    }

    pub(super) fn evict_idle(&self) {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => {}
            #[cfg(feature = "js-v8")]
            Self::V8Worker(pool) => pool.evict_idle(),
            #[cfg(all(test, feature = "js-v8"))]
            Self::V8InProcess => {}
        }
    }

    pub(super) fn shutdown(&self) {
        match self {
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => {}
            #[cfg(feature = "js-v8")]
            Self::V8Worker(pool) => pool.shutdown(),
            #[cfg(all(test, feature = "js-v8"))]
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
            #[cfg(feature = "js-quickjs")]
            Self::QuickJs => {
                quickjs_runtime::spawn_runtime(spec, terminated_flag, yield_queued, event_tx)
                    .map_err(|msg| {
                        Failure::new(Code::Internal, msg, "Retry or inspect executor logs.")
                    })
            }
            #[cfg(feature = "js-v8")]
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
            #[cfg(all(test, feature = "js-v8"))]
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
