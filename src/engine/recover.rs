use super::{Context, blocking, schedule::Work};
use crate::{
    error::{Code, Failure, Result},
    jobs::Jobs,
    operation::{RecoverArgs, RecoveryAction},
    policy::Policy,
    results,
};
use std::path::Path;
use uuid::Uuid;

pub(super) fn ended_task(jobs: &Jobs, owner: &str, id: Uuid) -> Result<()> {
    let t = jobs.get_owned(owner, id)?;
    let r = crate::util::lock_or_recover(&t.record);
    if !r.phase.is_terminal() {
        return Err(Failure::new(
            Code::InvalidState,
            "Recovery source task is still active",
            "Wait for its confirmed outcome or cancel a queued task first.",
        ));
    }
    if matches!(r.phase, crate::jobs::Phase::Expired { .. }) {
        return Err(Failure::new(
            Code::OutputExpired,
            "Recovery source expired",
            "Use an independent backup; this task identity is retained and will not execute again.",
        ));
    }
    Ok(())
}

impl Context<'_> {
    pub(crate) async fn recover(self, a: RecoverArgs) -> Result<results::RecoveryReply> {
        if matches!(a.recovery, RecoveryAction::Inspect) {
            ended_task(&self.hand.jobs, &self.principal.id, a.source_task_id)?;
            let jobs = self.hand.jobs.clone();
            let config = self.hand.config.clone();
            let base_policy = self.hand.base_policy.clone();
            let principal = self.principal.clone();
            blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                crate::journal::inspect(
                    &jobs.recovery_root(),
                    a.source_task_id,
                    &principal.id,
                    &policy,
                )
            })
            .await
            .map(results::RecoveryReply::Inspection)
        } else {
            self.hand
                .submit_with_cancel_ct(
                    self.principal,
                    Work::Recover(a),
                    self.cancel.clone(),
                    self.request_ct.clone(),
                    self.internal_task_id,
                    self.default_cwd.map(Path::to_path_buf),
                    None,
                )
                .await
                .map(results::RecoveryReply::Mutation)
        }
    }
}
