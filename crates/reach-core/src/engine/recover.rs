use super::{Context, WorkspaceCache, blocking, schedule::Work};
use crate::{
    error::{Code, Failure, Result},
    jobs::Jobs,
    operation::RecoverArgs,
    policy::Policy,
    results::{self, MutationReply, TaskOutput},
};
use std::path::Path;
use uuid::Uuid;

fn invalidate_after_recovery(ws: &WorkspaceCache, reply: &MutationReply) {
    let MutationReply::Task(report) = reply else {
        return;
    };
    let receipt = match &report.phase {
        crate::jobs::Phase::Completed {
            result: TaskOutput::Files(r),
        }
        | crate::jobs::Phase::Failed {
            result: Some(TaskOutput::Files(r)),
            ..
        }
        | crate::jobs::Phase::Unknown {
            result: Some(TaskOutput::Files(r)),
            ..
        } => Some(r),
        _ => None,
    };
    let Some(rec) = receipt else {
        return;
    };
    if rec.preview {
        return;
    }
    for f in &rec.files {
        let resolved = if f.path.is_absolute() {
            std::borrow::Cow::Borrowed(f.path.as_path())
        } else if let Some(ref base) = rec.cwd {
            std::borrow::Cow::Owned(base.join(&f.path))
        } else {
            std::borrow::Cow::Borrowed(f.path.as_path())
        };
        ws.invalidate_tree(&resolved);
    }
}

pub(super) fn ended_task(jobs: &Jobs, owner: &str, id: Uuid) -> Result<()> {
    let t = jobs.get_owned(owner, id)?;
    let r = crate::util::lock_or_recover(&t.record);
    if !r.phase.is_terminal() {
        return Err(Failure::new(
            Code::InvalidState,
            "Recovery source task is still active",
            "Wait for its confirmed outcome before recovering.",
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
        if a.last && a.id.is_some() {
            return Err(Failure::invalid(
                "Provide either `id` or `last: true`, not both",
            ));
        }
        let (source_id, group_ids) = match a.id.as_deref() {
            Some(raw) => {
                let id = self
                    .hand
                    .jobs
                    .resolve_recovery_task(&self.principal.id, raw)?;
                (id, vec![id])
            }
            None => {
                let (latest, _cell_id, ids) = self
                    .hand
                    .jobs
                    .latest_recovery_group(&self.principal.id)
                    .ok_or_else(|| {
                        Failure::new(
                            Code::NotFound,
                            "No recoverable file commit found for this principal",
                            "Run a file mutation first or pass an explicit `id`.",
                        )
                    })?;
                (latest, ids)
            }
        };
        if !a.restore {
            if a.preview || a.operation_id.is_some() {
                return Err(Failure::invalid(
                    "`preview` and `operation_id` require `restore: true`",
                ));
            }
            for &gid in &group_ids {
                ended_task(&self.hand.jobs, &self.principal.id, gid)?;
            }
            let can_read = self.principal.allows("Read");
            let jobs = self.hand.jobs.clone();
            let config = self.hand.config.clone();
            let base_policy = self.hand.base_policy.clone();
            let principal = self.principal.clone();
            let work_for_scrub = Work::Recover {
                args: a,
                source_id,
                group_ids: group_ids.clone(),
            };
            blocking(move || {
                let policy = Policy::with_base(&base_policy, &config, &principal)?;
                let mut inspection = crate::journal::inspect_group(
                    &jobs.recovery_root(),
                    &group_ids,
                    &principal.id,
                    &policy,
                )?;
                if !can_read {
                    let redact = |v: &mut crate::journal::Version| {
                        if let crate::journal::Version::Present { sha256 } = v {
                            *sha256 = "redacted".into();
                        }
                    };
                    for f in &mut inspection.files {
                        redact(&mut f.before);
                        redact(&mut f.proposed);
                        redact(&mut f.current);
                    }
                    if let Some(ref mut receipt) = inspection.recorded_receipt {
                        super::files::scrub_write_only_receipt(receipt, &work_for_scrub, false);
                    }
                }
                Ok(inspection)
            })
            .await
            .map(results::RecoveryReply::Inspection)
        } else {
            let workspace_cache = self.hand.workspace_cache.clone();
            let reply = self
                .hand
                .submit_with_cancel_ct(super::schedule::SubmitWorkArgs {
                    principal: self.principal,
                    work: Work::Recover {
                        args: a,
                        source_id,
                        group_ids,
                    },
                    cancel: self.cancel.clone(),
                    request_ct: self.request_ct.clone(),
                    internal_task_id: self.internal_task_id,
                    default_cwd: self.default_cwd.map(Path::to_path_buf),
                    cell_id: self.cell_id.clone(),
                    occ_probe: None,
                })
                .await?;
            invalidate_after_recovery(&workspace_cache, &reply);
            Ok(results::RecoveryReply::Mutation(reply))
        }
    }
}
