//! Interactive / background process operations (`proc_open`, `proc_read`, `proc_send`) on `Context`.

use super::{Context, blocking, cancelled_failure};
use crate::error::Result;

impl Context<'_> {
    pub(crate) async fn proc_open(
        self,
        mut a: crate::terminal::ProcOpenArgs,
    ) -> Result<crate::terminal::Record> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        let cwd = self.cwd(a.cwd.take()).await?;
        let m = self.hand.terminals.clone();
        let owner = self.principal.id.clone();
        let cancel = self.cancel.clone();
        blocking(move || m.create_cancellable(&owner, &cwd, a, cancel.as_deref())).await
    }

    pub(crate) async fn proc_read(
        self,
        a: crate::terminal::ProcReadArgs,
    ) -> Result<crate::terminal::ReadReceipt> {
        let receipt = self
            .hand
            .terminals
            .read_cancellable(&self.principal.id, a, self.request_ct.as_ref())
            .await?;
        if receipt.dropped_bytes > 0 {
            self.hand.audit.telemetry().record_proc_cursor_gap();
        }
        Ok(receipt)
    }

    pub(crate) async fn proc_send(
        self,
        a: crate::terminal::ProcSendArgs,
    ) -> Result<crate::terminal::SendReceipt> {
        if self.is_cancelled() {
            return Err(cancelled_failure());
        }
        if let Ok(tid) = self.hand.terminals.resolve_owned(&self.principal.id, &a.id)
            && let Some(is_pty) = self.hand.terminals.is_pty_owned(&self.principal.id, tid)
        {
            let has_star = self.principal.scopes.iter().any(|s| s == "*");
            let req = if is_pty { "terminal" } else { "exec" };
            if !has_star && !self.principal.scopes.iter().any(|s| s == req) {
                return Err(crate::error::Failure::new(
                    crate::error::Code::PermissionDenied,
                    format!("Sending input to this process requires `{req}` scope"),
                    "Inspect your token scopes.",
                ));
            }
        }
        let receipt = self
            .hand
            .terminals
            .send_cancellable(&self.principal.id, a, self.request_ct.as_ref())
            .await?;
        if receipt.conpty_newline_rewritten {
            self.hand
                .audit
                .telemetry()
                .record_alias_rewrites_for_agent(self.principal.client_kind, 1);
        }
        Ok(receipt)
    }
}
