use super::super::{Hand, WorkspaceCache, file_ops};
use crate::{
    Config,
    auth::Principal,
    error::{Code, Failure, Result},
    operation::DeleteArgs,
    policy::{BasePolicy, Policy},
    results::MutationReply,
};
use std::path::{Path, PathBuf};

fn dir_not_empty_failure() -> Failure {
    Failure::new(
        Code::Conflict,
        "Directory is not empty",
        "Remove or relocate files inside the directory first; Delete never deletes recursively.",
    )
}

fn write_only_delete_dir_failure() -> Failure {
    Failure::new(
        Code::Conflict,
        "Delete operation could not be completed",
        "Read permission is required to inspect target directory state.",
    )
}

pub(super) fn delete_empty_dir_blocking(
    config: &Config,
    base_policy: &BasePolicy,
    principal: &Principal,
    default_cwd: Option<&Path>,
    workspace_cache: &WorkspaceCache,
    a: DeleteArgs,
) -> Result<MutationReply> {
    let can_read = principal.allows("Read");
    let res = delete_empty_dir_inner(
        config,
        base_policy,
        principal,
        default_cwd,
        workspace_cache,
        a,
        can_read,
    );
    if !can_read {
        return res.map_err(|err| {
            if matches!(err.code, Code::NotFound | Code::Conflict)
                || (err.code == Code::PermissionDenied
                    && (err.message.contains("symlink or reparse point")
                        || err.message.contains("symbolic link or directory junction")))
            {
                write_only_delete_dir_failure()
            } else {
                err
            }
        });
    }
    res
}

fn delete_empty_dir_inner(
    config: &Config,
    base_policy: &BasePolicy,
    principal: &Principal,
    default_cwd: Option<&Path>,
    workspace_cache: &WorkspaceCache,
    a: DeleteArgs,
    can_read: bool,
) -> Result<MutationReply> {
    let policy = Policy::with_base(base_policy, config, principal)?;
    let cwd = Hand::resolve_cwd_blocking(
        config,
        base_policy,
        a.cwd.as_deref(),
        default_cwd,
        principal,
        Some(&policy),
    )?;
    let raw_path = strip_trailing_dir_seps(&file_ops::resolve(&cwd, &a.path));
    let path = match policy.check_canonical_mutation(&raw_path) {
        Ok(p) => p,
        Err(err)
            if !can_read
                && err.code == Code::PermissionDenied
                && err.message.contains("symlink or reparse point") =>
        {
            return Err(write_only_delete_dir_failure());
        }
        Err(err) => return Err(err),
    };
    if policy.is_root(&path)? {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Refusing to delete a filesystem root or granted workspace root directory",
            "Only empty subdirectories inside a workspace root may be deleted.",
        ));
    }
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if a.if_exists {
                let receipt = super::scrub::delete_if_exists_missing_receipt(
                    &path,
                    a.preview,
                    Some(cwd),
                    can_read,
                );
                return Ok(MutationReply::Preview(receipt));
            }
            if !can_read {
                return Err(write_only_delete_dir_failure());
            }
            return Err(Failure::new(
                Code::NotFound,
                "Directory not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if crate::policy::is_symlink_or_reparse(&meta) {
        if !can_read {
            return Err(write_only_delete_dir_failure());
        }
        return Err(Failure::new(
            Code::PermissionDenied,
            "Delete target is a symbolic link or directory junction",
            "Remove links/junctions with an explicit filesystem command.",
        ));
    }
    if !meta.is_dir() {
        if !can_read {
            return Err(write_only_delete_dir_failure());
        }
        return Err(Failure::invalid(
            "`empty_dir: true` requires a directory; omit it to delete a regular file",
        ));
    }
    if std::fs::read_dir(&path)?.next().transpose()?.is_some() {
        return Err(if can_read {
            dir_not_empty_failure()
        } else {
            write_only_delete_dir_failure()
        });
    }
    if !a.preview {
        std::fs::remove_dir(&path).map_err(|e| {
            let not_empty = e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                || (cfg!(windows) && e.raw_os_error() == Some(145));
            if not_empty {
                if can_read {
                    dir_not_empty_failure()
                } else {
                    write_only_delete_dir_failure()
                }
            } else {
                e.into()
            }
        })?;
        workspace_cache.invalidate_tree(&path);
    }
    Ok(MutationReply::Preview(super::scrub::delete_noop_receipt(
        &path,
        a.preview,
        Some(cwd),
    )))
}

fn strip_trailing_dir_seps(path: &Path) -> PathBuf {
    use std::path::Component;
    #[cfg(windows)]
    let normalized = {
        let s = path.to_string_lossy();
        if s.starts_with(r"\\?\") && s.contains('/') {
            PathBuf::from(s.replace('/', r"\"))
        } else {
            path.to_path_buf()
        }
    };
    #[cfg(not(windows))]
    let normalized = path.to_path_buf();
    let mut comps: Vec<Component<'_>> = normalized.components().collect();
    while comps.len() > 1 {
        let is_trailing_dot = matches!(comps.last(), Some(Component::CurDir))
            || matches!(comps.last(), Some(Component::Normal(s)) if *s == ".");
        if is_trailing_dot {
            comps.pop();
        } else {
            break;
        }
    }
    let mut out = PathBuf::new();
    for c in comps {
        out.push(c.as_os_str());
    }
    out
}
