use super::super::{Hand, file_ops};
use crate::{
    Config,
    auth::Principal,
    changes,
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

pub(super) fn delete_empty_dir_blocking(
    config: &Config,
    base_policy: &BasePolicy,
    principal: &Principal,
    default_cwd: Option<&Path>,
    a: DeleteArgs,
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
    let path = policy.check_canonical_mutation(&raw_path)?;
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
                return Ok(MutationReply::Preview(changes::Receipt {
                    preview: a.preview,
                    success: true,
                    crash_atomic: false,
                    files: Vec::new(),
                    error: None,
                    not_found: true,
                    cwd: Some(cwd),
                }));
            }
            return Err(Failure::new(
                Code::NotFound,
                "Directory not found",
                "Check the path or list its parent directory.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    let is_reparse_dir = {
        use std::os::windows::fs::MetadataExt;
        meta.is_dir() && (meta.file_attributes() & 0x0400 != 0)
    };
    #[cfg(not(windows))]
    let is_reparse_dir = false;
    if meta.file_type().is_symlink() || is_reparse_dir {
        return Err(Failure::new(
            Code::PermissionDenied,
            "Delete target is a symbolic link or directory junction",
            "Remove links/junctions with an explicit filesystem command.",
        ));
    }
    if !meta.is_dir() {
        return Err(Failure::invalid(
            "`empty_dir: true` requires a directory; omit it to delete a regular file",
        ));
    }
    if std::fs::read_dir(&path)?.next().transpose()?.is_some() {
        return Err(dir_not_empty_failure());
    }
    if !a.preview {
        std::fs::remove_dir(&path).map_err(|e| {
            let not_empty = e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                || (cfg!(windows) && e.raw_os_error() == Some(145));
            if not_empty {
                dir_not_empty_failure()
            } else {
                e.into()
            }
        })?;
    }
    let outcome = if a.preview {
        changes::Outcome::Planned
    } else {
        changes::Outcome::Applied
    };
    Ok(MutationReply::Preview(changes::Receipt {
        preview: a.preview,
        success: true,
        crash_atomic: false,
        not_found: false,
        files: vec![changes::FileReceipt {
            path: crate::policy::clean_path(&path),
            before_sha256: None,
            sha256: None,
            outcome,
            error: None,
            diff: String::new(),
            diff_truncated: false,
            added_lines: 0,
            removed_lines: 0,
            matched_by: None,
            total_lines: None,
            line_delta: None,
            edit_spans: None,
            seam_preview: None,
        }],
        error: None,
        cwd: Some(cwd),
    }))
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
