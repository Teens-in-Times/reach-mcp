use super::{flat_path, reverted_path};
use crate::error::{Code, Failure, Result};
use std::{fs, path::Path};
use uuid::Uuid;

fn remove_non_symlink(
    path: &Path,
    link_msg: &'static str,
    remove_fn: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(m) if m.file_type().is_symlink() => Err(Failure::new(
            Code::InvalidState,
            link_msg,
            "Inspect private storage before cleanup.",
        )),
        Ok(_) => match remove_fn(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
    }
}

pub fn remove(root: &Path, id: Uuid) -> Result<()> {
    let flat_res = remove_non_symlink(&flat_path(root, id), "Recovery file is a link", |p| {
        fs::remove_file(p)
    });
    let dir_res = remove_non_symlink(
        &root.join(id.to_string()),
        "Recovery directory is a link",
        |p| fs::remove_dir_all(p),
    );
    let rev_res = remove_non_symlink(
        &reverted_path(root, id),
        "Recovery reverted marker is a link",
        |p| fs::remove_file(p),
    );
    flat_res.and(dir_res).and(rev_res)
}

fn read_non_symlink_dir(dir: &Path) -> Option<fs::ReadDir> {
    let meta = fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    fs::read_dir(dir).ok()
}

fn sweep_temp_files_in_dir(dir: &Path) {
    let Some(entries) = read_non_symlink_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(".reach-tmp-") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let _ = fs::remove_file(&path);
    }
}

/// Remove orphaned temporary files, incomplete journal directories missing `manifest.json`,
/// and recovery journals whose task IDs are no longer in `known_live_ids`.
/// Strictly uses `symlink_metadata` and never follows symbolic links.
pub(crate) fn sweep_orphans(
    tasks_dir: &Path,
    recovery_root: &Path,
    known_live_ids: &std::collections::HashSet<Uuid>,
) {
    sweep_temp_files_in_dir(tasks_dir);

    let Some(entries) = read_non_symlink_dir(recovery_root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with(".reach-tmp-") {
            if meta.is_file() {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if meta.is_file() {
            if let Some(stem) = name
                .strip_suffix(".json")
                .or_else(|| name.strip_suffix(".reverted"))
                && let Ok(id) = Uuid::parse_str(stem)
                && !known_live_ids.contains(&id)
            {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if meta.is_dir()
            && let Ok(id) = Uuid::parse_str(&name)
        {
            let manifest = path.join("manifest.json");
            let has_manifest = fs::symlink_metadata(&manifest)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
            if !known_live_ids.contains(&id) || !has_manifest {
                let _ = fs::remove_dir_all(&path);
            } else {
                sweep_temp_files_in_dir(&path);
            }
        }
    }
}
