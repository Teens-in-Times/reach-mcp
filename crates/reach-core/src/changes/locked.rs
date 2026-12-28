use super::{Change, MAX_FILE, io::*};
use crate::error::{Failure, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};

pub(super) struct Locked {
    pub(super) file: File,
    pub(super) path: PathBuf,
    pub(super) created: bool,
    pub(super) deleted: bool,
    #[cfg(not(windows))]
    pub(super) orig_mode: Option<u32>,
}
impl Locked {
    pub(super) fn open(change: &Change) -> Result<Self> {
        if change.before.is_none() {
            fs::create_dir_all(
                change
                    .path
                    .parent()
                    .ok_or_else(|| Failure::invalid("Missing parent"))?,
            )?;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if change.before.is_none() {
            opts.create_new(true);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, SECURITY_IDENTIFICATION,
            };
            // DELETE access lets deletion be marked through this same exclusive handle;
            // FILE_FLAG_OPEN_REPARSE_POINT opens the link itself so the handle check below
            // detects symlinks/reparse points without following them.
            opts.share_mode(0)
                .access_mode(0x80000000 | 0x40000000 | 0x00010000)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if O_NONBLOCK == 0 && change.before.is_some() {
                let meta = fs::symlink_metadata(&change.path)?;
                if meta.file_type().is_symlink() {
                    return Err(mutation_symlink_denied());
                }
                if !meta.file_type().is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "Target path is not a regular file: {}",
                            change.path.display()
                        ),
                    )
                    .into());
                }
            }
            let flags = O_NONBLOCK | O_NOFOLLOW;
            if flags != 0 {
                opts.custom_flags(flags);
            }
        }
        // Declare before `file` so on error `file` drops (releasing OS locks) before removal.
        let mut create_guard: Option<TempPathGuard> = None;
        // Adapted in part from QwinkleTee/fastsh (https://github.com/QwinkleTee/fastsh),
        // Copyright (c) 2026 fastsh contributors, licensed under MIT.
        #[cfg(windows)]
        let open_res = retry_win_lock(
            || opts.open(&change.path),
            || is_readonly_attr(&change.path),
            std::thread::sleep,
        );
        #[cfg(not(windows))]
        let open_res = opts.open(&change.path);
        let mut file = open_res.map_err(|e| {
            #[cfg(unix)]
            if is_eloop(&e)
                || fs::symlink_metadata(&change.path).is_ok_and(|m| m.file_type().is_symlink())
            {
                return mutation_symlink_denied();
            }
            if exclusive(&e) || e.kind() == std::io::ErrorKind::AlreadyExists {
                Failure::conflict(format!(
                    "File is locked or appeared during validation: {}",
                    change.path.display()
                ))
            } else {
                e.into()
            }
        })?;
        if change.before.is_none() {
            create_guard = Some(TempPathGuard::new(change.path.clone()));
        }
        #[cfg(windows)]
        reject_reparse_point(
            &file,
            "Mutation target is a symbolic link or reparse point",
            "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
        )?;
        validate_regular_handle(&file, &change.path)?;
        #[cfg(not(windows))]
        lock_exclusive(&file, &change.path)?;
        let read_res = (|| -> Result<Option<u32>> {
            let meta = file.metadata()?;
            #[cfg(not(windows))]
            let orig_mode = if change.before.is_some() {
                use std::os::unix::fs::PermissionsExt;
                Some(meta.permissions().mode())
            } else {
                None
            };
            #[cfg(windows)]
            let orig_mode = None;
            if let Some(before) = change.before.as_ref()
                && meta.len() != before.len() as u64
            {
                return Err(Failure::conflict(format!(
                    "File changed during preparation: {}",
                    change.path.display()
                )));
            }
            let cap = change.before.as_ref().map_or(0, Vec::len).min(MAX_FILE + 1);
            let mut current = Vec::with_capacity(cap);
            (&mut file)
                .take(MAX_FILE as u64 + 1)
                .read_to_end(&mut current)?;
            if change.before.as_ref().is_some_and(|b| *b != current) {
                return Err(Failure::conflict(format!(
                    "File changed during preparation: {}",
                    change.path.display()
                )));
            }
            Ok(orig_mode)
        })();
        #[cfg(not(windows))]
        let orig_mode = match read_res {
            Ok(m) => m,
            Err(e) => {
                // Explicit LOCK_UN releases flock even if a concurrent fork() duplicated this fd
                // prior to execve().
                let _ = fs2::FileExt::unlock(&file);
                return Err(e);
            }
        };
        #[cfg(windows)]
        let _ = read_res?;
        if let Some(g) = create_guard.as_mut() {
            g.disarm();
        }
        Ok(Self {
            file,
            path: change.path.clone(),
            created: change.before.is_none(),
            deleted: false,
            #[cfg(not(windows))]
            orig_mode,
        })
    }
    pub(super) fn store(&mut self, bytes: &[u8], strict: bool) -> Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(bytes)?;
        self.file.set_len(bytes.len() as u64)?;
        if strict {
            self.file.sync_all()?;
        }
        Ok(())
    }
    pub(super) fn discard_created(&mut self, strict: bool) -> Result<()> {
        let _ = self.file.set_len(0);
        self.delete(strict)
    }
    pub(super) fn delete(&mut self, strict: bool) -> Result<()> {
        #[cfg(windows)]
        {
            let _ = strict;
            set_delete_disposition(&self.file, true)?;
            self.deleted = true;
        }
        #[cfg(not(windows))]
        {
            #[cfg(unix)]
            verify_same_inode(
                &self.path,
                &self.file,
                "File was already removed before delete",
                "File was replaced before delete",
            )?;
            fs::remove_file(&self.path)?;
            self.deleted = true;
            if strict {
                sync_parent_dir(&self.path)?;
            }
        }
        Ok(())
    }
    pub(super) fn undelete(&mut self, strict: bool) -> Result<()> {
        #[cfg(windows)]
        {
            let _ = strict;
            if !self.deleted {
                return Ok(());
            }
            set_delete_disposition(&self.file, false)?;
            self.deleted = false;
        }
        #[cfg(not(windows))]
        {
            if !self.deleted {
                return Ok(());
            }
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            if O_NOFOLLOW != 0 {
                opts.custom_flags(O_NOFOLLOW);
            }
            if let Some(mode) = self.orig_mode {
                opts.mode(mode);
            }
            let file = opts.open(&self.path)?;
            let mut guard = TempPathGuard::new(self.path.clone());
            if let Some(mode) = self.orig_mode {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            lock_exclusive(&file, &self.path)?;
            guard.disarm();
            let _ = fs2::FileExt::unlock(&self.file);
            self.file = file;
            self.deleted = false;
            if strict {
                sync_parent_dir(&self.path)?;
            }
        }
        Ok(())
    }
}
impl Drop for Locked {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        // Explicit LOCK_UN releases flock on the open file description immediately even if
        // a concurrent thread's pre-exec fork() transiently duplicated this O_CLOEXEC fd.
        let _ = fs2::FileExt::unlock(&self.file);
        let _ = &self.path;
    }
}
