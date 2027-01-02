//! Injects the 7-character build commit SHA (`REACH_GIT_SHA`) without failing outside Git repos.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn sanitize_sha7(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let prefix = &trimmed[..7];
    if prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(prefix.to_ascii_lowercase())
    } else {
        None
    }
}

fn resolve_git_dirs(manifest_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = Some(manifest_dir);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some((dot_git.clone(), dot_git));
        }
        if dot_git.is_file()
            && let Ok(text) = fs::read_to_string(&dot_git)
            && let Some(line) = text.lines().next()
            && let Some(raw_gitdir) = line.trim().strip_prefix("gitdir:")
        {
            let gitdir_rel = Path::new(raw_gitdir.trim());
            let git_dir = if gitdir_rel.is_absolute() {
                gitdir_rel.to_path_buf()
            } else {
                dir.join(gitdir_rel)
            };
            let common_dir = fs::read_to_string(git_dir.join("commondir"))
                .ok()
                .and_then(|c| {
                    let trimmed = c.lines().next()?.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        let p = Path::new(trimmed);
                        Some(if p.is_absolute() {
                            p.to_path_buf()
                        } else {
                            git_dir.join(p)
                        })
                    }
                })
                .unwrap_or_else(|| git_dir.clone());
            return Some((git_dir, common_dir));
        }
        cur = dir.parent();
    }
    None
}

fn read_sha_from_git_files(git_dir: &Path, common_dir: &Path) -> Option<String> {
    let head_path = git_dir.join("HEAD");
    if head_path.is_file() {
        println!("cargo:rerun-if-changed={}", head_path.display());
    }
    let head = fs::read_to_string(&head_path).ok()?;
    let trimmed = head.trim();
    if let Some(ref_rel) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_rel.trim();
        let mut emitted_loose = false;
        for base in [git_dir, common_dir] {
            let ref_path = base.join(ref_rel);
            if ref_path.is_file() {
                println!("cargo:rerun-if-changed={}", ref_path.display());
                emitted_loose = true;
                if let Ok(contents) = fs::read_to_string(&ref_path)
                    && let Some(sha) = sanitize_sha7(&contents)
                {
                    return Some(sha);
                }
            }
        }
        if !emitted_loose {
            // When the branch ref currently lives only in `packed-refs`, watch existing paths
            // that git updates upon creating the loose ref (reflog + nearest existing parent dir)
            // without registering a non-existent file that would force Cargo to rerun every build.
            let reflog = git_dir.join("logs").join("HEAD");
            if reflog.is_file() {
                println!("cargo:rerun-if-changed={}", reflog.display());
            }
            let loose_target = common_dir.join(ref_rel);
            let mut ancestor = loose_target.parent();
            while let Some(dir) = ancestor {
                if dir.is_dir() {
                    println!("cargo:rerun-if-changed={}", dir.display());
                    break;
                }
                if dir == common_dir {
                    break;
                }
                ancestor = dir.parent();
            }
        }
        let packed = common_dir.join("packed-refs");
        if packed.is_file() {
            println!("cargo:rerun-if-changed={}", packed.display());
            if let Ok(lines) = fs::read_to_string(&packed) {
                for line in lines.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                        continue;
                    }
                    let mut parts = line.split_whitespace();
                    if let (Some(hash), Some(rname)) = (parts.next(), parts.next())
                        && rname == ref_rel
                        && let Some(sha) = sanitize_sha7(hash)
                    {
                        return Some(sha);
                    }
                }
            }
        }
        None
    } else {
        sanitize_sha7(trimmed)
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=REACH_GIT_SHA_OVERRIDE");
    if let Ok(ov) = env::var("REACH_GIT_SHA_OVERRIDE")
        && let Some(sha) = sanitize_sha7(&ov)
    {
        println!("cargo:rustc-env=REACH_GIT_SHA={sha}");
        return;
    }

    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    let from_files = resolve_git_dirs(&manifest_dir)
        .and_then(|(git_dir, common_dir)| read_sha_from_git_files(&git_dir, &common_dir));

    let sha = from_files
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=7", "HEAD"])
                .current_dir(&manifest_dir)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| sanitize_sha7(&s))
        })
        .unwrap_or_else(|| "unknown".to_owned());

    println!("cargo:rustc-env=REACH_GIT_SHA={sha}");
}
