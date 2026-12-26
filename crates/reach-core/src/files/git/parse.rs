//! Pure parsers for structured `git` command outputs (`status`, `diff`, `log`, `blame`).

use super::{
    GitBlameSpan, GitCommitItem, GitDiffReply, GitLogReply, GitReply, GitStatusItem, GitStatusReply,
};
use std::{collections::HashMap, path::Path};

pub(super) fn parse_git_status_output(repo_dir: &Path, stdout: &[u8], truncated: bool) -> GitReply {
    let mut records: Vec<&[u8]> = stdout.split(|&b| b == 0).collect();
    // Drop trailing empty element after final NUL, or partial truncated trailing record.
    if truncated && !stdout.ends_with(&[0]) {
        records.pop();
    }
    while records.last().is_some_and(|r| r.is_empty()) {
        records.pop();
    }

    let mut branch = String::new();
    let mut ahead = None;
    let mut behind = None;
    let mut staged = Vec::new();
    let mut unstaged = Vec::new();
    let mut untracked = Vec::new();
    let mut unmerged = Vec::new();

    let mut i = 0;
    while i < records.len() {
        let raw = records[i];
        i += 1;
        if let Some(rest) = raw.strip_prefix(b"## ") {
            let rest_str = String::from_utf8_lossy(rest);
            parse_branch_header(&rest_str, &mut branch, &mut ahead, &mut behind);
            continue;
        }
        if raw.len() < 4 || raw[2] != b' ' {
            continue;
        }
        let x = raw[0] as char;
        let y = raw[1] as char;
        let mut path = String::from_utf8_lossy(&raw[3..]).into_owned();
        // In -z porcelain v1, renames/copies include a second NUL-delimited original path.
        if matches!(x, 'R' | 'C') && i < records.len() {
            let orig = String::from_utf8_lossy(records[i]);
            i += 1;
            path = format!("{orig} -> {path}");
        }
        if x == '?' && y == '?' {
            untracked.push(path);
        } else if matches!((x, y), ('U', _) | (_, 'U') | ('A', 'A') | ('D', 'D')) {
            unmerged.push(GitStatusItem {
                status: format!("{x}{y}"),
                path,
            });
        } else {
            if x != ' ' {
                staged.push(GitStatusItem {
                    status: x.to_string(),
                    path: path.clone(),
                });
            }
            if y != ' ' {
                unstaged.push(GitStatusItem {
                    status: y.to_string(),
                    path,
                });
            }
        }
    }

    let clean = staged.is_empty()
        && unstaged.is_empty()
        && untracked.is_empty()
        && unmerged.is_empty()
        && !truncated;
    GitReply::Status(GitStatusReply {
        repo: repo_dir.display().to_string(),
        branch,
        ahead,
        behind,
        clean,
        staged,
        unstaged,
        untracked,
        unmerged,
        truncated,
    })
}

fn parse_branch_header(
    rest: &str,
    branch: &mut String,
    ahead: &mut Option<usize>,
    behind: &mut Option<usize>,
) {
    if let Some((head, bracket)) = rest.split_once(" [") {
        *branch = head.split("...").next().unwrap_or(head).trim().to_owned();
        let inner = bracket.trim_end_matches(']');
        for part in inner.split(',') {
            let p = part.trim();
            if let Some(n) = p.strip_prefix("ahead ") {
                *ahead = n.parse().ok();
            } else if let Some(n) = p.strip_prefix("behind ") {
                *behind = n.parse().ok();
            }
        }
    } else {
        *branch = rest.split("...").next().unwrap_or(rest).trim().to_owned();
    }
}

pub(super) fn parse_git_diff_output(
    repo_dir: &Path,
    staged: bool,
    unified: usize,
    stdout: &[u8],
    truncated: bool,
) -> GitReply {
    let diff_text = String::from_utf8_lossy(stdout).into_owned();
    let mut files = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    for line in diff_text.lines() {
        if line.starts_with("diff --git ") {
            files += 1;
        } else if line.starts_with('+') && !line.starts_with("+++") {
            insertions += 1;
        } else if line.starts_with('-') && !line.starts_with("---") {
            deletions += 1;
        }
    }
    GitReply::Diff(GitDiffReply {
        repo: repo_dir.display().to_string(),
        staged,
        unified,
        files,
        insertions,
        deletions,
        diff: diff_text,
        truncated,
    })
}

pub(super) fn parse_git_log_output(repo_dir: &Path, stdout: &[u8], truncated: bool) -> GitReply {
    let raw = String::from_utf8_lossy(stdout);
    let mut lines: Vec<&str> = raw.lines().collect();
    if truncated && !stdout.ends_with(b"\n") {
        lines.pop();
    }
    let mut commits = Vec::new();
    for line in lines {
        let mut parts = line.splitn(4, '\x1f');
        if let (Some(hash), Some(author), Some(date), Some(subject)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            commits.push(GitCommitItem {
                hash: hash.to_owned(),
                author: author.to_owned(),
                date: date.to_owned(),
                subject: subject.to_owned(),
            });
        }
    }
    GitReply::Log(GitLogReply {
        repo: repo_dir.display().to_string(),
        commits,
        truncated,
    })
}

pub(super) fn parse_and_fold_blame(raw: &str) -> Vec<GitBlameSpan> {
    let mut spans: Vec<GitBlameSpan> = Vec::new();
    let mut commit_meta: HashMap<String, (String, String)> = HashMap::new();
    let mut cur_hash = String::new();
    let mut cur_line: usize = 0;
    let mut cur_author = String::new();
    let mut cur_date = String::new();

    for line in raw.lines() {
        if line.starts_with('\t') {
            if !cur_hash.is_empty() && cur_line > 0 {
                if !cur_author.is_empty() || !cur_date.is_empty() {
                    let entry = commit_meta.entry(cur_hash.clone()).or_default();
                    if !cur_author.is_empty() {
                        entry.0.clone_from(&cur_author);
                    }
                    if !cur_date.is_empty() {
                        entry.1.clone_from(&cur_date);
                    }
                }
                let (author, date) = commit_meta
                    .get(&cur_hash)
                    .cloned()
                    .unwrap_or_else(|| (cur_author.clone(), cur_date.clone()));
                let short_hash: String = cur_hash.chars().take(8).collect();
                if let Some(last) = spans.last_mut()
                    && last.hash == short_hash
                    && last.end_line + 1 == cur_line
                {
                    last.end_line = cur_line;
                } else {
                    spans.push(GitBlameSpan {
                        start_line: cur_line,
                        end_line: cur_line,
                        hash: short_hash,
                        author,
                        date,
                    });
                }
            }
            cur_hash.clear();
            cur_line = 0;
            cur_author.clear();
            cur_date.clear();
            continue;
        }
        if cur_hash.is_empty() {
            let mut parts = line.split_whitespace();
            if let (Some(hash), Some(_orig), Some(final_l)) =
                (parts.next(), parts.next(), parts.next())
                && hash.len() >= 7
                && hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                cur_hash = hash.to_owned();
                cur_line = final_l.parse().unwrap_or(0);
            }
        } else if let Some(a) = line.strip_prefix("author ") {
            cur_author = a.to_owned();
        } else if let Some(ts) = line.strip_prefix("author-time ") {
            cur_date = ts.to_owned();
        }
    }
    spans
}
