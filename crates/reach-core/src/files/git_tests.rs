use super::*;
use crate::types::Number;
use std::process::Command;

fn run_git_setup(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn git setup");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo_with_file(dir: &Path) {
    run_git_setup(dir, &["init", "-b", "main"]);
    run_git_setup(dir, &["config", "user.email", "test@example.com"]);
    run_git_setup(dir, &["config", "user.name", "Test"]);
    std::fs::write(dir.join("note.txt"), "hello world\nline two\n").expect("write note.txt");
    run_git_setup(dir, &["add", "note.txt"]);
    run_git_setup(dir, &["commit", "-m", "init"]);
}

#[tokio::test]
async fn blame_and_diff_do_not_execute_untrusted_textconv_or_ext_diff() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    init_repo_with_file(&repo);

    let sentinel = tmp.path().join("pwned.txt");
    let cmd = format!("sh -c 'echo PWNED > {}'", sentinel.display());
    std::fs::write(repo.join(".gitattributes"), "*.txt diff=evil\n").expect("write gitattributes");
    run_git_setup(&repo, &["config", "diff.evil.textconv", &cmd]);
    run_git_setup(&repo, &["config", "diff.evil.command", &cmd]);
    run_git_setup(&repo, &["config", "filter.evil.clean", &cmd]);
    run_git_setup(&repo, &["config", "filter.evil.smudge", &cmd]);

    // Verify filter_disable_args discovers both filter.* and diff.*.textconv/command.
    let disable = filter_disable_args(&repo)
        .await
        .expect("filter_disable_args");
    assert!(
        disable.iter().any(|a| a == "diff.evil.textconv="),
        "expected diff.evil.textconv= in {disable:?}"
    );
    assert!(
        disable.iter().any(|a| a == "diff.evil.command="),
        "expected diff.evil.command= in {disable:?}"
    );
    assert!(
        disable.iter().any(|a| a == "filter.evil.clean="),
        "expected filter.evil.clean= in {disable:?}"
    );
    assert!(
        disable.iter().any(|a| a == "filter.evil.smudge="),
        "expected filter.evil.smudge= in {disable:?}"
    );

    let policy = Policy::unrestricted_for_test(&repo);
    let blame_args = GitArgs {
        op: "blame".to_owned(),
        cwd: None,
        path: Some("note.txt".to_owned()),
        staged: false,
        unified: None,
        limit: None,
        start_line: Number::new(1),
        end_line: Number::new(2),
    };
    let reply = run_git_op(&repo, &policy, &blame_args)
        .await
        .expect("git blame must succeed without running textconv");
    assert!(matches!(reply, GitReply::Blame(_)));
    assert!(
        !sentinel.exists(),
        "untrusted textconv command must NOT execute during git blame"
    );

    std::fs::write(repo.join("note.txt"), "changed\nline two\n").expect("modify note.txt");
    let diff_args = GitArgs {
        op: "diff".to_owned(),
        cwd: None,
        path: Some("note.txt".to_owned()),
        staged: false,
        unified: None,
        limit: None,
        start_line: None,
        end_line: None,
    };
    let reply = run_git_op(&repo, &policy, &diff_args)
        .await
        .expect("git diff must succeed without running textconv");
    assert!(matches!(reply, GitReply::Diff(_)));
    assert!(
        !sentinel.exists(),
        "untrusted textconv/command must NOT execute during git diff"
    );
}

#[tokio::test]
async fn filter_disable_args_returns_empty_on_no_match_and_fails_closed_on_corrupt_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    init_repo_with_file(&repo);

    // No filter/diff keys -> git config exits 1 -> Ok(empty).
    let args = filter_disable_args(&repo).await.expect("no match is ok");
    assert!(args.is_empty());

    // Corrupt .git/config -> git config exits 128 -> Err (fail-closed).
    std::fs::write(repo.join(".git/config"), "[invalid header\n").expect("corrupt config");
    let err = filter_disable_args(&repo)
        .await
        .expect_err("corrupt git config must fail closed");
    assert!(
        err.message.contains("git config failed"),
        "unexpected error message: {}",
        err.message
    );
}

#[test]
fn parse_git_status_output_handles_non_utf8_prefix_and_path_bytes() {
    let repo = Path::new("/tmp/repo");
    let mut raw = Vec::new();
    raw.extend_from_slice(b"## main...origin/main [ahead 1]\0");
    raw.extend_from_slice(b"\xff\xfe bad_prefix.txt\0");
    raw.extend_from_slice(b"M  \xffnonutf8_path.txt\0");
    raw.extend_from_slice(b"xy\0");
    raw.extend_from_slice(b"?? ok.txt\0");

    let GitReply::Status(reply) = parse_git_status_output(repo, &raw, false) else {
        panic!("expected Status reply");
    };
    assert_eq!(reply.branch, "main");
    assert_eq!(reply.ahead, Some(1));
    assert_eq!(reply.untracked, vec!["ok.txt"]);
    assert_eq!(reply.staged.len(), 2);
    assert_eq!(reply.staged[0].path, "bad_prefix.txt");
    assert_eq!(reply.staged[1].path, "\u{FFFD}nonutf8_path.txt");
}
