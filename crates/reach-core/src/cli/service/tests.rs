//! Unit tests for OS service template rendering and escaping.

use super::{
    WINDOWS_CORE_TASK, WINDOWS_TRAY_TASK, render_launchd_plist, render_systemd_user_unit,
    render_windows_core_task_xml, render_windows_install_tasks, render_windows_tray_task_xml,
};

#[test]
fn renders_windows_core_and_tray_task_xml_with_escaping() {
    let core_xml = render_windows_core_task_xml(
        r"WORKSTATION\alice",
        r"C:\Program Files\Reach & Co\reach.exe",
        r"C:\Users\alice\AppData\Local\reach",
    );
    assert!(core_xml.contains("<UserId>WORKSTATION\\alice</UserId>"));
    assert!(core_xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    assert!(core_xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
    assert!(core_xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(core_xml.contains("Reach &amp; Co\\reach.exe"));
    assert!(core_xml.contains("--home &quot;C:\\Users\\alice\\AppData\\Local\\reach&quot; up"));

    let tray_xml =
        render_windows_tray_task_xml(r"WORKSTATION\alice", r"C:\Reach\reach.exe", r"C:\Reach");
    assert!(tray_xml.contains("--home &quot;C:\\Reach&quot; tray --background"));
    assert!(tray_xml.contains("<Hidden>true</Hidden>"));
}

#[test]
fn renders_systemd_user_unit_and_launchd_plist() {
    let unit = render_systemd_user_unit("/usr/local/bin/reach", "/home/alice/.config/reach");
    assert!(unit.contains(
        "ExecStart=\"/usr/local/bin/reach\" --home \"/home/alice/.config/reach\" up --foreground"
    ));
    assert!(
        unit.contains(
            "ExecStop=\"/usr/local/bin/reach\" --home \"/home/alice/.config/reach\" down"
        )
    );
    assert!(unit.contains("WantedBy=default.target"));

    let plist = render_launchd_plist(
        "/usr/local/bin/reach",
        "/Users/alice/Library/Application Support/reach",
    );
    assert!(plist.contains("<string>io.reach.core</string>"));
    assert!(plist.contains("<string>/usr/local/bin/reach</string>"));
    assert!(plist.contains("<string>--home</string>"));
    assert!(plist.contains("<string>--foreground</string>"));
    assert!(plist.contains("<key>RunAtLoad</key>"));
}

#[test]
fn windows_install_tasks_honors_no_tray_flag() {
    let with_tray =
        render_windows_install_tasks(r"PC\alice", r"C:\Reach\reach.exe", r"C:\Reach", false);
    assert_eq!(with_tray.len(), 2);
    assert_eq!(with_tray[0].0, WINDOWS_CORE_TASK);
    assert_eq!(with_tray[1].0, WINDOWS_TRAY_TASK);
    assert!(
        with_tray[1]
            .1
            .contains(r"--home &quot;C:\Reach&quot; tray --background")
    );

    let without_tray =
        render_windows_install_tasks(r"PC\alice", r"C:\Reach\reach.exe", r"C:\Reach", true);
    assert_eq!(without_tray.len(), 1);
    assert_eq!(without_tray[0].0, WINDOWS_CORE_TASK);
}

#[test]
fn windows_task_xml_escapes_trailing_backslash_and_quotes() {
    let xml = render_windows_core_task_xml(
        "DOMAIN\\Alice",
        r#"C:\Program Files\Reach\reach.exe"#,
        r#"C:\Users\Alice\Reach\"#,
    );
    assert!(xml.contains(r#"&quot;C:\Users\Alice\Reach\\&quot;"#));
    let tray_xml = render_windows_tray_task_xml(
        "DOMAIN\\Alice",
        r#"C:\Program Files\Reach\reach.exe"#,
        r#"C:\Users\Alice\Reach\"#,
    );
    assert!(tray_xml.contains(r#"&quot;C:\Users\Alice\Reach\\&quot;"#));
}

#[test]
fn systemd_user_unit_escapes_specifiers_dollars_and_quotes() {
    let unit = render_systemd_user_unit(
        "/opt/reach bin/reach",
        r#"/home/alice/my "reach" %h $HOME\dir"#,
    );
    assert!(unit.contains(r#"ExecStart="/opt/reach bin/reach" --home "/home/alice/my \"reach\" %%h $$HOME\\dir" up --foreground"#));
}
