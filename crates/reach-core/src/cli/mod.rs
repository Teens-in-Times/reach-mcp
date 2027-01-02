//! CLI entrypoint and subcommand dispatch.
mod args;
mod lifecycle;
mod logs;
mod serve;
mod service;
mod status;
mod telemetry;
mod token;
mod tray;
mod upgrade;

use anyhow::Result;
use args::{Args, Command, load_and_validate_config, resolve_home_and_config_path};
use clap::Parser;

pub async fn run() -> Result<()> {
    let args = Args::parse();
    match args.command {
        Command::Init {
            cwd,
            listen,
            admin_listen,
            no_admin,
            portable,
            with_connect,
        } => lifecycle::cmd_init(lifecycle::InitOptions {
            cli_home: args.home,
            cli_config: args.config,
            cwd,
            listen,
            admin_listen,
            no_admin,
            portable,
            with_connect,
        }),
        Command::Catalog => status::cmd_catalog(),
        Command::Logs {
            target,
            lines,
            follow,
        } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            logs::cmd_logs(&home, target, lines, follow).await
        }
        Command::Service { command } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            service::cmd_service(&home, command)
        }
        Command::Tray { background } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            tray::cmd_tray(&home, args.config, background)
        }
        Command::Upgrade {
            version,
            file,
            sha256,
            repo,
            core_only,
            no_restart,
            stage_only,
            install_dir,
            require_sha256,
            cleanup_staged_archive,
        } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            let config = load_and_validate_config(args.home.as_deref(), args.config.as_deref())
                .ok()
                .map(|(_, _, c)| c);
            upgrade::cmd_upgrade(
                &home,
                config.as_ref(),
                upgrade::UpgradeOptions {
                    version,
                    file,
                    sha256,
                    repo,
                    core_only,
                    no_restart,
                    stage_only,
                    install_dir,
                    require_sha256,
                    cleanup_staged_archive,
                },
            )
        }
        Command::Rollback {
            core_only,
            no_restart,
            install_dir,
        } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            let config = load_and_validate_config(args.home.as_deref(), args.config.as_deref())
                .ok()
                .map(|(_, _, c)| c);
            upgrade::cmd_rollback(
                &home,
                config.as_ref(),
                upgrade::RollbackOptions {
                    core_only,
                    no_restart,
                    install_dir,
                },
            )
        }
        Command::Down { core_only } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            lifecycle::cmd_down(&home, core_only)
        }
        Command::Stop => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            serve::cmd_stop(&home)
        }
        Command::Telemetry { command } => {
            let (home, _) =
                resolve_home_and_config_path(args.home.as_deref(), args.config.as_deref())?;
            let config = load_and_validate_config(args.home.as_deref(), args.config.as_deref())
                .ok()
                .map(|(_, _, c)| c);
            telemetry::cmd_telemetry(&home, config.as_ref(), command)
        }
        command => {
            let (home, config_path, config) =
                load_and_validate_config(args.home.as_deref(), args.config.as_deref())?;
            match command {
                Command::Up {
                    foreground,
                    core_only,
                } => lifecycle::cmd_up(&home, config, &config_path, foreground, core_only).await,
                Command::Restart { core_only } => {
                    lifecycle::cmd_restart(&home, config, &config_path, core_only).await
                }
                Command::Serve { background: true } => {
                    serve::cmd_serve_background(&home, &config, &config_path)
                }
                Command::Serve { background: false } => {
                    serve::cmd_serve_foreground(&home, config).await
                }
                Command::Token { command } => token::cmd_token(&config, *command),
                Command::Check => {
                    println!("Configuration and credential store are valid");
                    Ok(())
                }
                Command::Status { json } => status::cmd_status(&home, &config, json),
                Command::Diag => status::cmd_diag(&home, &config),
                Command::Ui { no_open } => status::cmd_ui(&config, no_open),
                Command::Init { .. }
                | Command::Catalog
                | Command::Logs { .. }
                | Command::Service { .. }
                | Command::Tray { .. }
                | Command::Upgrade { .. }
                | Command::Rollback { .. }
                | Command::Down { .. }
                | Command::Stop
                | Command::Telemetry { .. } => unreachable!(),
            }
        }
    }
}
