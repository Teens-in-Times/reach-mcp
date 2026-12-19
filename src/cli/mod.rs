//! CLI entrypoint and subcommand dispatch.
mod args;
mod serve;
mod status;
mod token;

use anyhow::Result;
use args::{Args, Command, load_and_validate_config};
use clap::Parser;

pub async fn run() -> Result<()> {
    let args = Args::parse();
    let command = args.command.unwrap_or(Command::Serve {
        background: false,
        js_engine: None,
    });
    match command {
        Command::Init {
            directory,
            cwd,
            listen,
            admin_listen,
            no_admin,
        } => status::cmd_init(directory, cwd, listen, admin_listen, no_admin),
        Command::Catalog => status::cmd_catalog(),
        command => {
            let (config_path, config) = load_and_validate_config(args.config, &command)?;
            match command {
                Command::Token { command } => token::cmd_token(&config, command),
                Command::Check => {
                    println!("Configuration and credential store are valid");
                    Ok(())
                }
                Command::Status => status::print_status(&config),
                Command::Ui { no_open } => status::cmd_ui(&config, no_open),
                Command::Stop => serve::cmd_stop(&config),
                Command::Serve {
                    background: true,
                    js_engine,
                } => serve::cmd_serve_background(&config, &config_path, js_engine),
                Command::Serve {
                    background: false, ..
                } => serve::cmd_serve_foreground(config).await,
                Command::Init { .. } | Command::Catalog => unreachable!(),
            }
        }
    }
}
