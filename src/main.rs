use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "kkeeper", about = "Local secret broker daemon and CLI")]
struct Cli {
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Daemon {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Approve {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        decision: Option<String>,
        #[arg(long)]
        ttl: Option<String>,
    },
    Status,
    Policy {
        #[command(subcommand)]
        command: PolicyCommands,
    },
    Reload,
    Grants {
        #[command(subcommand)]
        command: GrantsCommands,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    Test {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        engine: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        key: String,
        #[arg(long)]
        field: Option<String>,
    },
}

#[derive(Subcommand)]
enum GrantsCommands {
    List,
    Revoke {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let cli = Cli::parse();
    let admin_sock = kkeeper::cli::operator::admin_socket_path(cli.runtime_dir.as_deref());

    let result = match cli.command.unwrap_or(Commands::Daemon { config: None }) {
        Commands::Daemon { config } => {
            let filter =
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .compact()
                .init();

            let config_path = config.unwrap_or_else(kkeeper::config::default_config_path);
            let mut factories = kkeeper::kernel::Factories::default();
            if let Err(err) = kkeeper::engine::register_builtin_engine_factories(&mut factories) {
                eprintln!("kkeeper: failed to register engine factories: {err}");
                std::process::exit(1);
            }
            if let Err(err) = kkeeper::prompt::register_builtin_prompter_factories(&mut factories) {
                eprintln!("kkeeper: failed to register prompter factories: {err}");
                std::process::exit(1);
            }
            kkeeper::daemon::run_daemon(&config_path, &factories)
                .await
                .map(|()| String::new())
                .map_err(|e| e.to_string())
        }
        Commands::Approve { id, decision, ttl } => {
            let has_tty = kkeeper::cli::operator::has_controlling_tty();
            kkeeper::cli::operator::cmd_approve(&admin_sock, id, decision, ttl, has_tty).await
        }
        Commands::Status => kkeeper::cli::operator::cmd_status(&admin_sock).await,
        Commands::Policy {
            command:
                PolicyCommands::Test {
                    agent,
                    project,
                    engine,
                    action,
                    key,
                    field,
                },
        } => {
            kkeeper::cli::operator::cmd_policy_test(
                &admin_sock,
                agent,
                project,
                engine,
                action,
                key,
                field,
            )
            .await
        }
        Commands::Reload => kkeeper::cli::operator::cmd_reload(&admin_sock).await,
        Commands::Grants {
            command: GrantsCommands::List,
        } => kkeeper::cli::operator::cmd_grants_list(&admin_sock).await,
        Commands::Grants {
            command: GrantsCommands::Revoke { id, all },
        } => kkeeper::cli::operator::cmd_grants_revoke(&admin_sock, id, all).await,
    };

    match result {
        Ok(out) => {
            if !out.is_empty() {
                print!("{out}");
            }
        }
        Err(err) => {
            eprintln!("kkeeper: {err}");
            std::process::exit(1);
        }
    }
}
