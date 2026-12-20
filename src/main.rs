use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "kkeeper",
    version,
    about = "Local secret broker daemon and CLI"
)]
struct Cli {
    #[arg(long, global = true)]
    runtime_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliFileEnvMode {
    Tmpfs,
    Memfd,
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
    Stdio {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        project: Option<String>,
    },
    Token {
        #[command(subcommand)]
        command: TokenCommands,
    },
    Run {
        #[arg(long, default_value = "codex")]
        agent: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long = "env")]
        env_specs: Vec<String>,
        #[arg(long = "env-file")]
        env_files: Vec<PathBuf>,
        #[arg(long = "file-env")]
        file_env_specs: Vec<String>,
        #[arg(long, value_enum, default_value_t = CliFileEnvMode::Tmpfs)]
        file_env_mode: CliFileEnvMode,
        #[arg(long = "no-redact")]
        no_redact: Vec<String>,
        #[arg(long, default_value_t = kkeeper::cli::redact::DEFAULT_MIN_REDACT_LEN)]
        min_redact_len: usize,
        #[arg(long)]
        allow_non_tmpfs: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    ConfigSnippet {
        agent: String,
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

#[derive(Subcommand)]
enum TokenCommands {
    Create {
        agent: String,
        #[arg(long)]
        label: Option<String>,
    },
    List,
    Revoke {
        token_id: String,
    },
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let cli = Cli::parse();
    let admin_sock = kkeeper::cli::operator::admin_socket_path(cli.runtime_dir.as_deref());
    let tokens_path = kkeeper::transport::tokens::default_tokens_path();

    let result = match cli.command.unwrap_or(Commands::Daemon { config: None }) {
        Commands::Daemon { config } => {
            let filter =
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .compact()
                .init();

            let allow_missing_default = config.is_none();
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
            kkeeper::daemon::run_daemon(&config_path, allow_missing_default, &factories)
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
        Commands::Stdio { agent, project } => {
            kkeeper::cli::stdio::run_stdio_bridge(cli.runtime_dir.as_deref(), agent, project)
                .await
                .map(|()| String::new())
        }
        Commands::Token {
            command: TokenCommands::Create { agent, label },
        } => kkeeper::cli::token::cmd_token_create(&tokens_path, &admin_sock, agent, label).await,
        Commands::Token {
            command: TokenCommands::List,
        } => kkeeper::cli::token::cmd_token_list(&tokens_path),
        Commands::Token {
            command: TokenCommands::Revoke { token_id },
        } => kkeeper::cli::token::cmd_token_revoke(&tokens_path, &admin_sock, token_id).await,
        Commands::Run {
            agent,
            project,
            env_specs,
            env_files,
            file_env_specs,
            file_env_mode,
            no_redact,
            min_redact_len,
            allow_non_tmpfs,
            cmd,
        } => {
            let mode = match file_env_mode {
                CliFileEnvMode::Tmpfs => kkeeper::cli::run::FileEnvMode::Tmpfs,
                CliFileEnvMode::Memfd => kkeeper::cli::run::FileEnvMode::Memfd,
            };
            match kkeeper::cli::run::run_command(kkeeper::cli::run::RunOptions {
                runtime_dir: cli.runtime_dir,
                agent,
                project,
                env_specs,
                env_files,
                file_env_specs,
                file_env_mode: mode,
                no_redact,
                min_redact_len,
                allow_non_tmpfs,
                cmd,
            })
            .await
            {
                Ok(code) => std::process::exit(code),
                Err(err) => Err(err),
            }
        }
        Commands::ConfigSnippet { agent } => kkeeper::cli::snippet::render_snippet(&agent),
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
