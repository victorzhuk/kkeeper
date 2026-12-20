use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .compact()
        .init();

    let config_path = kkeeper::config::default_config_path();
    let mut factories = kkeeper::kernel::Factories::default();
    if let Err(err) = kkeeper::engine::register_builtin_engine_factories(&mut factories) {
        tracing::error!(error = %err, "failed to register engine factories");
        std::process::exit(1);
    }
    if let Err(err) = kkeeper::daemon::run_daemon(&config_path, &factories).await {
        tracing::error!(error = %err, "kkeeper daemon failed");
        std::process::exit(1);
    }
}
