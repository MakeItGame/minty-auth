use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use nullsign::admin::{self, Command};
use nullsign::keys::Keys;
use nullsign::{AppState, Config, Contact, DEFAULT_DISPLAY_NAME, app, db};

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

async fn connect() -> Result<sqlx::PgPool, String> {
    let database_url = std::env::var("DATABASE_URL").map_err(|_| {
        "DATABASE_URL must point at PostgreSQL, like postgres://nullsign@localhost/nullsign"
            .to_string()
    })?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .map_err(|e| format!("could not connect to PostgreSQL: {e}"))?;
    db::MIGRATOR
        .run(&pool)
        .await
        .map_err(|e| format!("database migration failed: {e}"))?;
    Ok(pool)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match admin::parse_args(&args) {
        Ok(command) => command,
        Err(message) if message.starts_with("unknown") => {
            eprintln!("error: {message}\n\n{}", admin::USAGE);
            return ExitCode::from(2);
        }
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
    };
    let keys_dir = PathBuf::from(env_or("NULLSIGN_KEYS_DIR", "keys"));

    if command == Command::Serve {
        return match serve(keys_dir).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        };
    }

    let pool = if command.needs_database() {
        match connect().await {
            Ok(pool) => Some(pool),
            Err(message) => {
                eprintln!("error: {message}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    match admin::run(command, pool.as_ref(), &keys_dir).await {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(keys_dir: PathBuf) -> Result<(), String> {
    let addr: SocketAddr = env_or("NULLSIGN_LISTEN", "127.0.0.1:8080")
        .parse()
        .map_err(|_| "NULLSIGN_LISTEN must be an address like 127.0.0.1:8080".to_string())?;
    let rp_id = std::env::var("NULLSIGN_RP_ID").map_err(|_| {
        "NULLSIGN_RP_ID must be the host name this service runs at, like auth.example.com. \
         Never change it once people have passkeys."
            .to_string()
    })?;
    let origin = env_or("NULLSIGN_ORIGIN", &format!("https://{rp_id}"));
    let issuer = env_or("NULLSIGN_ISSUER", &origin);
    let display_name = env_or("NULLSIGN_DISPLAY_NAME", DEFAULT_DISPLAY_NAME)
        .trim()
        .to_string();
    if display_name.is_empty() || display_name.chars().count() > 40 {
        return Err("NULLSIGN_DISPLAY_NAME must be 1 to 40 characters".to_string());
    }
    let contact = Contact::parse(&env_or("NULLSIGN_CONTACT", ""))?;
    let hmac_file = std::env::var("NULLSIGN_HMAC_KEY_FILE").map_err(|_| {
        "NULLSIGN_HMAC_KEY_FILE must name the per-site ID key file. Create it once with \
         `openssl rand -base64 32 > hmac_key` and back it up offline."
            .to_string()
    })?;
    let keys = Keys::load(&keys_dir, &PathBuf::from(hmac_file))?;
    let pool = connect().await?;

    let state = Arc::new(AppState::new(
        pool,
        &Config {
            rp_id,
            origin: origin.clone(),
            issuer: issuer.clone(),
            display_name,
            contact,
        },
        keys,
    ));

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;

    // Log only the listen address and issuer: never client addresses or
    // request details.
    println!("nullsign listening on {addr} for {origin}, issuer {issuer}");

    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("server error: {e}"))
}

/// Stops on Ctrl-C, or on SIGTERM as sent by `docker stop`.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
