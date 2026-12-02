use std::net::SocketAddr;
use std::sync::Arc;

use minty_auth::{AppState, Config, app, db};

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

#[tokio::main]
async fn main() {
    let addr: SocketAddr = env_or("MINTY_LISTEN", "127.0.0.1:8080")
        .parse()
        .expect("MINTY_LISTEN must be an address like 127.0.0.1:8080");
    let rp_id = env_or("MINTY_RP_ID", "auth.minty.lu");
    let origin = env_or("MINTY_ORIGIN", &format!("https://{rp_id}"));
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point at PostgreSQL, like postgres://minty@localhost/minty");

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("could not connect to PostgreSQL");
    db::MIGRATOR
        .run(&pool)
        .await
        .expect("database migration failed");

    let state = Arc::new(AppState::new(
        pool,
        &Config {
            rp_id,
            origin: origin.clone(),
        },
    ));

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind listen address");

    // Log only the listen address and origin: never client addresses or
    // request details.
    println!("minty-auth listening on {addr} for {origin}");

    axum::serve(listener, app(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}
