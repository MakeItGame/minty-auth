use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let addr: SocketAddr = std::env::var("MINTY_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
        .expect("MINTY_LISTEN must be an address like 127.0.0.1:8080");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind listen address");

    // Log only the listen address: never client addresses or request details.
    println!("minty-auth listening on {addr}");

    axum::serve(listener, minty_auth::app())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}
