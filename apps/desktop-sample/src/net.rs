//
//  net.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The network-capture demo: a `reqwest` client wrapped in the Bugsee middleware,
//! driven from a short-lived worker thread so the UI never blocks.

use bugsee_reqwest::BugseeMiddleware;
use reqwest_middleware::ClientBuilder;

use crate::console;

/// Install the TLS provider `reqwest` was built without. Call once at startup.
pub fn install_tls_provider() {
    // Fails only if a provider is already installed, which is fine.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// `GET url` through the middleware; returns the status and body length.
async fn fetch(url: &str) -> Result<(reqwest::StatusCode, usize), String> {
    let client = ClientBuilder::new(reqwest::Client::new())
        .with(BugseeMiddleware::new())
        .build();
    let response = client.get(url).send().await.map_err(|e| e.to_string())?;
    let status = response.status();
    let body = response.bytes().await.map_err(|e| e.to_string())?;
    Ok((status, body.len()))
}

/// `GET url` on a short-lived worker thread (the UI never blocks), reporting the
/// outcome on the console.
pub fn get(url: String) {
    let url = url.trim().to_string();
    if url.is_empty() {
        console::warn("enter a URL first");
        return;
    }
    console::action(format!("GET {url}"));
    let spawned = std::thread::Builder::new()
        .name("sample-network".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return console::error(format!("could not start a runtime: {e}")),
            };
            match runtime.block_on(fetch(&url)) {
                Ok((status, bytes)) => {
                    console::sdk(format!("GET {url} -> {status} ({bytes} bytes)"))
                }
                Err(e) => console::error(format!("GET {url} failed: {e}")),
            }
        });
    if let Err(e) = spawned {
        console::error(format!("could not start the request thread: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A one-shot local HTTP server answering with a canned body.
    fn serve_once(body: &'static str) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        });
        format!("http://{addr}/ping")
    }

    fn run<T>(future: impl std::future::Future<Output = T>) -> T {
        // The same setup `main` and `get` use: without a TLS provider building the
        // client panics, and without the IO driver the first connection does.
        install_tls_provider();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn fetches_through_the_middleware_from_a_local_server() {
        let url = serve_once("hello");
        let (status, len) = run(fetch(&url)).unwrap();
        assert_eq!(status, 200);
        assert_eq!(len, 5);
    }

    #[test]
    fn a_refused_connection_is_an_error_not_a_panic() {
        // Bind to learn a free port, then close it again so the connect is refused.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let result = run(fetch(&format!("http://127.0.0.1:{port}/")));
        assert!(result.is_err());
    }
}
