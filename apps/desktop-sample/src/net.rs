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

/// `GET url` through the middleware, reporting the outcome on the console.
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
                .enable_time()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return console::error(format!("could not start a runtime: {e}")),
            };
            runtime.block_on(async {
                let client = ClientBuilder::new(reqwest::Client::new())
                    .with(BugseeMiddleware::new())
                    .build();
                match client.get(&url).send().await {
                    Ok(response) => {
                        let status = response.status();
                        let bytes = response.bytes().await.map(|b| b.len());
                        console::sdk(format!("GET {url} -> {status} ({bytes:?} bytes)"));
                    }
                    Err(e) => console::error(format!("GET {url} failed: {e}")),
                }
            });
        });
    if let Err(e) = spawned {
        console::error(format!("could not start the request thread: {e}"));
    }
}
