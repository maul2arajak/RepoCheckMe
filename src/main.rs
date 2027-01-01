mod api;
mod ast;
mod documents;
mod engines;
mod extras;
mod filters;
mod integrations;
mod jobs;
mod limits;
mod osv;
mod qr;
mod rules;
mod scanner;
mod scoring;

#[cfg(test)]
mod tests;

use axum::{
    extract::DefaultBodyLimit,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use jobs::JobQueue;

fn static_asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body)
}

fn static_binary(content_type: &'static str, body: &'static [u8]) -> impl IntoResponse {
    (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body)
}

#[tokio::main]
async fn main() {
    let queue = JobQueue::new();

    let app = Router::new()
        .route(
            "/",
            get(|| async {
                static_asset(
                    "text/html; charset=utf-8",
                    include_str!("../web/index.html"),
                )
            }),
        )
        .route(
            "/css/style.css",
            get(|| async {
                static_asset(
                    "text/css; charset=utf-8",
                    include_str!("../web/css/style.css"),
                )
            }),
        )
        .route(
            "/js/config.js",
            get(|| async {
                static_asset(
                    "application/javascript; charset=utf-8",
                    include_str!("../web/js/config.js"),
                )
            }),
        )
        .route(
            "/js/utils.js",
            get(|| async {
                static_asset(
                    "application/javascript; charset=utf-8",
                    include_str!("../web/js/utils.js"),
                )
            }),
        )
        .route(
            "/js/scanner.js",
            get(|| async {
                static_asset(
                    "application/javascript; charset=utf-8",
                    include_str!("../web/js/scanner.js"),
                )
            }),
        )
        .route(
            "/js/ui.js",
            get(|| async {
                static_asset(
                    "application/javascript; charset=utf-8",
                    include_str!("../web/js/ui.js"),
                )
            }),
        )
        .route(
            "/js/app.js",
            get(|| async {
                static_asset(
                    "application/javascript; charset=utf-8",
                    include_str!("../web/js/app.js"),
                )
            }),
        )
        .route(
            "/assets/logo.png",
            get(|| async { static_binary("image/png", include_bytes!("../web/assets/logo.png")) }),
        )
        .route("/api/v1/health", get(api::health))
        .route("/api/v1/rules", get(api::list_rules))
        .route("/api/v1/scan/zip", post(api::upload_zip))
        .route("/api/v1/scan/github", post(api::scan_github))
        .route("/api/v1/reports/{id}", get(api::get_report))
        .route("/api/v1/jobs", get(api::list_jobs))
        .route("/api/v1/jobs/{id}", get(api::get_job))
        .route("/api/v1/jobs/zip", post(api::enqueue_zip_job))
        .route("/api/v1/jobs/github", post(api::enqueue_github_job))
        .with_state(queue)
        .layer(axum::middleware::from_fn(limits::guard))
        .layer(DefaultBodyLimit::max(api::MAX_ZIP + 1024 * 1024));

    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8000".to_string());
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("port 8000 terpakai");
    println!("Buka http://127.0.0.1:8000 (bind: {bind_addr})");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("server");
}
