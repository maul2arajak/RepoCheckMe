use axum::{
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_PER_MIN: u32 = 10;
static HITS: LazyLock<Mutex<HashMap<IpAddr, (Instant, u32)>>> = LazyLock::new(Default::default);
static ACTIVE: Semaphore = Semaphore::const_new(2);

fn too_many(msg: &str) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "detail": msg })),
    )
        .into_response()
}

/// Mengembalikan false jika IP sudah melewati `max` request dalam satu menit.
pub fn allow(ip: IpAddr, now: Instant, max: u32) -> bool {
    let mut hits = HITS.lock().unwrap_or_else(|e| e.into_inner());
    hits.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
    let entry = hits.entry(ip).or_insert((now, 0));
    entry.1 = entry.1.saturating_add(1);
    entry.1 <= max
}

pub async fn guard(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() != Method::POST {
        return next.run(req).await;
    }
    let max = std::env::var("RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PER_MIN);
    if !allow(addr.ip(), Instant::now(), max) {
        return too_many("Terlalu banyak permintaan, coba lagi sebentar");
    }
    // Scan langsung dibatasi 2 sekaligus; endpoint /jobs/ punya antrean sendiri.
    let _permit = if req.uri().path().starts_with("/api/v1/scan/") {
        match ACTIVE.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => return too_many("Server sedang sibuk, coba lagi sebentar"),
        }
    } else {
        None
    };
    next.run(req).await
}
