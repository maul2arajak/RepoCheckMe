//! Penyimpanan laporan (SQLite) dan penjelasan AI. Keduanya aktif hanya jika dikonfigurasi.
use rusqlite::Connection;
use serde_json::{json, Value};

fn open(path: &str) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, body TEXT NOT NULL)",
        [],
    )?;
    Ok(db)
}

/// Menyimpan laporan tanpa isi file maupun cuplikan kode, lalu mengembalikan ID acak.
pub fn save(path: &str, report: &Value) -> Option<String> {
    let mut copy = report.clone();
    for file in copy["files"].as_array_mut()? {
        file["previewText"] = json!("");
        for f in file["findings"].as_array_mut().into_iter().flatten() {
            f["snippet"] = json!("");
        }
    }
    copy.as_object_mut()?.remove("engines");
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).ok()?;
    let id: String = random.iter().map(|b| format!("{b:02x}")).collect();
    open(path)
        .ok()?
        .execute(
            "INSERT INTO reports VALUES (?1, ?2)",
            [&id, &copy.to_string()],
        )
        .ok()?;
    Some(id)
}

pub fn load(path: &str, id: &str) -> Option<Value> {
    let body: String = open(path)
        .ok()?
        .query_row("SELECT body FROM reports WHERE id = ?1", [id], |r| r.get(0))
        .ok()?;
    serde_json::from_str(&body).ok()
}

/// Hanya nama aturan dan penjelasannya yang dikirim ke AI: bukan kode, nama file, atau isi QR.
pub async fn explain(report: &Value) -> Option<String> {
    let key = std::env::var("ANTHROPIC_API_KEY")
        .ok()
        .filter(|k| !k.is_empty())?;
    let mut items: Vec<String> = report["files"]
        .as_array()?
        .iter()
        .flat_map(|f| f["findings"].as_array().into_iter().flatten())
        .filter(|f| f["category"] != "qr")
        .filter_map(|f| f["ruleName"].as_str().map(String::from))
        .collect();
    items.sort();
    items.dedup();
    if items.is_empty() {
        return None;
    }
    let prompt = format!(
        "Jelaskan dalam Bahasa Indonesia sederhana, maksimal 4 kalimat, arti temuan pemindaian keamanan ini dan apa yang sebaiknya dilakukan. Temuan bisa saja salah deteksi. Temuan: {}",
        items.join("; ")
    );
    let model = std::env::var("AI_MODEL").unwrap_or_else(|_| "claude-haiku-5-5".into());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .ok()?;
    let body: Value = client.post("https://api.anthropic.com/v1/messages")
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .json(&json!({ "model": model, "max_tokens": 600, "messages": [{ "role": "user", "content": prompt }] }))
        .send().await.ok()?.error_for_status().ok()?.json().await.ok()?;
    body["content"]
        .as_array()?
        .iter()
        .find_map(|b| b["text"].as_str().map(String::from))
}
