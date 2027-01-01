//! Membaca kode QR dari gambar dan menilai link di dalamnya.
use std::io::Cursor;

pub fn decode(data: &[u8]) -> Vec<String> {
    let Ok(mut reader) = image::ImageReader::new(Cursor::new(data)).with_guessed_format() else {
        return Vec::new();
    };
    // Batasi ukuran agar gambar raksasa tidak menghabiskan memori.
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(5000);
    limits.max_image_height = Some(5000);
    limits.max_alloc = Some(128 * 1024 * 1024);
    reader.limits(limits);
    let Ok(img) = reader.decode() else {
        return Vec::new();
    };
    let mut prepared = rqrr::PreparedImage::prepare(img.to_luma8());
    prepared
        .detect_grids()
        .iter()
        .take(5)
        .filter_map(|g| g.decode().ok().map(|(_, text)| text))
        .collect()
}

/// Alasan sebuah link patut dicurigai; kosong jika tidak ada tanda.
pub fn link_warnings(text: &str) -> Vec<&'static str> {
    let Ok(url) = reqwest::Url::parse(text.trim()) else {
        return Vec::new();
    };
    if !matches!(url.scheme(), "http" | "https") {
        return vec!["bukan link web biasa"];
    }
    let mut out = Vec::new();
    let host = url.host_str().unwrap_or("");
    if url.scheme() == "http" {
        out.push("tanpa HTTPS");
    }
    if host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        out.push("memakai alamat IP");
    }
    if [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "s.id",
        "cutt.ly",
        "is.gd",
        "rb.gy",
    ]
    .contains(&host)
    {
        out.push("link pendek menyembunyikan tujuan");
    }
    if host.split('.').any(|p| p.starts_with("xn--")) {
        out.push("domain memakai huruf mirip (punycode)");
    }
    if !url.username().is_empty() {
        out.push("ada tanda @ yang bisa mengecoh");
    }
    let path = url.path().to_lowercase();
    if [".exe", ".apk", ".scr", ".msi", ".bat"]
        .iter()
        .any(|e| path.ends_with(e))
    {
        out.push("mengunduh program");
    }
    out
}
