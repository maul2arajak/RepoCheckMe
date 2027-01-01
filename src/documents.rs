//! Pemeriksaan statis untuk PDF, dokumen Office, dan gambar.
use std::io::{Cursor, Read};

pub type Issue = (&'static str, &'static str, &'static str, u64, &'static str); // id, nama, severity, bobot, penjelasan

const OOXML: &[&str] = &[
    "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "pptx", "pptm",
];
const OLE: &[&str] = &["doc", "xls", "ppt"];

pub fn is_document(ext: &str) -> bool {
    OOXML.contains(&ext)
        || OLE.contains(&ext)
        || matches!(ext, "pdf" | "png" | "jpg" | "jpeg" | "gif")
}

fn has(data: &[u8], needle: &[u8]) -> bool {
    data.windows(needle.len()).any(|w| w == needle)
}

/// Membuka stream PDF berkompresi zlib (FlateDecode), dengan batas ukuran agar aman.
fn inflate_streams(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    let mut tries = 0;
    while tries < 500 && out.len() < 10 * 1024 * 1024 {
        let Some(found) = data[pos..].windows(6).position(|w| w == b"stream") else {
            break;
        };
        pos += found + 6;
        let mut start = pos;
        while matches!(data.get(start), Some(b'\r' | b'\n')) {
            start += 1;
        }
        tries += 1;
        let _ = flate2::read::ZlibDecoder::new(&data[start..])
            .take(1024 * 1024)
            .read_to_end(&mut out);
    }
    out
}

/// Mengembalikan nama PDF yang disamarkan, misalnya `/J#61vaScript`.
fn decode_pdf_names(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let hex = data
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (data[i], hex) {
            (b'#', Some(b)) => {
                out.push(b);
                i += 3;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

pub fn inspect(ext: &str, data: &[u8]) -> Vec<Issue> {
    let mut found = Vec::new();
    let magic_ok = match ext {
        "pdf" => has(&data[..data.len().min(1024)], b"%PDF-"),
        "png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => data.starts_with(&[0xff, 0xd8, 0xff]),
        "gif" => data.starts_with(b"GIF8"),
        e if OOXML.contains(&e) => {
            data.starts_with(b"PK") || data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0])
        }
        _ => true,
    };
    if !magic_ok {
        found.push((
            "FAKE_TYPE",
            "Isi Tidak Sesuai Ekstensi",
            "warning",
            25,
            "File mengaku sebagai jenis lain.",
        ));
    }
    if ext == "pdf" {
        let mut all = data.to_vec();
        all.extend(inflate_streams(data));
        let pdf = decode_pdf_names(&all);
        if has(&pdf, b"/Launch") {
            found.push((
                "PDF_LAUNCH",
                "PDF Bisa Menjalankan Program",
                "critical",
                55,
                "Ada aksi /Launch.",
            ));
        }
        if has(&pdf, b"/JavaScript") {
            found.push((
                "PDF_JS",
                "PDF Berisi JavaScript",
                "warning",
                25,
                "Formulir sah juga bisa memakainya; periksa asalnya.",
            ));
        }
        if has(&pdf, b"/EmbeddedFile") {
            found.push((
                "PDF_EMBED",
                "PDF Membawa File Lampiran",
                "warning",
                20,
                "Ada file yang disisipkan.",
            ));
        }
    }
    if ext == "png" {
        if let Some(pos) = data.windows(4).position(|w| w == b"IEND") {
            let tail = data.get(pos + 8..).unwrap_or_default();
            if tail.starts_with(b"MZ")
                || tail.starts_with(b"PK\x03\x04")
                || tail.starts_with(b"\x7fELF")
            {
                found.push((
                    "IMG_HIDDEN",
                    "File Tersembunyi di Gambar",
                    "critical",
                    55,
                    "Ada program atau arsip setelah akhir gambar.",
                ));
            } else if !tail.is_empty() {
                found.push((
                    "IMG_TRAILING",
                    "Data Tambahan di Gambar",
                    "warning",
                    20,
                    "Ada data setelah akhir gambar.",
                ));
            }
        }
    }
    // Makro di format lama tersimpan dengan nama UTF-16.
    let vba: Vec<u8> = "_VBA_PROJECT".bytes().flat_map(|b| [b, 0]).collect();
    if (OLE.contains(&ext) || OOXML.contains(&ext))
        && data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0])
        && has(data, &vba)
    {
        found.push((
            "OFFICE_MACRO",
            "Dokumen Berisi Makro",
            "critical",
            45,
            "Makro bisa menjalankan perintah.",
        ));
    }
    if OOXML.contains(&ext) && data.starts_with(b"PK") {
        inspect_ooxml(data, &mut found);
    }
    found
}

fn inspect_ooxml(data: &[u8], found: &mut Vec<Issue>) {
    let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else {
        found.push((
            "DOC_BROKEN",
            "Dokumen Rusak",
            "warning",
            20,
            "Struktur dokumen tidak bisa dibaca.",
        ));
        return;
    };
    let (mut makro, mut embed, mut remote) = (false, false, false);
    for i in 0..zip.len().min(2000) {
        let Ok(file) = zip.by_index(i) else { continue };
        let name = file.name().to_ascii_lowercase();
        makro |= name.ends_with("vbaproject.bin");
        embed |= name.contains("/embeddings/");
        if name.ends_with(".rels") {
            let mut xml = String::new();
            if file.take(1024 * 1024).read_to_string(&mut xml).is_ok() {
                remote |= xml.split('<').any(|tag| {
                    tag.contains("TargetMode=\"External\"")
                        && (tag.contains("/attachedTemplate") || tag.contains("/oleObject"))
                });
            }
        }
    }
    if makro {
        found.push((
            "OFFICE_MACRO",
            "Dokumen Berisi Makro",
            "critical",
            45,
            "Makro bisa menjalankan perintah.",
        ));
    }
    if remote {
        found.push((
            "OFFICE_REMOTE",
            "Dokumen Memuat Objek dari Internet",
            "critical",
            55,
            "Template atau objek diambil dari luar.",
        ));
    }
    if embed {
        found.push((
            "OFFICE_EMBED",
            "Ada File Tersisip",
            "warning",
            20,
            "Periksa objek yang disisipkan.",
        ));
    }
}
