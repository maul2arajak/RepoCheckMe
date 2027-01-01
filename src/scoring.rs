//! Skor mengikuti pita tingkat ala CVSS (dikali 10): temuan TERPARAH menentukan pita,
//! temuan lain hanya menambah sedikit di dalam pita yang sama.

pub fn score(rule_weights: impl Iterator<Item = u64>) -> u64 {
    let weights: Vec<u64> = rule_weights.filter(|w| *w > 0).collect();
    let (low, high) = match weights.iter().max().copied().unwrap_or(0) {
        55.. => (90, 100),
        35..=54 => (70, 89),
        18..=34 => (40, 69),
        1..=17 => (10, 39),
        0 => return 0,
    };
    (low + 3 * (weights.len() as u64 - 1)).min(high)
}

pub fn level(score: u64) -> &'static str {
    match score {
        90.. => "Kritis",
        70..=89 => "Tinggi",
        40..=69 => "Sedang",
        1..=39 => "Rendah",
        0 => "Tidak ada temuan",
    }
}
