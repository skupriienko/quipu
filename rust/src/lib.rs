#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::str;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([chunk[base], chunk[base + 1], chunk[base + 2], chunk[base + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

pub fn scan_and_seal(text: &str) -> String {
    let bytes = text.as_bytes();
    let digest = sha256_hex(bytes);
    let knot = format!("quipu-{}", &digest[..12]);
    let has_nul = bytes.contains(&0);
    let has_table = text.contains("@table(");
    let has_seal = text.contains("\n=~") || text.starts_with("=~");
    let lines = if text.is_empty() { 0 } else { text.lines().count() };
    let mut brace_depth: i64 = 0;
    let mut max_depth: i64 = 0;
    let mut in_str = false;
    let mut escaped = false;
    for &b in bytes {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        if b == b'"' {
            in_str = true;
            continue;
        }
        if b == b'{' || b == b'[' {
            brace_depth += 1;
            if brace_depth > max_depth {
                max_depth = brace_depth;
            }
        } else if b == b'}' || b == b']' {
            brace_depth -= 1;
        }
    }
    let balanced = brace_depth == 0 && !in_str;

    format!(
        "{{\"backend\":\"rust\",\"bytes\":{},\"lines\":{},\"sha256\":\"{}\",\"knot\":\"{}\",\"has_nul\":{},\"has_table\":{},\"has_seal\":{},\"balanced\":{},\"max_depth\":{}}}",
        bytes.len(),
        lines,
        digest,
        knot,
        has_nul,
        has_table,
        has_seal,
        balanced,
        max_depth
    )
}

pub fn run_stdio_worker<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> io::Result<()> {
    let mut header = String::new();
    loop {
        header.clear();
        let n = reader.read_line(&mut header)?;
        if n == 0 {
            return Ok(());
        }
        let byte_len: usize = header
            .trim()
            .parse()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut buf = vec![0u8; byte_len];
        reader.read_exact(&mut buf)?;
        let out = match str::from_utf8(&buf) {
            Ok(text) => scan_and_seal(text),
            Err(_) => String::from("{\"error\":\"invalid_utf8\"}"),
        };
        let resp_header = format!("{}\n", out.len());
        writer.write_all(resp_header.as_bytes())?;
        writer.write_all(out.as_bytes())?;
        writer.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn sha256_matches_nist_abc() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_matches_nist_empty_and_multiblock() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn scan_and_seal_detects_tables_seals_and_unbalanced_braces() {
        let valid = "~= QUIPU/2.0 doc=demo\nrows: @table(a:int) [\n  1\n]\n=~ knot=\"quipu-000000000000\"";
        let res = scan_and_seal(valid);
        assert!(res.contains("\"has_table\":true"));
        assert!(res.contains("\"has_seal\":true"));
        assert!(res.contains("\"balanced\":true"));
        assert!(res.contains("\"has_nul\":false"));
        assert!(res.contains("\"max_depth\":1"));

        let unbalanced = "{a: \"escaped \\\"}\", b: [1, 2}";
        let res_bad = scan_and_seal(unbalanced);
        assert!(res_bad.contains("\"balanced\":false"));
    }

    #[test]
    fn worker_handles_multiple_frames_and_invalid_utf8() {
        let p1 = "hello";
        let p2: &[u8] = &[0xff, 0xfe];
        let mut framed = Vec::new();
        framed.extend_from_slice(format!("{}\n{}", p1.len(), p1).as_bytes());
        framed.extend_from_slice(format!("{}\n", p2.len()).as_bytes());
        framed.extend_from_slice(p2);
        let mut out = Vec::new();
        run_stdio_worker(Cursor::new(framed), &mut out).unwrap();
        let reply = String::from_utf8(out).unwrap();
        assert!(reply.contains("\"backend\":\"rust\""));
        assert!(reply.contains("{\"error\":\"invalid_utf8\"}"));
    }
}
