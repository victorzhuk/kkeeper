use std::collections::{BTreeMap, HashSet};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

pub const DEFAULT_MIN_REDACT_LEN: usize = 6;

#[derive(Default)]
struct TrieNode {
    children: BTreeMap<u8, usize>,
    is_terminal: bool,
}

pub struct Redactor {
    ac: Option<AhoCorasick>,
    replacements: Vec<String>,
    trie: Vec<TrieNode>,
}

impl Redactor {
    pub fn new(
        secrets: &[(String, String)],
        min_redact_len: usize,
        no_redact: &HashSet<String>,
    ) -> Self {
        let mut patterns = Vec::new();
        let mut replacements = Vec::new();
        let mut trie = vec![TrieNode::default()];

        for (var, val) in secrets {
            if no_redact.contains(var) || val.len() < min_redact_len {
                continue;
            }
            let marker = format!("[REDACTED:{var}]");
            for variant in encode_variants(val) {
                if variant.is_empty() {
                    continue;
                }
                insert_trie(&mut trie, variant.as_bytes());
                patterns.push(variant);
                replacements.push(marker.clone());
            }
        }

        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)
                    .expect("aho-corasick build must succeed"),
            )
        };

        Self {
            ac,
            replacements,
            trie,
        }
    }

    pub fn new_stream(&self) -> StreamRedactor<'_> {
        StreamRedactor {
            redactor: self,
            pending: Vec::new(),
        }
    }

    fn longest_active_prefix_tail(&self, buf: &[u8]) -> usize {
        if self.trie.len() <= 1 || buf.is_empty() {
            return 0;
        }
        let max_start = buf.len();
        for start in 0..max_start {
            let suffix = &buf[start..];
            if self.is_proper_prefix(suffix) {
                return suffix.len();
            }
        }
        0
    }

    fn is_proper_prefix(&self, bytes: &[u8]) -> bool {
        let mut node = 0usize;
        for &b in bytes {
            let Some(&next) = self.trie[node].children.get(&b) else {
                return false;
            };
            node = next;
        }
        !self.trie[node].children.is_empty()
    }
}

fn insert_trie(trie: &mut Vec<TrieNode>, bytes: &[u8]) {
    let mut node = 0usize;
    for &b in bytes {
        if let Some(&next) = trie[node].children.get(&b) {
            node = next;
        } else {
            let next = trie.len();
            trie.push(TrieNode::default());
            trie[node].children.insert(b, next);
            node = next;
        }
    }
    trie[node].is_terminal = true;
}

pub struct StreamRedactor<'a> {
    redactor: &'a Redactor,
    pending: Vec<u8>,
}

impl<'a> StreamRedactor<'a> {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.redactor.ac else {
            return chunk.to_vec();
        };

        self.pending.extend_from_slice(chunk);
        let buf = &self.pending;
        let mut out = Vec::with_capacity(buf.len());
        let mut cursor = 0usize;
        let mut hold_from = buf.len();

        for mat in ac.find_iter(buf) {
            // Hold a complete match ending at chunk end if a longer pattern extends it.
            if mat.end() == buf.len()
                && self.redactor.is_proper_prefix(&buf[mat.start()..mat.end()])
            {
                hold_from = mat.start();
                break;
            }
            out.extend_from_slice(&buf[cursor..mat.start()]);
            out.extend_from_slice(self.redactor.replacements[mat.pattern().as_usize()].as_bytes());
            cursor = mat.end();
        }

        if hold_from < buf.len() {
            out.extend_from_slice(&buf[cursor..hold_from]);
            let remaining = buf[hold_from..].to_vec();
            self.pending = remaining;
            return out;
        }

        let tail_slice = &buf[cursor..];
        let keep_len = self.redactor.longest_active_prefix_tail(tail_slice);
        let flush_len = tail_slice.len() - keep_len;
        out.extend_from_slice(&tail_slice[..flush_len]);
        let remaining = tail_slice[flush_len..].to_vec();
        self.pending = remaining;
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let Some(ac) = &self.redactor.ac else {
            return std::mem::take(&mut self.pending);
        };
        let buf = std::mem::take(&mut self.pending);
        let mut out = Vec::with_capacity(buf.len());
        let mut cursor = 0usize;
        for mat in ac.find_iter(&buf) {
            out.extend_from_slice(&buf[cursor..mat.start()]);
            out.extend_from_slice(self.redactor.replacements[mat.pattern().as_usize()].as_bytes());
            cursor = mat.end();
        }
        out.extend_from_slice(&buf[cursor..]);
        out
    }
}

fn encode_variants(val: &str) -> Vec<String> {
    let mut out = vec![
        val.to_string(),
        STANDARD.encode(val.as_bytes()),
        URL_SAFE.encode(val.as_bytes()),
        URL_SAFE_NO_PAD.encode(val.as_bytes()),
    ];
    let pct_upper = percent_encode(val.as_bytes(), true);
    let pct_lower = percent_encode(val.as_bytes(), false);
    if pct_upper != val {
        out.push(pct_upper.clone());
    }
    if pct_lower != val && pct_lower != pct_upper {
        out.push(pct_lower);
    }
    if val.contains(' ') {
        out.push(percent_encode_plus(val.as_bytes()));
    }
    out.sort();
    out.dedup();
    out
}

fn percent_encode(bytes: &[u8], upper: bool) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if upper {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02x}");
        }
    }
    out
}

fn percent_encode_plus(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    use super::{DEFAULT_MIN_REDACT_LEN, Redactor};

    #[test]
    fn redacts_split_chunk_encoded_and_skips_short_and_no_redact() {
        let sample = "s3cr3t/tok+en=val";
        let short = "ab";
        let skip = "skipped-long-value";
        let r = Redactor::new(
            &[
                ("API".into(), sample.into()),
                ("SHORT".into(), short.into()),
                ("SKIP".into(), skip.into()),
            ],
            DEFAULT_MIN_REDACT_LEN,
            &HashSet::from(["SKIP".to_string()]),
        );

        let mut sr = r.new_stream();
        let mut out = sr.push(b"pre s3cr3t/");
        out.extend(sr.push(b"tok+en=val post ab skipped-long-value "));
        out.extend(sr.push(STANDARD.encode(sample).as_bytes()));
        out.push(b' ');
        out.extend(sr.push(URL_SAFE_NO_PAD.encode(sample).as_bytes()));
        out.push(b' ');
        out.extend(sr.push(b"s3cr3t%2Ftok%2Ben%3Dval"));
        out.extend(sr.finish());

        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(sample));
        assert!(text.contains("[REDACTED:API]"));
        assert!(text.contains(" ab "));
        assert!(text.contains(skip));
        assert_eq!(text.matches("[REDACTED:API]").count(), 4);
    }

    #[test]
    fn flushes_unrelated_output_immediately_with_large_pem_and_handles_overlap() {
        let pem = format!("-----BEGIN KEY-----{}-----END KEY-----", "A".repeat(4096));
        let r = Redactor::new(
            &[
                ("PEM".into(), pem),
                ("SHORT_PFX".into(), "foobar".into()),
                ("LONG_PFX".into(), "foobarbaz".into()),
            ],
            DEFAULT_MIN_REDACT_LEN,
            &HashSet::new(),
        );
        let mut sr = r.new_stream();
        let immediate = sr.push(b"hello world line\n");
        assert_eq!(immediate, b"hello world line\n");

        // Overlapping prefix ends right at chunk boundary; must hold until next chunk disambiguates.
        let p1 = sr.push(b"prefix foobar");
        assert_eq!(p1, b"prefix ");
        let p2 = sr.push(b"baz tail");
        let mut combined = p1;
        combined.extend(p2);
        combined.extend(sr.finish());
        assert_eq!(
            String::from_utf8(combined).unwrap(),
            "prefix [REDACTED:LONG_PFX] tail"
        );
    }
}
