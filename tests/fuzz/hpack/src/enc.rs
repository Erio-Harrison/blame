//! An HPACK encoder (RFC 7541) whose every choice is the fuzzer's: indexed
//! or literal, which kind of literal, a name by reference or not, Huffman
//! or not, table size updates. It keeps the dynamic table as the peer's
//! decoder has to. What it makes is checked against fluke-hpack's decoder
//! by h2names, so a mistake here is told apart from one in blame.

use std::collections::VecDeque;

use crate::choose::Choose;
use crate::hpack::tables::{HUFFMAN_CODES, STATIC_TABLE};

const OVERHEAD: usize = 32;

pub struct Encoder {
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    /// The size the table is held to now (the last size update).
    max: usize,
    /// What the peer allows (its SETTINGS_HEADER_TABLE_SIZE).
    limit: usize,
    /// The peer cut what it allows below `max`: the next block must say so.
    must_update: bool,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

fn integer(out: &mut Vec<u8>, first: u8, prefix_bits: u8, mut value: usize) {
    let mask = (1usize << prefix_bits) - 1;
    if value < mask {
        out.push(first | value as u8);
        return;
    }
    out.push(first | mask as u8);
    value -= mask;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

fn huffman(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u64, 0u32);
    for &b in s {
        let (code, len) = HUFFMAN_CODES[usize::from(b)];
        acc = acc << len | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1u64 << bits) - 1;
    }
    if bits > 0 {
        out.push((acc << (8 - bits) | ((1u64 << (8 - bits)) - 1)) as u8);
    }
    out
}

fn string(out: &mut Vec<u8>, s: &[u8], ch: &mut Choose) {
    if ch.chance(128) {
        let coded = huffman(s);
        integer(out, 0x80, 7, coded.len());
        out.extend_from_slice(&coded);
    } else {
        integer(out, 0, 7, s.len());
        out.extend_from_slice(s);
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self {
            table: VecDeque::new(),
            size: 0,
            max: 4096,
            limit: 4096,
            must_update: false,
        }
    }

    /// The peer's SETTINGS_HEADER_TABLE_SIZE.
    pub fn peer_allows(&mut self, limit: usize) {
        self.limit = limit;
        if limit < self.max {
            self.must_update = true;
        }
    }

    fn evict_to(&mut self, limit: usize) {
        while self.size > limit {
            let (n, v) = self.table.pop_back().expect("size of an empty table");
            self.size -= n.len() + v.len() + OVERHEAD;
        }
    }

    fn resize(&mut self, out: &mut Vec<u8>, size: usize) {
        integer(out, 0x20, 5, size);
        self.max = size;
        self.evict_to(size);
    }

    fn insert(&mut self, name: &[u8], value: &[u8]) {
        let cost = name.len() + value.len() + OVERHEAD;
        if cost > self.max {
            self.table.clear();
            self.size = 0;
            return;
        }
        self.evict_to(self.max - cost);
        self.table.push_front((name.to_vec(), value.to_vec()));
        self.size += cost;
    }

    /// Index of an entry with this name (and value, if `value`), static first.
    fn find(&self, name: &[u8], value: Option<&[u8]>) -> Vec<usize> {
        let fits = |n: &[u8], v: &[u8]| n == name && value.is_none_or(|value| v == value);
        let mut at: Vec<usize> = STATIC_TABLE
            .iter()
            .enumerate()
            .filter(|(_, (n, v))| fits(n, v))
            .map(|(i, _)| i + 1)
            .collect();
        at.extend(
            self.table
                .iter()
                .enumerate()
                .filter(|(_, (n, v))| fits(n, v))
                .map(|(i, _)| i + 1 + STATIC_TABLE.len()),
        );
        at
    }

    /// Whether `index` names an entry of the dynamic table.
    pub fn is_dynamic(index: usize) -> bool {
        index > STATIC_TABLE.len()
    }

    /// One header block of `fields`.
    pub fn block(&mut self, fields: &[(Vec<u8>, Vec<u8>)], ch: &mut Choose) -> Vec<u8> {
        let mut out = Vec::new();
        if self.must_update || ch.chance(12) {
            // Down first, sometimes to nothing (a joining decoder then
            // knows the whole table), then to what it is to be.
            if ch.chance(80) {
                let low = [0, 64, 256][ch.below(3)].min(self.limit);
                self.resize(&mut out, low);
            }
            let to = [self.limit, 0, 128, 1024, 4096][ch.below(5)].min(self.limit);
            self.resize(&mut out, to);
            self.must_update = false;
        }
        for (name, value) in fields {
            let whole = self.find(name, Some(value));
            if !whole.is_empty() && ch.chance(200) {
                let index = *ch.pick(&whole);
                integer(&mut out, 0x80, 7, index);
                continue;
            }
            let (first, bits) = *ch.pick(&[(0x40u8, 6u8), (0x40, 6), (0x00, 4), (0x10, 4)]);
            let named = self.find(name, None);
            if !named.is_empty() && ch.chance(170) {
                integer(&mut out, first, bits, *ch.pick(&named));
            } else {
                integer(&mut out, first, bits, 0);
                string(&mut out, name, ch);
            }
            string(&mut out, value, ch);
            if first == 0x40 {
                self.insert(name, value);
            }
        }
        out
    }
}
