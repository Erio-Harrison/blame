//! blame's HPACK decoder (src/proto/hpack.rs, unchanged) on arbitrary blocks:
//! no panic; where fluke-hpack decodes a block, the same fields; a decoder
//! that joins late reports a subsequence of what the full one reports.
//! Input: byte 0 = block where the late decoder joins (mod 8); then blocks,
//! each a length byte and that many bytes.
#![no_main]
use hpack_fuzz::hpack::Decoder;
use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn note(sig: String, data: &[u8]) {
    let Ok(path) = std::env::var("HP_LOG") else {
        return;
    };
    let mut seen = SEEN.lock().unwrap();
    if !seen.get_or_insert_with(HashSet::new).insert(sig.clone()) {
        return;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
    writeln!(f, "SIG {sig}\nHEX {hex}").unwrap();
}

type Fields = Vec<(Vec<u8>, Vec<u8>)>;

thread_local!(static IN_FLUKE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
static HOOK: std::sync::Once = std::sync::Once::new();

/// A panic in the reference is the reference's: the input is skipped. One in ours aborts as usual.
fn quiet_reference_panics() {
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !IN_FLUKE.with(|f| f.get()) {
                prev(info);
            }
        }));
    });
}

fuzz_target!(|data: &[u8]| {
    let Some((&join, mut rest)) = data.split_first() else {
        return;
    };
    let join = usize::from(join % 8);
    let mut blocks = Vec::new();
    while let Some((&n, r)) = rest.split_first() {
        let n = usize::from(n).min(r.len());
        blocks.push(&r[..n]);
        rest = &r[n..];
    }
    let mut ours = Decoder::new(1 << 20);
    let mut late: Option<Decoder> = None;
    let mut fluke = fluke_hpack::Decoder::new();
    // blame's limit (h2meta's TABLE_MAX): a larger size update is refused by both.
    fluke.set_max_allowed_table_size(1 << 20);
    for (i, block) in blocks.iter().enumerate() {
        if i == join {
            late = Some(Decoder::joining(1 << 20));
        }
        let mut got: Fields = Vec::new();
        let r = ours.decode_seen(block, |n, v| got.push((n.to_vec(), v.to_vec())), |_| {});
        quiet_reference_panics();
        IN_FLUKE.with(|f| f.set(true));
        let want = catch_unwind(AssertUnwindSafe(|| fluke.decode(block)));
        IN_FLUKE.with(|f| f.set(false));
        let want = match want {
            Ok(w) => w,
            Err(_) => {
                note("fluke-panicked".into(), data);
                return;
            }
        };
        match (&r, &want) {
            (Ok(_), Ok(w)) => {
                if &got != w {
                    note("fields-differ".into(), data);
                    if std::env::var("HP_LOG").is_err() {
                        panic!("block {i}: ours {got:?} fluke {w:?}");
                    }
                    return;
                }
            }
            (Err(_), Ok(_)) => {
                note("ours-err-fluke-ok".into(), data);
                if std::env::var("HP_LOG").is_err() {
                    panic!("block {i}: ours refused what fluke decodes");
                }
                return;
            }
            (Ok(_), Err(e)) => {
                note(format!("ours-ok-fluke-err:{e:?}"), data);
                return;
            }
            (Err(_), Err(_)) => return,
        }
        if let Some(late) = late.as_mut() {
            let mut some: Fields = Vec::new();
            if late
                .decode_seen(block, |n, v| some.push((n.to_vec(), v.to_vec())), |_| {})
                .is_err()
            {
                // The late decoder may refuse only what it cannot know.
                note("late-refused".into(), data);
                return;
            }
            let mut it = got.iter();
            for f in &some {
                if !it.any(|g| g == f) {
                    note("late-not-subsequence".into(), data);
                    if std::env::var("HP_LOG").is_err() {
                        panic!("block {i}: late {f:?} not in {got:?}");
                    }
                    return;
                }
            }
        }
    }
});
