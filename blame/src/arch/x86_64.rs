//! x86-64: instructions have no fixed length, and the bytes of one can be
//! found inside another.

use super::Call;

/// Not decoded yet: no return is known.
pub(super) fn returns_in(_code: &[u8]) -> Result<Vec<usize>, String> {
    Err("where its functions return is not found on x86-64 yet".into())
}

/// `call rel32`, by its first byte alone.
pub(super) fn calls_in(code: &[u8]) -> Vec<Call> {
    let mut found = Vec::new();
    for at in 0..code.len().saturating_sub(4) {
        if code[at] != 0xe8 {
            continue;
        }
        let rel = i32::from_le_bytes([code[at + 1], code[at + 2], code[at + 3], code[at + 4]]);
        found.push(Call {
            returns_to: at + 5,
            target: at as i64 + 5 + rel as i64,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_are_found_with_where_they_go() {
        // nop ; call +3 ; nop ; call -10
        let c = [0x90, 0xe8, 3, 0, 0, 0, 0x90, 0xe8, 0xf6, 0xff, 0xff, 0xff];
        assert_eq!(
            calls_in(&c),
            [
                Call {
                    returns_to: 6,
                    target: 9
                },
                Call {
                    returns_to: 12,
                    target: 2
                },
            ]
        );
    }
}
