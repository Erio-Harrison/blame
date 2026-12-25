//! arm64: every instruction is one 4-byte word, so a piece of code is read
//! word by word and a word is what it looks like.

use super::Call;

/// `ret` (to the address in x30).
pub(super) const RET: u32 = 0xd65f_03c0;
/// `bl`, under its mask: the rest is the distance in words.
const BL: (u32, u32) = (0xfc00_0000, 0x9400_0000);

fn words(code: &[u8]) -> impl Iterator<Item = (usize, u32)> + '_ {
    code.as_chunks::<4>()
        .0
        .iter()
        .enumerate()
        .map(|(i, w)| (4 * i, u32::from_le_bytes(*w)))
}

pub(super) fn returns_in(code: &[u8]) -> Vec<usize> {
    words(code)
        .filter(|(_, word)| *word == RET)
        .map(|(at, _)| at)
        .collect()
}

pub(super) fn calls_in(code: &[u8]) -> Vec<Call> {
    words(code)
        .filter(|(_, word)| word & BL.0 == BL.1)
        .map(|(at, word)| {
            let distance = (((word & 0x03ff_ffff) << 6) as i32 >> 6) as i64 * 4;
            Call {
                returns_to: at + 4,
                target: at as i64 + distance,
            }
        })
        .collect()
}

/// Nearly every Go function starts with a load and a compare, then `b.ls`
/// to grow the stack; none of those change what a probe reads: they write
/// only R16, R17 and the flags, while the arguments (R0..R15), g (R28), SP
/// and LR are as at the entry. Two forms are taken, 99.7% of the functions
/// with a check in a Go 1.27 binary; the one of big frames writes R27 as
/// well and is left at the entry.
pub(super) fn past_go_stack_check(code: &[u8]) -> usize {
    /// `ldr x16, [x28, #16]`: the stack guard of g.
    const LOAD_GUARD: u32 = 0xf940_0b90;
    /// `cmp sp, x16`.
    const CMP_SP: u32 = 0xeb30_63ff;
    /// `cmp x17, x16`.
    const CMP_X17: u32 = 0xeb10_023f;
    /// `sub x17, sp, #imm` (either shift), under its mask.
    const SUB_X17_SP: (u32, u32) = (0xff80_03ff, 0xd100_03f1);
    /// `b.ls`, under its mask.
    const B_LS: (u32, u32) = (0xff00_001f, 0x5400_0009);

    let w: Vec<u32> = words(code).take(4).map(|(_, word)| word).collect();
    let b_ls = |word: u32| word & B_LS.0 == B_LS.1;
    if w.len() < 4 || w[0] != LOAD_GUARD {
        return 0;
    }
    if w[1] == CMP_SP && b_ls(w[2]) {
        return 8;
    }
    if w[1] & SUB_X17_SP.0 == SUB_X17_SP.1 && w[2] == CMP_X17 && b_ls(w[3]) {
        return 12;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn returns_are_the_ret_words() {
        // nop, ret, a word with ret's bytes shifted, ret.
        let c = code(&[0xd503_201f, RET, 0x5f03_c0d6, RET]);
        assert_eq!(returns_in(&c), [4, 12]);
        // A tail that is no whole word is not looked at.
        assert_eq!(returns_in(&c[..10]), [4]);
    }

    #[test]
    fn calls_are_found_with_where_they_go() {
        // bl +8 ; nop ; bl -4
        let c = code(&[0x9400_0002, 0xd503_201f, 0x97ff_ffff]);
        assert_eq!(
            calls_in(&c),
            [
                Call {
                    returns_to: 4,
                    target: 8
                },
                Call {
                    returns_to: 12,
                    target: 4
                },
            ]
        );
    }

    #[test]
    fn the_stack_check_ends_at_its_branch() {
        let small = code(&[0xf940_0b90, 0xeb30_63ff, 0x5400_0109, 0xd503_201f]);
        assert_eq!(past_go_stack_check(&small), 8);
        let medium = code(&[0xf940_0b90, 0xd102_03f1, 0xeb10_023f, 0x5400_0109]);
        assert_eq!(past_go_stack_check(&medium), 12);
        let none = code(&[0xd503_201f; 4]);
        assert_eq!(past_go_stack_check(&none), 0);
        assert_eq!(past_go_stack_check(&small[..12]), 0);
    }
}
