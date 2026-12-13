//! x86-64: instructions have no fixed length, and the bytes of one can be
//! found inside another.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};

use super::Call;

/// Decoded one instruction after the other from the first, which is how
/// the processor would take them if it ran straight through: right for a
/// function with nothing but instructions in it, as those a Go compiler
/// makes are (their jump tables are data elsewhere; the bytes that pad the
/// end are `int3`, an instruction too). A byte that looks like a return
/// inside another instruction is so not taken for one. Bytes that are no
/// instruction, or one cut by the end, mean it was not such a function:
/// nothing is said then.
pub(super) fn returns_in(code: &[u8]) -> Result<Vec<usize>, String> {
    let mut decoder = Decoder::new(64, code, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut returns = Vec::new();
    while decoder.can_decode() {
        let at = decoder.position();
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            return Err(format!(
                "its code is not understood at {at:#x} of a function"
            ));
        }
        if instruction.mnemonic() == Mnemonic::Ret {
            returns.push(at);
        }
    }
    Ok(returns)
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
    fn returns_are_the_ret_instructions_only() {
        let code = [
            0x49, 0x3b, 0x66, 0x10, // cmp rsp, [r14+0x10]
            0x76, 0x0e, // jbe +14
            0xb8, 0xc3, 0x00, 0x00, 0x00, // mov eax, 0xc3: the byte, not a return
            0x48, 0x8d, 0x05, 0xc3, 0xc3, 0xc3, 0xc3, // lea rax, [rip-0x3c3c3c3d]
            0xc3, // ret
            0xcc, // int3 (padding)
            0xe8, 0x00, 0x00, 0x00, 0x00, // call +0
            0xeb, 0xe4, // jmp back
            0xc3, // ret
        ];
        assert_eq!(returns_in(&code), Ok(vec![18, 27]));
    }

    #[test]
    fn code_that_is_not_instructions_has_no_returns_told() {
        // An instruction cut by the end.
        assert!(returns_in(&[0xc3, 0x48, 0x8d]).is_err());
        // No instruction in 64-bit code.
        assert!(returns_in(&[0x06, 0xc3]).is_err());
    }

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
