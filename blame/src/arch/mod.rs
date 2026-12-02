//! What depends on the processor a traced program was built for: how its
//! instructions are told apart, and where its thread-locals are. One file
//! per processor, each answering the same questions; the adapters ask them
//! here and know neither. The kernel side is `bpf/arch.h` (the registers).
//!
//! The questions are about machine code read from the program's file: which
//! of its instructions return, which call a given function, where a Go
//! function's stack check ends.

mod aarch64;
mod x86_64;

use crate::runtime::elf::{Elf, TlsSegment};

/// `e_machine` of an ELF file.
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// The processors whose programs are understood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arch {
    Aarch64,
    X86_64,
}

/// A call instruction with a fixed target, in a piece of code: where it
/// returns to and where it goes, both from the start of that piece (the
/// target may be outside it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Call {
    pub returns_to: usize,
    pub target: i64,
}

impl Arch {
    /// The processor `elf` was built for, if it is one of those known.
    pub fn of(elf: &Elf) -> Option<Arch> {
        match elf.machine {
            EM_AARCH64 => Some(Arch::Aarch64),
            EM_X86_64 => Some(Arch::X86_64),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Arch::Aarch64 => "arm64",
            Arch::X86_64 => "x86-64",
        }
    }

    /// Where the return instructions of `code` are, which is the whole of
    /// one function from its first instruction. `Err`: the code is not
    /// understood well enough to say, and why: a probe on a byte that is not
    /// the start of an instruction would break the program.
    pub fn returns_in(self, code: &[u8]) -> Result<Vec<usize>, String> {
        match self {
            Arch::Aarch64 => Ok(aarch64::returns_in(code)),
            Arch::X86_64 => x86_64::returns_in(code),
        }
    }

    /// The calls in `code` whose target is in the instruction. On x86-64
    /// the bytes are not decoded for this (`code` may be more than one
    /// function, with what is between them): a run of them that only looks
    /// like a call is listed too, so this is for uses that such a one does
    /// no harm to.
    pub fn calls_in(self, code: &[u8]) -> Vec<Call> {
        match self {
            Arch::Aarch64 => aarch64::calls_in(code),
            Arch::X86_64 => x86_64::calls_in(code),
        }
    }

    /// How far into a Go function, whose first instructions `code` are, the
    /// branch that ends its stack check is: the place to probe its entry,
    /// where nothing a probe reads has changed. 0: at its first instruction
    /// (no check this knows; always on x86-64).
    pub fn past_go_stack_check(self, code: &[u8]) -> usize {
        match self {
            Arch::Aarch64 => aarch64::past_go_stack_check(code),
            Arch::X86_64 => 0,
        }
    }

    /// Where a thread-local of the main executable is, relative to the
    /// thread pointer, given its offset in the TLS segment.
    pub fn tls_from_thread_pointer(self, tls: &TlsSegment, offset: u64) -> Option<i32> {
        let align = tls.align.max(1);
        let from_tp = match self {
            // The block follows the 16-byte thread control block, aligned.
            Arch::Aarch64 => (16u64.div_ceil(align) * align + offset) as i64,
            // The block ends at the thread pointer.
            Arch::X86_64 => offset as i64 - (tls.size.div_ceil(align) * align) as i64,
        };
        i32::try_from(from_tp).ok()
    }
}
