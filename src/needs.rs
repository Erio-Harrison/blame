//! What the kernel side needs of the running kernel. Each need is put to
//! the kernel itself, with a helper lookup or a few instructions loaded as
//! a program, when the programs did not load: the answer says what is
//! missing.

use std::{io, ptr};

use libbpf_sys::bpf_insn;

/// The kernel's own errno for "not supported".
pub const ENOTSUPP: i32 = 524;

/// A need, in the words shown when the kernel lacks it, and the question
/// put to the kernel: whether it has it, or `None` when it would not say.
struct Need {
    lacking: &'static str,
    present: fn() -> Option<bool>,
}

const NEEDS: [Need; 2] = [
    Need {
        lacking: "it has no `bpf_loop` helper, which the request parsers run in",
        present: has_loop_helper,
    },
    Need {
        lacking: "its eBPF compiler for this machine lacks the atomic operations the programs use",
        present: compiles_atomic_operations,
    },
];

/// The first need the kernel says it lacks, if any.
pub fn lacking() -> Option<&'static str> {
    NEEDS
        .iter()
        .find(|need| (need.present)() == Some(false))
        .map(|need| need.lacking)
}

fn has_loop_helper() -> Option<bool> {
    // SAFETY: no options are passed; libbpf loads and closes its own program.
    let answer = unsafe {
        libbpf_sys::libbpf_probe_bpf_helper(
            libbpf_sys::BPF_PROG_TYPE_KPROBE,
            libbpf_sys::BPF_FUNC_loop,
            ptr::null(),
        )
    };
    match answer {
        1 => Some(true),
        0 => Some(false),
        _ => None,
    }
}

fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
    bpf_insn {
        code,
        _bitfield_align_1: [],
        _bitfield_1: bpf_insn::new_bitfield_1(dst, src),
        off,
        imm,
    }
}

/// A program that calls a function of its own, which does an atomic
/// fetch-and-or on its stack: as the programs do, in the smallest form.
fn compiles_atomic_operations() -> Option<bool> {
    const CALL: u8 = 0x85;
    const EXIT: u8 = 0x95;
    const MOV_IMM: u8 = 0xb7;
    const STORE_IMM_DW: u8 = 0x7a;
    const ATOMIC_DW: u8 = 0xdb;
    const OWN_FUNCTION: u8 = 1;
    const FETCH_OR: i32 = 0x41;
    const STACK: u8 = 10;
    let program = [
        insn(CALL, 0, OWN_FUNCTION, 0, 1),
        insn(EXIT, 0, 0, 0, 0),
        insn(STORE_IMM_DW, STACK, 0, -8, 0),
        insn(MOV_IMM, 1, 0, 0, 1),
        insn(ATOMIC_DW, STACK, 1, -8, FETCH_OR),
        insn(MOV_IMM, 0, 0, 0, 0),
        insn(EXIT, 0, 0, 0, 0),
    ];
    // SAFETY: the instructions and the license outlive the call; no name
    // and no options are passed.
    let fd = unsafe {
        libbpf_sys::bpf_prog_load(
            libbpf_sys::BPF_PROG_TYPE_SOCKET_FILTER,
            ptr::null(),
            c"GPL".as_ptr(),
            program.as_ptr(),
            program.len() as libbpf_sys::size_t,
            ptr::null_mut(),
        )
    };
    if fd >= 0 {
        // SAFETY: a descriptor the call just returned, owned by no one else.
        unsafe { libc::close(fd) };
        return Some(true);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(ENOTSUPP) => Some(false),
        _ => None,
    }
}
