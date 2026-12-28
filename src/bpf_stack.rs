//! The kernel's verifier lets the frames of one chain of calls in an eBPF
//! program take 512 bytes of stack in all: the program runs on the kernel
//! stack of whatever thread it interrupts. A program over that is refused,
//! and with it the whole object. How large a frame is, is up to clang, and
//! differs by version and target, so a chain near the limit fails on some
//! machines only. This checks the object the binary carries, as the
//! verifier would, with room to spare.
//!
//! A frame's depth is the deepest the function's instructions reach below
//! the frame pointer (r10), directly or through a pointer made from it, as
//! the verifier counts it. The verifier rounds each frame up to 32 bytes
//! (an empty one too) and adds the frames of every chain of calls from a
//! program: to functions, and to the callbacks a program hands to helpers
//! such as bpf_loop, which kernels from 6.5 on count as called from there.

use std::collections::HashMap;

/// The verifier's limit (MAX_BPF_STACK) and its frames' rounding.
const LIMIT: u64 = 512;
const ROUND: u64 = 32;
/// The verifier's limit on the frames of a chain (MAX_CALL_FRAMES).
const MAX_FRAMES: usize = 8;
/// Room left under the limit: one rounding step. A frame that grows by a
/// byte can cost a step, and clang's frames differ by about that much
/// between versions.
const HEADROOM: u64 = ROUND;

const SHF_EXECINSTR: u64 = 0x4;
const SHT_SYMTAB: u32 = 2;
const SHT_REL: u32 = 9;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;
const FP: usize = 10;

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn name_at(b: &[u8], at: usize) -> String {
    let end = b[at..].iter().position(|&c| c == 0).unwrap();
    String::from_utf8_lossy(&b[at..at + end]).into_owned()
}

struct Section {
    name: String,
    kind: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: usize,
    info: usize,
}

struct Symbol {
    name: String,
    kind: u8,
    section: usize,
    value: u64,
    size: u64,
}

/// A function of the object: where it is and what it calls.
struct Function {
    name: String,
    /// The deepest its instructions reach below the frame pointer (bytes).
    depth: u64,
    /// The functions it calls or hands over as callbacks (by index).
    calls: Vec<usize>,
}

struct Object {
    functions: Vec<Function>,
    /// The functions that are programs (in sections of their own).
    programs: Vec<usize>,
}

/// The deepest `func` reaches below r10, from its instructions alone.
fn frame_depth(code: &[u8]) -> u64 {
    // What each register holds as an offset from r10, where known.
    let mut fp: [Option<i64>; 11] = [None; 11];
    // Stack addresses spilled to the stack, by where.
    let mut spilled: HashMap<i64, i64> = HashMap::new();
    let mut depth: i64 = 0;
    let mut at = 0;
    while at + 8 <= code.len() {
        fp[FP] = Some(0);
        let op = code[at];
        let dst = (code[at + 1] & 0xf) as usize;
        let src = (code[at + 1] >> 4) as usize;
        let off = i64::from(u16_at(code, at + 2) as i16);
        let imm = i64::from(u32_at(code, at + 4) as i32);
        at += 8;
        if dst > FP || src > FP {
            continue;
        }
        let mut reach = |base: Option<i64>, by: i64| {
            if let Some(base) = base {
                depth = depth.max(-(base + by));
            }
        };
        match op & 0x07 {
            // ld_imm64 takes two slots; the other loads set r0.
            0x00 => {
                if op == 0x18 {
                    at += 8;
                    fp[dst] = None;
                } else {
                    fp[0] = None;
                }
            }
            // ldx: dst = *(src + off)
            0x01 => {
                reach(fp[src], off);
                fp[dst] = match fp[src] {
                    Some(base) if op == 0x79 => spilled.get(&(base + off)).copied(),
                    _ => None,
                };
            }
            // st: *(dst + off) = imm
            0x02 => reach(fp[dst], off),
            // stx: *(dst + off) = src, or an atomic operation on it
            0x03 => {
                reach(fp[dst], off);
                if let Some(base) = fp[dst] {
                    match fp[src] {
                        Some(v) if op == 0x7b => spilled.insert(base + off, v),
                        _ => spilled.remove(&(base + off)),
                    };
                }
                if op & 0xe0 == 0xc0 {
                    fp[src] = None;
                    fp[0] = None;
                }
            }
            // alu64
            0x07 => {
                let by_reg = op & 0x08 != 0;
                fp[dst] = match (op & 0xf0, by_reg) {
                    // mov (not the sign-extending kinds)
                    (0xb0, true) if off == 0 => fp[src],
                    (0x00, false) => fp[dst].map(|v| v + imm),
                    (0x10, false) => fp[dst].map(|v| v - imm),
                    _ => None,
                };
                reach(fp[dst], 0);
            }
            // jmp, jmp32: a call leaves r0-r5 to the callee.
            0x05 | 0x06 => {
                if op == 0x85 {
                    fp[..6].fill(None);
                }
            }
            // alu (32-bit)
            _ => fp[dst] = None,
        }
    }
    depth.max(0) as u64
}

fn parse(elf: &[u8]) -> Object {
    assert_eq!(&elf[..4], b"\x7fELF", "not an ELF object");
    assert_eq!(u16_at(elf, 18), 247, "not an eBPF object");
    let shoff = u64_at(elf, 0x28) as usize;
    let shentsize = u16_at(elf, 0x3a) as usize;
    let shnum = u16_at(elf, 0x3c) as usize;
    let shstrndx = u16_at(elf, 0x3e) as usize;
    let header = |i: usize| shoff + i * shentsize;
    let names = u64_at(elf, header(shstrndx) + 24) as usize;
    let sections: Vec<Section> = (0..shnum)
        .map(|i| {
            let h = header(i);
            Section {
                name: name_at(elf, names + u32_at(elf, h) as usize),
                kind: u32_at(elf, h + 4),
                flags: u64_at(elf, h + 8),
                offset: u64_at(elf, h + 24) as usize,
                size: u64_at(elf, h + 32) as usize,
                link: u32_at(elf, h + 40) as usize,
                info: u32_at(elf, h + 44) as usize,
            }
        })
        .collect();
    let symtab = sections
        .iter()
        .find(|s| s.kind == SHT_SYMTAB)
        .expect("no symbol table");
    let strings = sections[symtab.link].offset;
    let symbols: Vec<Symbol> = (0..symtab.size / 24)
        .map(|i| {
            let e = symtab.offset + i * 24;
            Symbol {
                name: name_at(elf, strings + u32_at(elf, e) as usize),
                kind: elf[e + 4] & 0xf,
                section: u16_at(elf, e + 6) as usize,
                value: u64_at(elf, e + 8),
                size: u64_at(elf, e + 16),
            }
        })
        .collect();
    let code = |s: usize| {
        sections
            .get(s)
            .is_some_and(|s| s.flags & SHF_EXECINSTR != 0)
    };

    // The functions, each by its section and start.
    let mut functions = Vec::new();
    let mut spans = Vec::new();
    let mut programs = Vec::new();
    for sym in symbols
        .iter()
        .filter(|s| s.kind == STT_FUNC && code(s.section))
    {
        let section = &sections[sym.section];
        let start = section.offset + sym.value as usize;
        if section.name != ".text" {
            programs.push(functions.len());
        }
        spans.push((sym.section, sym.value, sym.value + sym.size));
        functions.push(Function {
            name: sym.name.clone(),
            depth: frame_depth(&elf[start..start + sym.size as usize]),
            calls: Vec::new(),
        });
    }
    let function_at = |section: usize, at: u64| {
        spans
            .iter()
            .position(|&(s, start, _)| s == section && start == at)
            .unwrap_or_else(|| panic!("no function starts at {at:#x} of section {section}"))
    };
    let caller_of = |section: usize, at: u64| {
        spans
            .iter()
            .position(|&(s, start, end)| s == section && (start..end).contains(&at))
    };

    // The relocations of each section of code, by the instruction they are at.
    let mut relocs: HashMap<(usize, u64), &Symbol> = HashMap::new();
    for rel in sections
        .iter()
        .filter(|s| s.kind == SHT_REL && code(s.info))
    {
        for i in 0..rel.size / 16 {
            let e = rel.offset + i * 16;
            let sym = (u64_at(elf, e + 8) >> 32) as usize;
            relocs.insert((rel.info, u64_at(elf, e)), &symbols[sym]);
        }
    }

    // What each function calls: `call` to a function (src 1), and a function's
    // address loaded (ld_imm64 relocated to code), which is a callback.
    for (index, section) in sections.iter().enumerate().filter(|(i, _)| code(*i)) {
        let bytes = &elf[section.offset..section.offset + section.size];
        let mut at = 0;
        while at + 8 <= bytes.len() {
            let op = bytes[at];
            let src = bytes[at + 1] >> 4;
            let imm = i64::from(u32_at(bytes, at + 4) as i32);
            let here = at as u64;
            at += if op == 0x18 { 16 } else { 8 };
            let target = match (op, relocs.get(&(index, here))) {
                (0x85, Some(sym)) if src == 1 => {
                    let base = if sym.kind == STT_SECTION {
                        0
                    } else {
                        sym.value
                    };
                    Some((sym.section, (base as i64 + (imm + 1) * 8) as u64))
                }
                (0x85, None) if src == 1 => Some((index, (here as i64 + (imm + 1) * 8) as u64)),
                (0x18, Some(sym)) if code(sym.section) => {
                    let base = if sym.kind == STT_SECTION {
                        0
                    } else {
                        sym.value
                    };
                    Some((sym.section, (base as i64 + imm) as u64))
                }
                _ => None,
            };
            if let (Some((s, to)), Some(from)) = (target, caller_of(index, here)) {
                let callee = function_at(s, to);
                if !functions[from].calls.contains(&callee) {
                    functions[from].calls.push(callee);
                }
            }
        }
    }
    Object {
        functions,
        programs,
    }
}

fn rounded(depth: u64) -> u64 {
    depth.max(1).div_ceil(ROUND) * ROUND
}

/// The deepest chain from function `f`: its stack, as the verifier adds it,
/// and the functions on it.
fn deepest(object: &Object, f: usize, seen: &mut Vec<usize>) -> (u64, Vec<usize>) {
    assert!(
        !seen.contains(&f),
        "{} calls itself",
        object.functions[f].name
    );
    seen.push(f);
    let (below, mut chain) = object.functions[f]
        .calls
        .iter()
        .map(|&callee| deepest(object, callee, seen))
        .max_by_key(|(depth, chain)| (*depth, chain.len()))
        .unwrap_or_default();
    seen.pop();
    chain.insert(0, f);
    (rounded(object.functions[f].depth) + below, chain)
}

/// A program, the stack of its deepest chain of calls, and the functions on
/// that chain with their frames' depths.
type Chain = (String, u64, Vec<(String, u64)>);

/// For each program: its deepest chain of calls.
fn chains(elf: &[u8]) -> Vec<Chain> {
    let object = parse(elf);
    object
        .programs
        .iter()
        .map(|&p| {
            let (depth, chain) = deepest(&object, p, &mut Vec::new());
            let chain = chain
                .iter()
                .map(|&f| (object.functions[f].name.clone(), object.functions[f].depth))
                .collect();
            (object.functions[p].name.clone(), depth, chain)
        })
        .collect()
}

fn render(chain: &[(String, u64)]) -> String {
    chain
        .iter()
        .map(|(name, depth)| format!("{name}({depth})"))
        .collect::<Vec<_>>()
        .join(" -> ")
}

#[test]
fn every_chain_of_calls_has_room_left_on_the_stack() {
    let chains = chains(crate::bpf::object());
    assert!(
        chains.len() > 100,
        "{} programs found in the object",
        chains.len()
    );
    let over: Vec<String> = chains
        .iter()
        .filter(|(_, depth, chain)| *depth > LIMIT - HEADROOM || chain.len() > MAX_FRAMES)
        .map(|(program, depth, chain)| {
            format!(
                "{program}: {depth} bytes, {} frames: {}",
                chain.len(),
                render(chain)
            )
        })
        .collect();
    assert!(
        over.is_empty(),
        "chains of calls over {} bytes ({LIMIT} the verifier allows, less {HEADROOM} to spare) \
         or {MAX_FRAMES} frames:\n{}",
        LIMIT - HEADROOM,
        over.join("\n")
    );
}

#[test]
fn a_frame_is_as_deep_as_the_slots_its_code_reaches() {
    let insn = |op: u8, dst: u8, src: u8, off: i16, imm: i32| {
        let mut b = vec![op, dst | (src << 4)];
        b.extend(off.to_le_bytes());
        b.extend(imm.to_le_bytes());
        b
    };
    // *(u64 *)(r10 - 16) = r1
    assert_eq!(frame_depth(&insn(0x7b, 10, 1, -16, 0)), 16);
    // r2 = r10; r2 += -40; *(u32 *)(r2 + 4) = 0; exit
    let code = [
        insn(0xbf, 2, 10, 0, 0),
        insn(0x07, 2, 0, 0, -40),
        insn(0x62, 2, 0, 4, 0),
        insn(0x95, 0, 0, 0, 0),
    ]
    .concat();
    assert_eq!(frame_depth(&code), 40);
    // A register that once held a stack address and then another value.
    let code = [
        insn(0xbf, 2, 10, 0, 0),
        insn(0xb7, 2, 0, 0, 0),
        insn(0x07, 2, 0, 0, -400),
    ]
    .concat();
    assert_eq!(frame_depth(&code), 0);
    assert_eq!(rounded(0), 32);
    assert_eq!(rounded(72), 96);
    assert_eq!(rounded(256), 256);
}

/// The chains, deepest first, for a look by hand (BPF_OBJ: another object):
/// `cargo test bpf_stack::print -- --ignored --nocapture`.
#[test]
#[ignore]
fn print() {
    let other = std::env::var("BPF_OBJ")
        .ok()
        .map(|p| std::fs::read(p).unwrap());
    let mut chains = chains(other.as_deref().unwrap_or(crate::bpf::object()));
    chains.sort_by_key(|(_, depth, _)| std::cmp::Reverse(*depth));
    for (program, depth, chain) in chains {
        println!("{depth:4} {program}: {}", render(&chain));
    }
}
