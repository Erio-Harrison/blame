//! Walking a stack without frame pointers (`--where`, x86-64): the rows the
//! kernel side walks by (`bpf/request/waits.h`), made from a binary's
//! `.eh_frame`.
//!
//! The compiler writes `.eh_frame` for unwinding (a Rust panic, a C++
//! exception): for every instruction of every function, where the frame of
//! its caller is (the canonical frame address, CFA: a register and an
//! offset; the return address is the word below it) and where the registers
//! the function saved are. It is in the binary whether or not it keeps frame
//! pointers or has debug information, and `strip` leaves it. Here it is
//! read into rows sorted by address, each good from its address to the
//! next's: how to get the CFA, and where the caller's `rbp` is, which a
//! later CFA may be an offset from.
//!
//! What a row cannot say is no rule at all, and a stack ends there: a CFA
//! that is not `rsp` or `rbp` plus a multiple of 8 below 128 KiB, or is
//! given by an expression (the linker's rows for the PLT are), a return
//! address that is not the word below the CFA.
//!
//! One table for each file, for however many processes run it, kept while
//! blame runs. A process says where its rows are and where the file's code
//! is mapped. Only the process's own binary: the walk ends where it leaves
//! it (a thread's first function is called from libc), so a stack through a
//! callback out of a shared library is cut there.

use std::{collections::HashMap, os::unix::fs::MetadataExt as _, path::Path};

use anyhow::{Context as _, Result};
use gimli::{
    BaseAddresses, CfaRule, CieOrFde, EhFrame, LittleEndian, RegisterRule, UnwindContext,
    UnwindSection as _, X86_64,
};
use libbpf_rs::{MapCore as _, MapFlags};

use crate::{bpf::Skel, runtime::elf::Elf};

/// Rows the kernel side has room for, of all binaries together (8 bytes
/// each). A row for some 40 bytes of code: 80 MB of it.
pub const ROWS_MAX: u32 = 1 << 21;

const NONE: u16 = 0;
const RSP: u16 = 1;
const RBP: u16 = 2;

/// How to find the caller's frame from an address on: `struct unwind_row`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    /// The address, less the table's first.
    pc: u32,
    /// `NONE`, `RSP` or `RBP` in the two high bits, the offset in words below.
    cfa: u16,
    /// Where the caller's `rbp` is from the CFA; 0: unchanged.
    rbp_off: i16,
}

impl Row {
    fn bytes(self) -> [u8; 8] {
        let mut out = [0; 8];
        out[..4].copy_from_slice(&self.pc.to_ne_bytes());
        out[4..6].copy_from_slice(&self.cfa.to_ne_bytes());
        out[6..].copy_from_slice(&self.rbp_off.to_ne_bytes());
        out
    }
}

/// The rows of a binary.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Table {
    /// The address in the file the rows count from, and how far they reach.
    origin: u64,
    span: u64,
    rows: Vec<Row>,
    /// Rows with no rule because theirs cannot be said.
    pub unsaid: usize,
}

/// One rule, as a row has it, or `None` if a row cannot say it.
fn rule(
    cfa: &CfaRule<usize>,
    rbp: RegisterRule<usize>,
    ra: RegisterRule<usize>,
) -> Option<(u16, i16)> {
    let CfaRule::RegisterAndOffset { register, offset } = cfa else {
        return None;
    };
    let kind = match *register {
        X86_64::RSP => RSP,
        X86_64::RBP => RBP,
        _ => return None,
    };
    if *offset < 0 || offset % 8 != 0 || offset / 8 >= 1 << 14 {
        return None;
    }
    if ra != RegisterRule::Offset(-8) {
        return None;
    }
    let rbp_off = match rbp {
        RegisterRule::Undefined | RegisterRule::SameValue => 0,
        RegisterRule::Offset(at) => i16::try_from(at).ok().filter(|at| *at != 0)?,
        _ => return None,
    };
    Some((kind << 14 | (offset / 8) as u16, rbp_off))
}

/// The table of `elf`, or `None` if it has no `.eh_frame` to make one from
/// (or one that cannot be read: a table with holes would cut stacks short
/// where the kernel's own walk might not).
pub fn table(elf: &Elf) -> Option<Table> {
    let section = elf.section(".eh_frame")?;
    let at = elf.section_addr(".eh_frame")?;
    let eh = EhFrame::new(section, LittleEndian);
    let mut bases = BaseAddresses::default().set_eh_frame(at);
    if let Some(text) = elf.section_addr(".text") {
        bases = bases.set_text(text);
    }
    if let Some(got) = elf.section_addr(".got") {
        bases = bases.set_got(got);
    }
    // By address: the rule from there on, `None` for no rule.
    let mut found: std::collections::BTreeMap<u64, Option<(u16, i16)>> = Default::default();
    let mut ends = Vec::new();
    let mut unsaid = 0;
    let mut ctx = UnwindContext::new();
    let mut entries = eh.entries(&bases);
    while let Some(entry) = entries.next().ok()? {
        let CieOrFde::Fde(partial) = entry else {
            continue;
        };
        let fde = partial.parse(EhFrame::cie_from_offset).ok()?;
        if fde.len() == 0 {
            continue;
        }
        ends.push(fde.end_address());
        let mut rows = fde.rows(&eh, &bases, &mut ctx).ok()?;
        while let Some(row) = rows.next_row().ok()? {
            let said = rule(
                row.cfa(),
                row.register(X86_64::RBP).unwrap_or(RegisterRule::Undefined),
                row.register(X86_64::RA).unwrap_or(RegisterRule::Undefined),
            );
            unsaid += usize::from(said.is_none());
            found.insert(row.start_address(), said);
        }
    }
    // Past a function with none right after it: no rule.
    for end in ends {
        found.entry(end).or_insert(None);
    }
    let origin = *found.keys().next()?;
    let span = found.keys().next_back()? - origin;
    if span >= u64::from(u32::MAX) {
        return None;
    }
    let mut rows: Vec<Row> = Vec::with_capacity(found.len());
    for (addr, said) in found {
        let (cfa, rbp_off) = said.unwrap_or((NONE << 14, 0));
        // The same as before it: one row says both.
        if rows
            .last()
            .is_some_and(|last| (last.cfa, last.rbp_off) == (cfa, rbp_off))
        {
            continue;
        }
        rows.push(Row {
            pc: (addr - origin) as u32,
            cfa,
            rbp_off,
        });
    }
    Some(Table {
        origin,
        span,
        rows,
        unsaid,
    })
}

/// Where a file's rows are in the kernel side's table.
#[derive(Clone, Copy)]
struct Placed {
    first: u32,
    n: u32,
    origin: u64,
    span: u64,
}

/// A file as it is now: device, number, size and when it was last changed.
type FileKey = (u64, u64, u64, i64);

/// The tables given to the kernel side.
#[derive(Default)]
pub struct Unwinds {
    used: u32,
    /// `None`: a file that has no table, or whose table did not fit.
    files: HashMap<FileKey, Option<Placed>>,
}

/// Where in the process the byte at `offset` of the file `ino` is mapped as code.
fn mapped_at(maps: &str, ino: u64, exe: &str, offset: u64) -> Option<u64> {
    maps.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let (range, perms, from, _dev, inode) = (
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next()?,
        );
        let path = fields.next().unwrap_or("");
        // As code: where a segment starts within a page, the one before it
        // maps that page of the file too, at another address.
        if !perms.contains('x') {
            return None;
        }
        // An overlay's files have another number in `maps` than `stat` says.
        if inode.parse::<u64>().ok() != Some(ino) && path != exe {
            return None;
        }
        let (lo, hi) = range.split_once('-')?;
        let (lo, hi) = (
            u64::from_str_radix(lo, 16).ok()?,
            u64::from_str_radix(hi, 16).ok()?,
        );
        let from = u64::from_str_radix(from, 16).ok()?;
        (from <= offset && offset - from < hi - lo).then(|| lo + (offset - from))
    })
}

impl Unwinds {
    /// Give the kernel side the rows to walk the stacks of process `pid`
    /// by: those of its binary, written if no process had it before.
    /// `Ok(false)`: its binary has none.
    pub fn give(&mut self, skel: &Skel, proc: &Path, pid: u32) -> Result<bool> {
        let dir = proc.join(pid.to_string());
        let exe = dir.join("exe");
        let meta = std::fs::metadata(&exe).context("its binary cannot be looked at")?;
        let key = (meta.dev(), meta.ino(), meta.size(), meta.mtime());
        let image = std::fs::read(&exe).context("its binary cannot be read")?;
        let elf = Elf::parse(&image).context("its binary is not ELF")?;
        let placed = match self.files.get(&key) {
            Some(placed) => *placed,
            None => {
                let placed = match table(&elf) {
                    Some(table) if !table.rows.is_empty() => Some(self.write(skel, &table)?),
                    _ => None,
                };
                self.files.insert(key, placed);
                placed
            }
        };
        let Some(placed) = placed else {
            return Ok(false);
        };
        let offset = elf
            .file_offset(placed.origin)
            .context("its code is not in the file")?;
        let maps = std::fs::read_to_string(dir.join("maps")).context("its mappings")?;
        let path = std::fs::read_link(&exe)
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lo = mapped_at(&maps, meta.ino(), &path, offset)
            .context("its binary's code is not mapped")?;
        let mut value = [0u8; 32];
        value[..8].copy_from_slice(&lo.to_ne_bytes());
        value[8..16].copy_from_slice(&(lo + placed.span).to_ne_bytes());
        value[16..24].copy_from_slice(&lo.to_ne_bytes());
        value[24..28].copy_from_slice(&placed.first.to_ne_bytes());
        value[28..].copy_from_slice(&placed.n.to_ne_bytes());
        skel.maps
            .UNWIND_PROCS
            .update(&pid.to_ne_bytes(), &value, MapFlags::ANY)
            .context("the table of processes with unwind rules is full")?;
        Ok(true)
    }

    fn write(&mut self, skel: &Skel, table: &Table) -> Result<Placed> {
        let n = table.rows.len() as u32;
        let room = skel
            .maps
            .UNWIND_ROWS
            .max_entries()
            .saturating_sub(self.used);
        anyhow::ensure!(
            n <= room,
            "its {n} unwind rules do not fit in the room left for them ({room})"
        );
        let first = self.used;
        for (i, row) in table.rows.iter().enumerate() {
            skel.maps
                .UNWIND_ROWS
                .update(
                    &(first + i as u32).to_ne_bytes(),
                    &row.bytes(),
                    MapFlags::ANY,
                )
                .context("writing unwind rules")?;
        }
        self.used += n;
        Ok(Placed {
            first,
            n,
            origin: table.origin,
            span: table.span,
        })
    }

    /// The process `pid` is gone.
    pub fn gone(&mut self, skel: &Skel, pid: u32) {
        let _ = skel.maps.UNWIND_PROCS.delete(&pid.to_ne_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_is_a_register_and_words_and_where_rbp_is() {
        let cfa = |register, offset| CfaRule::RegisterAndOffset { register, offset };
        let ra = RegisterRule::Offset(-8);
        assert_eq!(
            rule(&cfa(X86_64::RSP, 8), RegisterRule::Undefined, ra.clone()),
            Some((RSP << 14 | 1, 0))
        );
        assert_eq!(
            rule(&cfa(X86_64::RBP, 16), RegisterRule::Offset(-16), ra.clone()),
            Some((RBP << 14 | 2, -16))
        );
        // Not a register a row has, not whole words, too far, no return address there.
        assert_eq!(
            rule(&cfa(X86_64::R10, 0), RegisterRule::Undefined, ra.clone()),
            None
        );
        assert_eq!(
            rule(&cfa(X86_64::RSP, 12), RegisterRule::Undefined, ra.clone()),
            None
        );
        assert_eq!(
            rule(
                &cfa(X86_64::RSP, 8 << 14),
                RegisterRule::Undefined,
                ra.clone()
            ),
            None
        );
        assert_eq!(
            rule(
                &cfa(X86_64::RSP, 8),
                RegisterRule::Undefined,
                RegisterRule::Undefined
            ),
            None
        );
    }

    #[test]
    fn a_mapping_of_the_file_says_where_an_offset_is() {
        let maps = "\
55d0a0000000-55d0a003b000 r--p 00000000 08:30 77 /srv/app
55d0a003b000-55d0a00c8000 r-xp 0003a000 08:30 77 /srv/app
55d0a00c8000-55d0a00cf000 rw-p 000c6000 08:30 77 /srv/app
7f0000000000-7f0000100000 r-xp 0003a000 08:30 99 /lib/libc.so.6
";
        assert_eq!(mapped_at(maps, 77, "", 0x3ac90), Some(0x55d0_a003_bc90));
        assert_eq!(
            mapped_at(maps, 5, "/srv/app", 0x3ac90),
            Some(0x55d0_a003_bc90)
        );
        assert_eq!(mapped_at(maps, 5, "/srv/other", 0x3ac90), None);
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn this_test_binary_has_a_table() {
        let image = std::fs::read("/proc/self/exe").expect("read");
        let elf = Elf::parse(&image).expect("ELF");
        let table = table(&elf).expect("table");
        assert!(table.rows.len() > 1000);
        assert!(table.rows.windows(2).all(|pair| pair[0].pc < pair[1].pc));
        // Nearly all of it can be said: the PLT's rows and a few of libc's startup cannot.
        assert!(
            table.unsaid * 100 < table.rows.len(),
            "{} of {}",
            table.unsaid,
            table.rows.len()
        );
    }
}
