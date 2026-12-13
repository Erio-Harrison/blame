//! OpenMP teams, user side: where a process's GNU OpenMP runtime (libgomp)
//! opens parallel regions, and where in a file an address of the process is.
//! The kernel side is `bpf/runtime/omp.h`.
//!
//! libgomp is a shared library of its own, often one a package brings along
//! (PyTorch's wheels do), so it is looked for in the process's mappings, not
//! in its executable. The functions that open a region are exported: they
//! are there in a stripped library too.

use std::path::Path;

use super::elf::Elf;

/// One line of `/proc/<pid>/maps` that maps a file.
pub(crate) struct Mapping<'a> {
    start: u64,
    end: u64,
    /// Where in the file `start` is.
    offset: u64,
    pub(crate) path: &'a str,
    /// The file is no longer under that name: deleted, or another put in its place.
    pub(crate) deleted: bool,
}

impl Mapping<'_> {
    /// The mapped file itself, whatever became of its name: the kernel's
    /// link to it, which only root may follow.
    pub(crate) fn map_file(&self, proc: &Path, pid: u32) -> String {
        format!(
            "{}/{pid}/map_files/{:x}-{:x}",
            proc.display(),
            self.start,
            self.end
        )
    }
}

pub(crate) fn mappings(maps: &str) -> impl Iterator<Item = Mapping<'_>> {
    maps.lines().filter_map(|line| {
        let mut fields = line.splitn(6, ' ');
        let (start, end) = fields.next()?.split_once('-')?;
        let _perms = fields.next()?;
        let offset = fields.next()?;
        let _dev = fields.next()?;
        let _inode = fields.next()?;
        let path = fields.next()?.trim_start();
        path.starts_with('/').then_some(Mapping {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            offset: u64::from_str_radix(offset, 16).ok()?,
            path: path.strip_suffix(" (deleted)").unwrap_or(path),
            deleted: path.ends_with(" (deleted)"),
        })
    })
}

/// The file a path of a process's mappings names, reached through the
/// process's root: it may live in another mount namespace.
pub fn file_of(proc: &Path, pid: u32, path: &str) -> String {
    format!("{}/{pid}/root{path}", proc.display())
}

fn is_libgomp(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|name| name.starts_with("libgomp") && name.contains(".so"))
}

/// Whether a function libgomp exports opens a parallel region and returns
/// when the region is over, taking the region's function and what it shares
/// as its first two arguments: `GOMP_parallel` and the forms that open a
/// region with a loop, sections or reductions in it. Not the older
/// `GOMP_parallel_start` family, which returns at once and leaves the
/// region open until `GOMP_parallel_end`.
fn opens_a_region(name: &[u8]) -> bool {
    name.starts_with(b"GOMP_parallel") && !name.ends_with(b"_start") && name != b"GOMP_parallel_end"
}

/// A libgomp of a process: the path it is mapped from, the file to read
/// and probe it by, and where in that file the functions that open regions
/// are.
#[derive(Debug, PartialEq, Eq)]
pub struct Libgomp {
    pub path: String,
    pub file: String,
    pub entries: Vec<u64>,
}

/// The file a mapping is of, to read and to probe: by its path through the
/// process's root, unless the path no longer names it (the library was
/// replaced under a running server: a package upgrade). Then the path is
/// another file or none, and probes on it are not in the process: the
/// mapping itself is followed.
pub(crate) fn mapped_file(proc: &Path, pid: u32, mapping: &Mapping<'_>) -> String {
    if mapping.deleted {
        mapping.map_file(proc, pid)
    } else {
        file_of(proc, pid, mapping.path)
    }
}

/// Every libgomp in `maps` that can be read, once each, in the order they
/// are mapped. A process can have more than one (PyTorch's wheel brings its
/// own, next to the system's that another extension uses), and each opens
/// the regions of the code linked to it: with probes on the first alone,
/// the regions of another had no helpers, and nothing said so.
fn libgomps_in(
    maps: &str,
    file_of: impl Fn(&Mapping<'_>) -> String,
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Vec<Libgomp> {
    let mut seen = Vec::new();
    let mut found = Vec::new();
    for mapping in mappings(maps).filter(|m| is_libgomp(m.path)) {
        if seen.contains(&(mapping.path, mapping.deleted)) {
            continue;
        }
        seen.push((mapping.path, mapping.deleted));
        let file = file_of(&mapping);
        let Some(image) = read(&file) else { continue };
        let Some(elf) = Elf::parse(&image) else {
            continue;
        };
        let entries: Vec<u64> = elf
            .exported_functions_where(opens_a_region)
            .into_iter()
            .filter_map(|addr| elf.file_offset(addr))
            .collect();
        if !entries.is_empty() {
            found.push(Libgomp {
                path: mapping.path.to_owned(),
                file,
                entries,
            });
        }
    }
    found
}

/// The libgomps `pid` has loaded.
pub fn libgomps(proc: &Path, pid: u32) -> Vec<Libgomp> {
    let Ok(maps) = std::fs::read_to_string(proc.join(pid.to_string()).join("maps")) else {
        return Vec::new();
    };
    libgomps_in(
        &maps,
        |mapping| mapped_file(proc, pid, mapping),
        |file| std::fs::read(file).ok(),
    )
}

/// Where the code at an address of a process is.
#[derive(Debug, PartialEq, Eq)]
pub struct Located {
    /// The path it is mapped from.
    pub path: String,
    /// The file to probe it by.
    pub file: String,
    pub offset: u64,
}

fn locate_in(maps: &str, addr: u64, file_of: impl Fn(&Mapping<'_>) -> String) -> Option<Located> {
    mappings(maps)
        .find(|m| addr >= m.start && addr < m.end)
        .map(|m| Located {
            path: m.path.to_owned(),
            file: file_of(&m),
            offset: addr - m.start + m.offset,
        })
}

/// The file and the offset in it of the code at `addr` in `pid`: what a
/// probe on a function known only by its address is attached by.
pub fn locate(proc: &Path, pid: u32, addr: u64) -> Option<Located> {
    let maps = std::fs::read_to_string(proc.join(pid.to_string()).join("maps")).ok()?;
    locate_in(&maps, addr, |mapping| mapped_file(proc, pid, mapping))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Where the distributions put it.
    const SYSTEM_LIBGOMP: [&str; 3] = [
        "/usr/lib/aarch64-linux-gnu/libgomp.so.1",
        "/usr/lib/x86_64-linux-gnu/libgomp.so.1",
        "/usr/lib64/libgomp.so.1",
    ];

    const MAPS: &str = "\
aaaac0a40000-aaaac0d1f000 r-xp 00000000 fd:01 1234                       /usr/bin/python3.12
ffff8c000000-ffff8c021000 rw-p 00000000 00:00 0 
ffff9a2e0000-ffff9a330000 r-xp 00010000 fd:01 5678                       /opt/venv/lib/python3.12/site-packages/torch/lib/libgomp.so.1
ffff9a400000-ffff9a500000 r-xp 00200000 fd:01 9999                       /opt/venv/lib/libtorch_cpu.so (deleted)
ffffd5a00000-ffffd5a21000 rw-p 00000000 00:00 0                          [stack]
";

    #[test]
    fn an_address_is_found_in_the_file_it_is_mapped_from() {
        let file = |m: &Mapping<'_>| mapped_file(Path::new("/proc"), 9, m);
        // A file that is no longer under its name: by its mapping.
        assert_eq!(
            locate_in(MAPS, 0xffff_9a40_1234, file),
            Some(Located {
                path: "/opt/venv/lib/libtorch_cpu.so".to_owned(),
                file: "/proc/9/map_files/ffff9a400000-ffff9a500000".to_owned(),
                offset: 0x20_1234,
            })
        );
        assert_eq!(
            locate_in(MAPS, 0xaaaa_c0a4_0010, file),
            Some(Located {
                path: "/usr/bin/python3.12".to_owned(),
                file: "/proc/9/root/usr/bin/python3.12".to_owned(),
                offset: 0x10,
            })
        );
        // Memory that maps no file: the heap, the stack.
        assert_eq!(locate_in(MAPS, 0xffff_8c00_0100, file), None);
        assert_eq!(locate_in(MAPS, 0xffff_d5a0_0100, file), None);
        assert_eq!(locate_in(MAPS, 0x1000, file), None);
    }

    #[test]
    fn libgomp_is_told_by_its_file_name() {
        assert!(is_libgomp("/usr/lib/aarch64-linux-gnu/libgomp.so.1"));
        assert!(is_libgomp("/x/torch.libs/libgomp-a34b3233.so.1.0.0"));
        assert!(!is_libgomp("/usr/lib/libomp.so.5"));
        assert!(!is_libgomp("/usr/lib/libgomp-plugin-nvptx.txt"));
        assert!(!is_libgomp("/opt/libgomp.so.1/python3"));
    }

    #[test]
    fn only_the_functions_that_return_when_the_region_is_over_are_taken() {
        for name in [
            &b"GOMP_parallel"[..],
            b"GOMP_parallel_loop_dynamic",
            b"GOMP_parallel_loop_nonmonotonic_guided",
            b"GOMP_parallel_sections",
            b"GOMP_parallel_reductions",
        ] {
            assert!(opens_a_region(name), "{}", String::from_utf8_lossy(name));
        }
        for name in [
            &b"GOMP_parallel_start"[..],
            b"GOMP_parallel_end",
            b"GOMP_parallel_loop_dynamic_start",
            b"GOMP_parallel_sections_start",
            b"GOMP_barrier",
            b"omp_get_thread_num",
        ] {
            assert!(!opens_a_region(name), "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn a_process_without_libgomp_has_none() {
        let maps = "aaaac0a40000-aaaac0d1f000 r-xp 00000000 fd:01 1234 /usr/bin/python3.12\n";
        let by_path = |m: &Mapping<'_>| m.path.to_owned();
        assert_eq!(
            libgomps_in(maps, by_path, |_| panic!("nothing to read")),
            Vec::new()
        );
        // The library is there but cannot be read, or is not what it is named.
        assert_eq!(libgomps_in(MAPS, by_path, |_| None), Vec::new());
        assert_eq!(
            libgomps_in(MAPS, by_path, |_| Some(b"not ELF".to_vec())),
            Vec::new()
        );
    }

    #[test]
    fn every_libgomp_of_a_process_is_found_and_a_replaced_one_by_its_mapping() {
        let Some(real) = SYSTEM_LIBGOMP
            .into_iter()
            .find(|path| Path::new(path).exists())
        else {
            return;
        };
        // The system's, mapped twice (text and data), a wheel's own copy, and
        // one whose file was replaced since it was loaded.
        let maps = "\
ffff9a2e0000-ffff9a330000 r-xp 00000000 fd:01 5678    /usr/lib/libgomp.so.1
ffff9a330000-ffff9a340000 rw-p 00050000 fd:01 5678    /usr/lib/libgomp.so.1
ffff9b000000-ffff9b050000 r-xp 00000000 fd:01 5679    /venv/torch.libs/libgomp-a34b3233.so.1.0.0
ffff9c000000-ffff9c050000 r-xp 00000000 fd:01 5680    /old/libgomp.so.1 (deleted)
";
        let found = libgomps_in(
            maps,
            |m| mapped_file(Path::new("/proc"), 9, m),
            |_| std::fs::read(real).ok(),
        );
        let files: Vec<&str> = found.iter().map(|lib| lib.file.as_str()).collect();
        assert_eq!(
            files,
            [
                "/proc/9/root/usr/lib/libgomp.so.1",
                "/proc/9/root/venv/torch.libs/libgomp-a34b3233.so.1.0.0",
                "/proc/9/map_files/ffff9c000000-ffff9c050000",
            ]
        );
    }

    #[test]
    fn this_machines_libgomp_has_the_entries() {
        // Skipped where there is none.
        let Some(path) = SYSTEM_LIBGOMP
            .into_iter()
            .find(|path| Path::new(path).exists())
        else {
            return;
        };
        let maps = format!("ffff9a2e0000-ffff9a330000 r-xp 00000000 fd:01 5678    {path}\n");
        let found = libgomps_in(
            &maps,
            |m| m.path.to_owned(),
            |path| std::fs::read(path).ok(),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, path);
        // GOMP_parallel and a handful of loop forms at least.
        assert!(found[0].entries.len() >= 5, "{:?}", found[0].entries);
    }
}
