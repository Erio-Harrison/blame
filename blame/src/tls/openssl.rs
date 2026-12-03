//! TLS through OpenSSL's API, user side: where a process's libssl is, and
//! where in it the functions are whose calls hand over the plaintext of its
//! connections. The kernel side is `bpf/tls/openssl.h`.
//!
//! libssl is a shared library, so it is looked for in the process's
//! mappings. The functions are exported: they are there in a stripped
//! library too. OpenSSL 1.1 and 3 keep these names (3 adds `SSL_sendfile`, for
//! kernel TLS); so do libraries made to stand in for it under the same file name.

use std::path::Path;

use crate::runtime::{
    elf::Elf,
    omp::{Mapping, mappings},
};

/// A function of libssl the kernel side probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslFn {
    /// `SSL_set_fd`: which socket a session is on.
    SetFd,
    /// `SSL_free`: a session is gone, and where it was may be another's.
    Free,
    /// `SSL_read` and `SSL_write`: entry and return.
    Read,
    Write,
    /// `SSL_read_ex` and `SSL_write_ex` (1.1.1 and later): entry and return.
    ReadEx,
    WriteEx,
    /// `SSL_sendfile` (3.0 and later, kernel TLS): entry and return.
    Sendfile,
    /// `SSL_do_handshake` and `SSL_accept`: entry and return, for the socket
    /// calls made inside them.
    DoHandshake,
    Accept,
}

impl SslFn {
    const ALL: [Self; 9] = [
        Self::SetFd,
        Self::Free,
        Self::Read,
        Self::Write,
        Self::ReadEx,
        Self::WriteEx,
        Self::Sendfile,
        Self::DoHandshake,
        Self::Accept,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::SetFd => "SSL_set_fd",
            Self::Free => "SSL_free",
            Self::Read => "SSL_read",
            Self::Write => "SSL_write",
            Self::ReadEx => "SSL_read_ex",
            Self::WriteEx => "SSL_write_ex",
            Self::Sendfile => "SSL_sendfile",
            Self::DoHandshake => "SSL_do_handshake",
            Self::Accept => "SSL_accept",
        }
    }

    /// Without these the library is not followed: a session's socket and its
    /// plaintext both ways. The others are taken where they are.
    const fn required(self) -> bool {
        matches!(self, Self::SetFd | Self::Read | Self::Write)
    }
}

/// A process's libssl: the path it is mapped from, the file to open for it,
/// and where in that file each function is.
#[derive(Debug, PartialEq, Eq)]
pub struct Libssl {
    pub path: String,
    /// What to read it and put its probes by: its path through the process's
    /// root, or the mapping itself when the file has lost that name (a
    /// library deleted or replaced under a running server: the name is then
    /// no file, or another one, with its functions elsewhere).
    pub file: String,
    pub functions: Vec<(SslFn, u64)>,
}

fn is_libssl(path: &str) -> bool {
    path.rsplit('/').next().is_some_and(|name| {
        name.starts_with("libssl.so") || name.starts_with("libssl-") && name.contains(".so")
    })
}

/// Every libssl in `maps`, once each, in the order they are mapped: each
/// read, or why it cannot be. A process can have more than one (a library
/// that brings its own copy, loaded next to the system's), and its
/// connections go through any of them: probes on the first alone left those
/// of another unread, and said nothing.
fn libssls_in(
    maps: &str,
    file_of: impl Fn(&Mapping<'_>) -> String,
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Vec<Result<Libssl, String>> {
    let mut seen = Vec::new();
    let mut found = Vec::new();
    for mapping in mappings(maps).filter(|m| is_libssl(m.path)) {
        if seen.contains(&mapping.path) {
            continue;
        }
        seen.push(mapping.path);
        found.push(libssl_at(&mapping, &file_of, &read));
    }
    found
}

/// The libssl of `mapping`, or why it cannot be read.
fn libssl_at(
    mapping: &Mapping<'_>,
    file_of: impl Fn(&Mapping<'_>) -> String,
    read: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<Libssl, String> {
    let path = mapping.path;
    let file = file_of(mapping);
    let not_read = |why: &str| format!("OpenSSL ({path}) is not read: {why}");
    let image = read(&file).ok_or_else(|| not_read("the file cannot be opened"))?;
    let elf = Elf::parse(&image).ok_or_else(|| not_read("not a library that is understood"))?;
    let mut functions = Vec::new();
    for f in SslFn::ALL {
        let at = elf
            .exported_functions_where(|name| name == f.name().as_bytes())
            .first()
            .and_then(|addr| elf.file_offset(*addr));
        match at {
            Some(offset) => functions.push((f, offset)),
            None if f.required() => return Err(not_read(&format!("no {} in it", f.name()))),
            None => {}
        }
    }
    Ok(Libssl {
        path: path.to_owned(),
        file,
        functions,
    })
}

/// The libssl `pid` has loaded, each with the functions that are probed, or
/// why it cannot be read.
pub fn libssls(proc: &Path, pid: u32) -> Vec<Result<Libssl, String>> {
    let Ok(maps) = std::fs::read_to_string(proc.join(pid.to_string()).join("maps")) else {
        return Vec::new();
    };
    libssls_in(
        &maps,
        |mapping| {
            if mapping.deleted {
                mapping.map_file(proc, pid)
            } else {
                crate::runtime::omp::file_of(proc, pid, mapping.path)
            }
        },
        |file| std::fs::read(file).ok(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libssl_is_told_by_its_file_name() {
        assert!(is_libssl("/usr/lib/x86_64-linux-gnu/libssl.so.3"));
        assert!(is_libssl("/usr/lib64/libssl.so.1.1"));
        assert!(is_libssl("/opt/app/lib/libssl-4b1d2f.so.3"));
        assert!(!is_libssl("/usr/lib/x86_64-linux-gnu/libcrypto.so.3"));
        assert!(!is_libssl("/usr/lib/libssl3.so"));
        assert!(!is_libssl("/opt/libssl.so.3/python3"));
    }

    fn by_path(mapping: &Mapping<'_>) -> String {
        mapping.path.to_owned()
    }

    #[test]
    fn a_process_without_libssl_has_none() {
        let maps = "55d0c0a40000-55d0c0d1f000 r-xp 00000000 fd:01 1234 /usr/bin/python3.12\n";
        assert!(libssls_in(maps, by_path, |_| panic!("nothing to read")).is_empty());
    }

    #[test]
    fn a_libssl_that_cannot_be_read_is_said() {
        let maps = "7f00c0a40000-7f00c0d1f000 r-xp 00000000 fd:01 1234 /usr/lib/libssl.so.3\n";
        let found = libssls_in(maps, by_path, |_| None);
        let [Err(why)] = found.as_slice() else {
            panic!("{found:?}");
        };
        assert!(why.contains("/usr/lib/libssl.so.3") && why.contains("cannot be opened"));
        let found = libssls_in(maps, by_path, |_| Some(b"not ELF".to_vec()));
        assert!(matches!(found.as_slice(), [Err(_)]));
    }

    #[test]
    fn every_libssl_of_a_process_is_found_once() {
        // The system's, in two mappings, and a copy another library brought.
        let maps = "7f00c0a40000-7f00c0a60000 r--p 00000000 fd:01 1234 /usr/lib/libssl.so.3\n\
                    7f00c0a60000-7f00c0b00000 r-xp 00020000 fd:01 1234 /usr/lib/libssl.so.3\n\
                    7f00d0000000-7f00d0100000 r-xp 00000000 fd:01 99 /opt/w/lib/libssl-4b1d2f.so.3\n";
        let found = libssls_in(maps, by_path, |_| None);
        let paths: Vec<&str> = found
            .iter()
            .map(|r| {
                let why = r.as_ref().unwrap_err();
                if why.contains("libssl-4b1d2f") {
                    "copy"
                } else {
                    "system"
                }
            })
            .collect();
        assert_eq!(paths, ["system", "copy"]);
    }

    #[test]
    fn a_deleted_libssl_is_read_through_its_mapping() {
        let maps =
            "7f00c0a40000-7f00c0d1f000 r-xp 00000000 fd:01 1234 /tmp/x/libssl.so.3 (deleted)\n";
        let file_of = |m: &Mapping<'_>| {
            assert!(m.deleted);
            m.map_file(Path::new("/proc"), 42)
        };
        let asked = std::cell::RefCell::new(String::new());
        let _ = libssls_in(maps, file_of, |file| {
            *asked.borrow_mut() = file.to_owned();
            None
        });
        assert_eq!(
            *asked.borrow(),
            "/proc/42/map_files/7f00c0a40000-7f00c0d1f000"
        );
    }

    #[test]
    fn this_machines_libssl_has_the_functions() {
        // Where the distributions put it; skipped where there is none.
        let Some(path) = [
            "/usr/lib/x86_64-linux-gnu/libssl.so.3",
            "/usr/lib/aarch64-linux-gnu/libssl.so.3",
            "/usr/lib64/libssl.so.3",
        ]
        .into_iter()
        .find(|path| Path::new(path).exists()) else {
            return;
        };
        let maps = format!("7f9a2e000000-7f9a2e330000 r-xp 00000000 fd:01 5678    {path}\n");
        let found = libssls_in(&maps, by_path, |path| std::fs::read(path).ok())
            .pop()
            .expect("libssl")
            .expect("read");
        assert_eq!(found.path, path);
        // OpenSSL 3: all nine, each at a distinct place.
        assert_eq!(found.functions.len(), 9, "{:?}", found.functions);
        let mut at: Vec<u64> = found.functions.iter().map(|(_, a)| *a).collect();
        at.sort_unstable();
        at.dedup();
        assert_eq!(at.len(), 9);
    }
}
