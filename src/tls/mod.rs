//! TLS, user side: which TLS libraries a process reads and writes its
//! connections through, and the probes where they hand over their
//! plaintext. The kernel side is `bpf/tls/`: `tls.h` takes the plaintext to
//! the connection it belongs to whatever the library, one file per library
//! probes it.
//!
//! One file per library here too, each finding its library in a process and
//! the functions probed in it: OpenSSL's libssl (a shared library), Go's
//! crypto/tls and rustls (in the program itself).

pub mod go;
pub mod openssl;
pub mod rustls;
pub mod shared;

use std::path::Path;

use crate::wire::{PROC_F_GO_TLS, PROC_F_TLS_READ};
use anyhow::{Context as _, Result};
use libbpf_rs::{Link, ProgramMut};

use crate::{bpf::Skel, runtime::elf::Elf};

/// The TLS libraries found in a process, and what was found but cannot be read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Every libssl the process has loaded and that is read.
    pub openssl: Vec<openssl::Libssl>,
    pub go: Option<go::GoTls>,
    pub rustls: Option<rustls::Rustls>,
    /// For the user: TLS in the process that is not read, and why.
    pub unread: Vec<String>,
}

impl Found {
    /// What the kernel side is told about the process (`PROC_F_*`).
    pub fn flags(&self) -> u8 {
        let mut flags = 0;
        if !self.openssl.is_empty() || self.go.is_some() || self.rustls.is_some() {
            flags |= PROC_F_TLS_READ;
        }
        if self.go.is_some() {
            flags |= PROC_F_GO_TLS;
        }
        flags
    }

    fn is_empty(&self) -> bool {
        self.flags() == 0
    }

    /// For the user: what is read, and from where.
    fn note(&self) -> String {
        let mut what = Vec::new();
        for lib in &self.openssl {
            what.push(format!("OpenSSL ({})", lib.path));
        }
        if self.go.is_some() {
            what.push("Go's crypto/tls".to_owned());
        }
        if self.rustls.is_some() {
            what.push("rustls".to_owned());
        }
        format!("TLS read from {}", what.join(" and "))
    }
}

/// The TLS libraries `pid` reads and writes its connections through.
pub fn find(proc: &Path, pid: u32) -> Found {
    let mut found = Found::default();
    for libssl in openssl::libssls(proc, pid) {
        match libssl {
            Ok(libssl) => found.openssl.push(libssl),
            Err(why) => found.unread.push(why),
        }
    }
    let Ok(image) = std::fs::read(proc.join(pid.to_string()).join("exe")) else {
        return found;
    };
    let Some(elf) = Elf::parse(&image) else {
        return found;
    };
    match go::find(&elf) {
        Ok(go) => found.go = go,
        Err(why) => found.unread.push(why),
    }
    match rustls::find(&elf) {
        Ok(rustls) => found.rustls = rustls,
        Err(why) => found.unread.push(why),
    }
    found
}

/// What [`attach`] put on.
pub struct Attached {
    /// What to tell the user.
    pub note: String,
    /// Probes in the process alone: of no use once it is gone.
    pub links: Vec<Link>,
    /// Probes on a library's file, for every process that maps it: they
    /// stay when this process goes.
    pub file_links: Vec<Link>,
}

/// The probes on the TLS libraries `found` in `pid`: what to tell the user,
/// and the links. All of them are attached, or an error says which one was
/// not (and none stays). Each function's returns go on before its entry: an
/// entry with no return probe yet would leave a call in flight.
pub fn attach(skel: &Skel, pid: u32, found: &Found) -> Result<Option<Attached>> {
    if found.is_empty() {
        return Ok(None);
    }
    let mut links = Vec::new();
    let mut file_links = Vec::new();
    // Files given their probes here: remembered as having them only once
    // everything is on. A failure further down takes these probes off again
    // with the rest; remembered before it, the file was passed over in
    // every process looked at later, and their connections never read (a
    // process with libssl and rustls that ended while its probes went on:
    // of the next server on that libssl, 0 of 94 requests).
    let mut on_files = Vec::new();
    let progs = &skel.progs;
    for lib in &found.openssl {
        use openssl::SslFn;

        let file = &lib.file;
        // Every process (no `--pid`): the probes go on the file once, for
        // whichever process runs it, not on each process in turn.
        let everywhere = shared::everywhere();
        if everywhere && shared::has_probes(Path::new(file)) {
            continue;
        }

        // A server that starts workers as it goes (Apache, a PHP or Python
        // server that replaces them) has connections on a new one at once,
        // and that one is looked at here only later: until then its
        // connections would not be read, and with connections of a few
        // requests each not at all. On the file, the probes are in a worker
        // from its start. A file that is the same one under two names (two
        // containers of one image) gets them twice, which does no harm: at
        // a call's entry the second writes what the first did, at its
        // return the second finds the call taken.
        let target = if everywhere { -1 } else { pid as i32 };
        let mut at = |program: &ProgramMut<'_>, ret: bool, file: &Path, offset: u64, what: &str| {
            let offset = usize::try_from(offset).context("probe offset")?;
            let link = program
                .attach_uprobe(ret, target, file, offset)
                .with_context(|| format!("probe on {what} in {} at {offset:#x}", file.display()))?;
            if everywhere {
                file_links.push(link);
            } else {
                links.push(link);
            }
            anyhow::Ok(())
        };
        for (f, offset) in &lib.functions {
            let probes: &[(&ProgramMut<'_>, bool)] = match f {
                SslFn::SetFd => &[(&progs.up_ssl_set_fd, false)],
                SslFn::Free => &[(&progs.up_ssl_free, false)],
                SslFn::Read => &[(&progs.up_ssl_read_ret, true), (&progs.up_ssl_read, false)],
                SslFn::Write => &[
                    (&progs.up_ssl_write_ret, true),
                    (&progs.up_ssl_write, false),
                ],
                SslFn::ReadEx => &[
                    (&progs.up_ssl_read_ex_ret, true),
                    (&progs.up_ssl_read_ex, false),
                ],
                SslFn::WriteEx => &[
                    (&progs.up_ssl_write_ex_ret, true),
                    (&progs.up_ssl_write_ex, false),
                ],
                SslFn::Sendfile => &[
                    (&progs.up_ssl_sendfile_ret, true),
                    (&progs.up_ssl_sendfile, false),
                ],
                SslFn::DoHandshake | SslFn::Accept => &[
                    (&progs.up_ssl_handshake_ret, true),
                    (&progs.up_ssl_handshake, false),
                ],
            };
            for (program, ret) in probes {
                at(program, *ret, Path::new(file), *offset, f.name())?;
            }
        }
        if everywhere {
            on_files.push(file);
        }
    }
    let mut at = |program: &ProgramMut<'_>, ret: bool, file: &Path, offset: u64, what: &str| {
        let offset = usize::try_from(offset).context("probe offset")?;
        let link = program
            .attach_uprobe(ret, pid as i32, file, offset)
            .with_context(|| format!("probe on {what} in {} at {offset:#x}", file.display()))?;
        links.push(link);
        anyhow::Ok(())
    };
    let exe = Path::new("/proc").join(pid.to_string()).join("exe");
    if let Some(go) = &found.go {
        let handshakes = go.handshakes.iter().map(|f| {
            (
                f,
                &progs.up_go_tls_handshake,
                &progs.up_go_tls_handshake_ret,
            )
        });
        for (fn_, entry, ret) in [
            (&go.read, &progs.up_go_tls_read, &progs.up_go_tls_read_ret),
            (
                &go.write,
                &progs.up_go_tls_write,
                &progs.up_go_tls_write_ret,
            ),
        ]
        .into_iter()
        .chain(handshakes)
        {
            // At the return instructions themselves: uprobes, not return probes.
            for offset in &fn_.returns {
                at(ret, false, &exe, *offset, "a return of crypto/tls")?;
            }
            at(entry, false, &exe, fn_.entry, "crypto/tls")?;
        }
        at(
            &progs.up_go_tls_decrypt,
            false,
            &exe,
            go.decrypt,
            "crypto/tls",
        )?;
    }
    if let Some(rustls) = &found.rustls {
        for offset in &rustls.received {
            at(&progs.up_rs_tls_rx, false, &exe, *offset, "rustls")?;
        }
        for offset in &rustls.sent {
            at(&progs.up_rs_tls_tx_ret, true, &exe, *offset, "rustls")?;
            at(&progs.up_rs_tls_tx, false, &exe, *offset, "rustls")?;
        }
    }
    for file in on_files {
        shared::got_probes(Path::new(file));
    }
    Ok(Some(Attached {
        note: found.note(),
        links,
        file_links,
    }))
}
