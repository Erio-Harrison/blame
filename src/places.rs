//! Where a request's goroutine or task waited (`--where`): the stacks the
//! kernel side noted (`bpf/request/waits.h`), named.
//!
//! A stack is a list of addresses in the process, innermost first: the
//! function it was taken at the entry of (Go's `runtime.gopark`, tokio's
//! `clone_waker`), then where each caller returns to. They are named from
//! the files the process has mapped: a function from the file's symbol
//! table, and where the file has debug information also the line and the
//! functions inlined there (by `blazesym`). The process has to be there still: a place
//! is named when its request is seen, and kept for the requests after it.
//!
//! Of a stack, two frames say most, and are picked out:
//!
//! - `at`: the innermost frame of the program's own code. Told from its
//!   libraries by where the source file is (not Go's own tree or its module
//!   cache, not rustc's or cargo's), and, without debug information, by name:
//!   Go's package `main`, the Rust crate named as the binary is.
//! - `inside`: the library call it waited in. Go: the innermost frame that is
//!   neither the runtime's own plumbing nor the program's
//!   (`database/sql.(*DB).conn`, `sync.(*Mutex).Lock`). Rust: the function
//!   the program called, the outermost one before its own frame that is not
//!   inlined (`<tokio::time::sleep::Sleep as Future>::poll`); what is further
//!   in is how that future registers its waker.

use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    rc::Rc,
};

use blazesym::{
    Pid,
    symbolize::{
        Input, Sym, Symbolized, Symbolizer,
        source::{Process, Source},
    },
};
use libbpf_rs::{MapCore as _, MapFlags};
use serde_json::{Value, json};

use crate::{
    bpf::Skel,
    output::text::fmt_ns,
    runtime::elf::Elf,
    wire::{RequestEvent, Woken},
};

/// Frames of a stack that are written out.
const FRAMES_SHOWN: usize = 48;

/// One function on a stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub function: String,
    /// The source file and line, where the file it is from says.
    pub file: Option<String>,
    pub line: Option<u32>,
    /// Inlined into the frame after it: it has no frame of its own.
    pub inlined: bool,
}

impl Frame {
    fn text(&self) -> String {
        match (&self.file, self.line) {
            (Some(file), Some(line)) => format!("{} ({}:{line})", self.function, short(file)),
            (Some(file), None) => format!("{} ({})", self.function, short(file)),
            _ => self.function.clone(),
        }
    }
}

/// A place a unit waited at: its stack, innermost first.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Place {
    pub frames: Vec<Frame>,
    /// Index of the program's own innermost frame, if one was found.
    pub at: Option<usize>,
    /// The function that frame is in. Not the frame's own name where it is
    /// inlined and named by debug information, which has only the last part
    /// of a Rust name (`{async_fn#0}`): the function it is inlined into.
    pub at_function: Option<String>,
    /// Index of the library call it waited in.
    pub inside: Option<usize>,
}

impl Place {
    /// The program's own function, file and line it is at.
    fn line(&self) -> Option<(Option<&str>, Option<&str>, Option<u32>)> {
        let frame = self.frames.get(self.at?)?;
        Some((
            self.at_function.as_deref(),
            frame.file.as_deref(),
            frame.line,
        ))
    }

    fn inside_name(&self) -> Option<&str> {
        Some(self.frames.get(self.inside?)?.function.as_str())
    }

    /// The place in a few words: the library call it waited in, or else
    /// the program's own function it is at.
    pub fn short(&self) -> Option<&str> {
        self.inside_name().or(self.at_function.as_deref())
    }

    /// Of the stack of a thread that wakes a task: the call that did it (a
    /// channel's `send`, a lock's release), the first one out from the
    /// waker's own way to the run queue (tokio's runtime) and before the
    /// program's frame. One with a frame of its own if there is one: what
    /// is inlined has only the last part of its name. None where the
    /// program's own function is all that is left (the call inlined whole).
    fn through(&self) -> Option<&str> {
        let Some(at) = self.at else {
            return self.inside_name();
        };
        let waking = |frame: &Frame| {
            frame.file.as_deref().is_some_and(|file| {
                file.contains("/src/runtime/") || file.ends_with("/task/wake.rs")
            }) || ["::runtime::", "wake_by_", "core::task::wake::"]
                .iter()
                .any(|part| frame.function.contains(part))
        };
        let calls = || (1..at).filter(|i| !waking(&self.frames[*i]));
        calls()
            .find(|i| !self.frames[*i].inlined)
            .or_else(|| calls().next())
            .map(|i| self.frames[i].function.as_str())
    }
}

/// The library calls of a place and of what was waited for with it, sorted.
fn names<'a>(place: &'a Place, also: &'a [String]) -> impl Iterator<Item = &'a str> {
    let mut names: Vec<&str> = place
        .inside_name()
        .into_iter()
        .chain(also.iter().map(String::as_str))
        .collect();
    names.sort_unstable();
    names.into_iter()
}

impl Waited {
    fn names(&self) -> impl Iterator<Item = &str> {
        names(&self.place, &self.also)
    }
}

/// A Rust future that only polls another one: not what is waited in.
fn passes_on(function: &str) -> bool {
    [
        "<core::future::poll_fn::PollFn<",
        "<tokio::future::poll_fn::PollFn<",
        "<tokio::future::maybe_done::MaybeDone<",
        "<futures_util::future::maybe_done::MaybeDone<",
        "<futures_util::future::poll_fn::PollFn<",
        "<core::pin::Pin<",
        "<alloc::boxed::Box<",
        "<&mut ",
    ]
    .iter()
    .any(|start| function.starts_with(start))
}

/// Time a request's unit waited at one place.
#[derive(Clone, Debug)]
pub struct Waited {
    pub ns: u64,
    pub place: Rc<Place>,
    /// What else it waited in at the same line at the same time: the other
    /// branches of a `select!` or a `join!`, by the library call of each.
    pub also: Vec<String>,
    /// tokio: what woke it from the longest of its waits there.
    pub woken: Option<WokenBy>,
    /// How long that wait was.
    woken_ns: u64,
}

/// What woke a task from a wait.
#[derive(Clone, Debug)]
pub struct WokenBy {
    pub kind: Woken,
    /// Where the thread that woke it was, if it was another task or a
    /// thread of no driver: `at` is where in the program it did what the
    /// task waited for, `inside` the library call it did it with (a send
    /// on a channel, a notify, a lock given back).
    pub place: Option<Rc<Place>>,
}

/// The functions a file's symbol table has.
struct Functions {
    /// Where each starts, how long it is and where its name starts in
    /// `names`: ascending.
    spans: Vec<(u64, u64, u32)>,
    names: Vec<u8>,
}

impl Functions {
    fn read(file: &Path) -> Option<Self> {
        let image = std::fs::read(file).ok()?;
        let (spans, names) = Elf::parse(&image)?.function_spans();
        Some(Self {
            spans,
            names: names.to_vec(),
        })
    }

    /// The name of the function the file's address `addr` is in. Of those
    /// that start at or before it, the last: where two start together, the
    /// longer. One of no length is its first address only.
    fn at(&self, addr: u64) -> Option<String> {
        let after = self.spans.partition_point(|&(start, _, _)| start <= addr);
        let &(start, len, name) = self.spans.get(after.checked_sub(1)?)?;
        if addr - start >= len.max(1) {
            return None;
        }
        let name = self.names.get(name as usize..)?;
        let name = &name[..name.iter().position(|b| *b == 0)?];
        Some(demangled(std::str::from_utf8(name).ok()?))
    }
}

/// A symbol's name as it is written in its language: Rust's and C++'s are
/// taken apart, any other is as it is.
fn demangled(name: &str) -> String {
    if let Ok(rust) = rustc_demangle::try_demangle(name) {
        return format!("{rust:#}");
    }
    cpp_demangle::Symbol::new(name)
        .ok()
        .and_then(|symbol| symbol.demangle().ok())
        .unwrap_or_else(|| name.to_owned())
}

/// The places seen so far, by process, stack and caller.
pub struct Places {
    symbolizer: Symbolizer,
    /// The functions of the files that addresses were in, by the file's
    /// device, inode, size and time of change. `None`: not a file with a
    /// symbol table that could be read.
    functions: HashMap<(u64, u64, u64, i64), Option<Functions>>,
    known: HashMap<(u32, u32, u64), Rc<Place>>,
}

impl Places {
    pub fn new() -> Self {
        Self {
            symbolizer: Symbolizer::new(),
            functions: HashMap::new(),
            known: HashMap::new(),
        }
    }

    /// Where the request of `event` waited, longest first. Empty without
    /// `--where`, and for a request whose unit never parked.
    pub fn of(&mut self, skel: &Skel, event: &RequestEvent) -> Vec<Waited> {
        let pid = event.hdr.pid;
        let mut waited: Vec<Waited> = Vec::new();
        for at in event
            .waited_at
            .iter()
            .filter(|at| at.stack != 0 && at.ns != 0)
        {
            let mut place = self.place(skel, pid, at.stack, at.caller);
            // The task's waker was copied for more than one thing in that
            // poll. What was copied at the same line of the program is
            // waited for together with this one; at another line, it was a
            // future that was done by then (`bpf/request/waits.h`).
            let mut also: Vec<String> = Vec::new();
            for stack in at.also.iter().filter(|stack| **stack != 0) {
                let mut other = self.place(skel, pid, *stack, 0);
                // Without lines the same function is not the same wait.
                if !place.line().is_some_and(|(_, _, line)| line.is_some())
                    || place.line() != other.line()
                {
                    continue;
                }
                let (Some(mine), Some(its)) = (place.inside_name(), other.inside_name()) else {
                    continue;
                };
                if mine == its {
                    continue;
                }
                // Which of them came last differs from poll to poll: the one
                // whose name sorts first is the one shown.
                if its < mine {
                    std::mem::swap(&mut place, &mut other);
                }
                if let Some(name) = other.inside_name()
                    && !also.iter().any(|known| known == name)
                {
                    also.push(name.to_string());
                }
            }
            also.sort_unstable();
            let same = waited.iter_mut().find(|w| {
                !also.is_empty()
                    && w.place.line() == place.line()
                    && w.names().eq(names(&place, &also))
            });
            let woken = Woken::from_raw(at.by).map(|kind| WokenBy {
                kind,
                place: (at.by_stack != 0).then(|| self.place(skel, pid, at.by_stack, 0)),
            });
            match same {
                Some(same) => {
                    same.ns += at.ns;
                    if at.by_ns > same.woken_ns {
                        same.woken = woken;
                        same.woken_ns = at.by_ns;
                    }
                }
                None => waited.push(Waited {
                    ns: at.ns,
                    place,
                    also,
                    woken,
                    woken_ns: at.by_ns,
                }),
            }
        }
        waited.sort_by_key(|w| std::cmp::Reverse(w.ns));
        waited
    }

    fn place(&mut self, skel: &Skel, pid: u32, stack: u32, caller: u64) -> Rc<Place> {
        let key = (pid, stack, caller);
        if let Some(place) = self.known.get(&key) {
            return Rc::clone(place);
        }
        let addrs = addresses(skel, stack, caller);
        let frames = self.frames(pid, &addrs);
        let binary = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|exe| Some(exe.file_name()?.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let place = Rc::new(pick(frames, &binary));
        self.known.insert(key, Rc::clone(&place));
        place
    }

    /// The frames at `addrs` (innermost first; all but the first are where a
    /// call returns to), with those inlined at each before it.
    fn frames(&mut self, pid: u32, addrs: &[u64]) -> Vec<Frame> {
        // The instruction a return address follows is the call: that is the
        // line, and the functions inlined there, to name.
        let calls: Vec<u64> = addrs
            .iter()
            .enumerate()
            .map(|(i, addr)| {
                if i == 0 {
                    *addr
                } else {
                    addr.saturating_sub(1)
                }
            })
            .collect();
        let found = self
            .symbolizer
            .symbolize(
                &Source::Process(Process::new(Pid::from(pid))),
                Input::AbsAddr(&calls),
            )
            .ok();
        let mut frames = Vec::new();
        for (i, addr) in addrs.iter().enumerate() {
            let Some(outer) = sym_at(&found, i) else {
                frames.push(Frame {
                    function: format!("{addr:#x}"),
                    file: None,
                    line: None,
                    inlined: false,
                });
                continue;
            };
            let where_ = |info: Option<&blazesym::symbolize::CodeInfo<'_>>| {
                info.map_or((None, None), |info| {
                    (
                        Some(info.to_path().to_string_lossy().into_owned()),
                        info.line,
                    )
                })
            };
            // The innermost of what is inlined here is the one running. Not
            // at the first address: a function's entry is the function's.
            let inlined = if i == 0 { &[][..] } else { &outer.inlined[..] };
            for inlined in inlined.iter().rev() {
                let (file, line) = where_(inlined.code_info.as_ref());
                frames.push(Frame {
                    function: inlined.name.to_string(),
                    file,
                    line,
                    inlined: true,
                });
            }
            let (file, line) = where_(outer.code_info.as_deref());
            // The function by the file's symbol table: debug information
            // names a Rust function by its last part only (`{async_fn#0}`),
            // the symbol table has the whole path. Only a symbol that is a
            // function and has the address in its length names it.
            let function = function_of(&mut self.functions, pid, outer)
                .unwrap_or_else(|| outer.name.to_string());
            frames.push(Frame {
                function,
                file,
                line,
                inlined: false,
            });
        }
        frames
    }
}

/// The function `sym`'s address is in, by the symbol table of the file of
/// process `pid` it is in.
fn function_of(
    functions: &mut HashMap<(u64, u64, u64, i64), Option<Functions>>,
    pid: u32,
    sym: &Sym<'_>,
) -> Option<String> {
    let module = Path::new(sym.module.as_deref()?);
    // As the process sees the file: it may have another root.
    let file = PathBuf::from(format!("/proc/{pid}/root")).join(module.strip_prefix("/").ok()?);
    let meta = std::fs::metadata(&file).ok()?;
    functions
        .entry((meta.dev(), meta.ino(), meta.size(), meta.mtime()))
        .or_insert_with(|| Functions::read(&file))
        .as_ref()?
        .at(sym.addr + sym.offset as u64)
}

/// What was found for the `i`th of the addresses looked up, if anything.
fn sym_at<'a, 'b>(all: &'b Option<Vec<Symbolized<'a>>>, i: usize) -> Option<&'b Sym<'a>> {
    match all.as_ref()?.get(i)? {
        Symbolized::Sym(sym) => Some(sym),
        Symbolized::Unknown(_) => None,
    }
}

/// The addresses of a place's stack, with the caller the stack lacks put in
/// after the function it was taken at (unless the kernel had it already).
fn addresses(skel: &Skel, stack: u32, caller: u64) -> Vec<u64> {
    let words = |bytes: Vec<u8>| -> Vec<u64> {
        bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_ne_bytes(*word))
            .take_while(|addr| *addr != 0)
            .collect()
    };
    // Walked by the binary's unwind rules (`bpf/request/waits.h`): whole.
    if stack & 1 << 31 != 0 {
        return skel
            .maps
            .WAIT_FRAMES
            .lookup(&stack.to_ne_bytes(), MapFlags::ANY)
            .ok()
            .flatten()
            .map(words)
            .unwrap_or_default();
    }
    let id = stack - 1;
    let mut addrs: Vec<u64> = skel
        .maps
        .WAIT_STACKS
        .lookup(&id.to_ne_bytes(), MapFlags::ANY)
        .ok()
        .flatten()
        .map(words)
        .unwrap_or_default();
    if caller != 0 && !addrs.is_empty() && addrs.get(1) != Some(&caller) {
        addrs.insert(1, caller);
    }
    addrs
}

/// A source path without the directories that say nothing: the file's name.
fn short(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file)
}

/// The Go package of a function's name: `net/http.(*Client).Get` is in `net/http`.
fn go_package(function: &str) -> &str {
    let from = function.rfind('/').map_or(0, |slash| slash + 1);
    match function[from..].find('.') {
        Some(dot) => &function[..from + dot],
        None => function,
    }
}

/// The crate a Rust function's name begins with, past what an impl or a
/// trait object puts before it (`<tokio::time::Sleep as Future>::poll`).
fn rust_crate(function: &str) -> &str {
    let name = function.trim_start_matches(['<', '&', '*', '(', '[']);
    let name = name.strip_prefix("dyn ").unwrap_or(name);
    let name = name.strip_prefix("impl ").unwrap_or(name);
    let end = name
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(name.len());
    &name[..end]
}

/// Pick out of a stack the program's own frame and the library call.
fn pick(frames: Vec<Frame>, binary: &str) -> Place {
    let go = frames
        .first()
        .is_some_and(|frame| frame.function == "runtime.gopark");
    // Go's own source tree, from where the runtime's file is.
    let goroot = frames.first().and_then(|frame| {
        let file = frame.file.as_deref()?;
        Path::new(file)
            .is_absolute()
            .then(|| file.strip_suffix("runtime/proc.go"))
            .flatten()
            .map(str::to_owned)
    });
    let own_crate = binary.replace('-', "_");
    let own = |frame: &Frame| -> bool {
        let file = frame
            .file
            .as_deref()
            .filter(|file| Path::new(file).is_absolute());
        if go {
            match (file, &goroot) {
                (Some(file), Some(goroot)) => {
                    !file.starts_with(goroot.as_str())
                        && !file.contains("/pkg/mod/")
                        && !file.contains("/vendor/")
                }
                _ => go_package(&frame.function) == "main",
            }
        } else {
            match file {
                Some(file) => {
                    !file.contains("/rustc/")
                        && !file.contains("/.cargo/")
                        && !file.contains("/library/")
                        && !file.contains("/vendor/")
                }
                None => !own_crate.is_empty() && rust_crate(&frame.function) == own_crate,
            }
        }
    };
    let at = frames.iter().skip(1).position(own).map(|i| i + 1);
    let inside = if go {
        let plumbing = |frame: &Frame| -> bool {
            let package = go_package(&frame.function);
            let method = &frame.function[package.len()..];
            package == "runtime"
                || package.starts_with("internal/")
                || method.starts_with(".runtime_")
        };
        frames
            .iter()
            .take(at.unwrap_or(frames.len()))
            .skip(1)
            .position(|frame| !plumbing(frame))
            .map(|i| i + 1)
            // Nothing but plumbing between the program and the park (a
            // channel operation, a select): the runtime's function says which.
            .or_else(|| (frames.len() > 1 && at != Some(1)).then_some(1))
    } else {
        // What is inlined has only its last name: where there is a frame
        // that is not, between the program's and the waker's, that one.
        // Not one that only polls another (what `select!` and `join!` put
        // around their branches, a pinned or boxed future), if a further
        // one in is there.
        match at {
            Some(at) => (1..at)
                .rev()
                .find(|i| !frames[*i].inlined && !passes_on(&frames[*i].function))
                .or_else(|| (1..at).rev().find(|i| !frames[*i].inlined))
                .or_else(|| (at > 1).then(|| at - 1)),
            // No frame of the program's: a stack that frame pointers do not
            // lead through is anything past its first frames. What called
            // for the waker is still sure, from its return address.
            None => (1..frames.len()).find(|i| !frames[*i].inlined),
        }
    };
    let at_function = at.map(|at| {
        let named = if go {
            at
        } else {
            (at..frames.len())
                .find(|i| !frames[*i].inlined)
                .unwrap_or(at)
        };
        frames[named].function.clone()
    });
    Place {
        frames,
        at,
        at_function,
        inside,
    }
}

/// `time.waited_at` of a request's record.
pub fn json(waited: &[Waited]) -> Value {
    let places: Vec<Value> = waited
        .iter()
        .map(|w| {
            let frame = |i: Option<usize>| i.and_then(|i| w.place.frames.get(i));
            json!({
                "ns": w.ns,
                "at": frame(w.place.at).map(|f| json!({
                    "function": w.place.at_function,
                    "file": f.file,
                    "line": f.line,
                })),
                "inside": frame(w.place.inside).map(|f| &f.function),
                "also_inside": w.also,
                "woken_by": w.woken.as_ref().map(|by| {
                    let place = by.place.as_deref();
                    json!({
                        "kind": by.kind.name(),
                        "at": place.and_then(|p| Some((p, p.frames.get(p.at?)?))).map(|(p, f)| json!({
                            "function": p.at_function,
                            "file": f.file,
                            "line": f.line,
                        })),
                        "through": place.and_then(Place::through),
                        "stack": place.map(|p| p.frames.iter().take(FRAMES_SHOWN).map(Frame::text).collect::<Vec<_>>()),
                    })
                }),
                "stack": w.place.frames.iter().take(FRAMES_SHOWN).map(Frame::text).collect::<Vec<_>>(),
            })
        })
        .collect();
    Value::Array(places)
}

/// What woke a task, as the end of the line of where it waited.
fn woken_text(by: &WokenBy) -> String {
    let who = match by.kind {
        Woken::Timer => return "; woken by a timer".to_string(),
        Woken::Network => return "; woken by the network".to_string(),
        Woken::Itself => return "; woken by itself".to_string(),
        Woken::Task => "a task",
        Woken::Blocking => "a blocking task",
        Woken::Other => "a thread",
    };
    let Some(place) = by.place.as_deref() else {
        return format!("; woken by {who}");
    };
    let at = place.at.and_then(|at| place.frames.get(at)).map(|f| {
        Frame {
            function: place.at_function.clone().unwrap_or_default(),
            ..f.clone()
        }
        .text()
    });
    match (at, place.through()) {
        (Some(at), Some(through)) => format!("; woken by {at}, in {through}"),
        (Some(at), None) => format!("; woken by {at}"),
        (None, Some(through)) => format!("; woken by {who}, in {through}"),
        (None, None) => format!("; woken by {who}"),
    }
}

/// The lines of a listed request that say where it waited; none if nowhere.
pub fn render(waited: &[Waited], elsewhere_ns: u64, to_run_ns: u64) -> String {
    if waited.is_empty() && elsewhere_ns == 0 && to_run_ns == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (i, w) in waited.iter().enumerate() {
        let frame = |i: Option<usize>| i.and_then(|i| w.place.frames.get(i));
        let at = match frame(w.place.at) {
            Some(f) => Frame {
                function: w.place.at_function.clone().unwrap_or_default(),
                ..f.clone()
            }
            .text(),
            None => "(not found: no function of the program on the stack)".to_string(),
        };
        let inside = frame(w.place.inside)
            .map(|f| {
                let also: String = w.also.iter().map(|name| format!(" or {name}")).collect();
                format!(", in {}{also}", f.function)
            })
            .unwrap_or_default();
        out += &format!(
            "      {} {:>8} {at}{inside}{}\n",
            if i == 0 { "waited at:" } else { "          " },
            fmt_ns(w.ns),
            w.woken.as_ref().map(woken_text).unwrap_or_default(),
        );
    }
    if elsewhere_ns != 0 {
        out += &format!(
            "      {} {:>8} elsewhere\n",
            if waited.is_empty() {
                "waited at:"
            } else {
                "          "
            },
            fmt_ns(elsewhere_ns),
        );
    }
    if to_run_ns != 0 {
        out += &format!(
            "      {} {:>8} to be run again once woken\n",
            if waited.is_empty() && elsewhere_ns == 0 {
                "waited at:"
            } else {
                "          "
            },
            fmt_ns(to_run_ns),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file with a symbol table of `symbols`: name, type, section, where
    /// it starts and how long it is.
    fn file_with(symbols: &[(&str, u8, u16, u64, u64)]) -> Vec<u8> {
        let mut names = vec![0u8];
        let mut table = Vec::new();
        for (name, kind, section, start, len) in symbols {
            table.extend((names.len() as u32).to_le_bytes());
            table.extend([*kind, 0]);
            table.extend(section.to_le_bytes());
            table.extend(start.to_le_bytes());
            table.extend(len.to_le_bytes());
            names.extend(name.bytes());
            names.push(0);
        }
        let mut file = vec![0u8; 64 + 3 * 64];
        file[..6].copy_from_slice(b"\x7fELF\x02\x01");
        file[0x28..0x30].copy_from_slice(&64u64.to_le_bytes());
        file[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        file[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        for (i, (kind, link, data)) in [(2u32, 2u32, &table), (3, 0, &names)]
            .into_iter()
            .enumerate()
        {
            let at = 64 + (i + 1) * 64;
            let offset = file.len() as u64;
            file[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
            file[at + 0x18..at + 0x20].copy_from_slice(&offset.to_le_bytes());
            file[at + 0x20..at + 0x28].copy_from_slice(&(data.len() as u64).to_le_bytes());
            file[at + 0x28..at + 0x2c].copy_from_slice(&link.to_le_bytes());
            file.extend(data);
        }
        file
    }

    fn functions_of(symbols: &[(&str, u8, u16, u64, u64)]) -> Functions {
        let file = file_with(symbols);
        let (spans, names) = Elf::parse(&file).expect("ELF").function_spans();
        Functions {
            spans,
            names: names.to_vec(),
        }
    }

    #[test]
    fn an_address_is_named_by_the_function_it_is_in_not_by_a_nearer_symbol() {
        const NONE: u8 = 0;
        const FUNCTION: u8 = 2;
        let functions = functions_of(&[
            ("poll_frame", FUNCTION, 13, 0x1000, 0x200),
            // Marks of what the bytes from an address on are (arm64): at the
            // function's start, and one of a section that is not loaded,
            // whose offset there is an address inside the function.
            ("$x", NONE, 13, 0x1000, 0),
            ("$d", NONE, 33, 0x1080, 0),
            ("next", FUNCTION, 13, 0x1200, 0x40),
            // Only referred to: in no section.
            ("elsewhere", FUNCTION, 0, 0x1100, 0x10),
        ]);
        assert_eq!(functions.at(0x1000).as_deref(), Some("poll_frame"));
        assert_eq!(functions.at(0x1090).as_deref(), Some("poll_frame"));
        assert_eq!(functions.at(0x11ff).as_deref(), Some("poll_frame"));
        assert_eq!(functions.at(0x1200).as_deref(), Some("next"));
        // In no function: before the first, and past the last one's end.
        assert_eq!(functions.at(0xfff), None);
        assert_eq!(functions.at(0x1240), None);
    }

    #[test]
    fn a_function_is_named_as_its_language_writes_it() {
        let functions = functions_of(&[
            ("_RNvCs1234_7mycrate3foo", 2, 13, 0x1000, 0x10),
            ("_ZN3foo3barEv", 2, 13, 0x2000, 0x10),
            ("main.recordUsage", 2, 13, 0x3000, 0x10),
            // Two that start together: the longer one has the address.
            ("short", 2, 13, 0x4000, 0x10),
            ("long", 2, 13, 0x4000, 0x40),
            // Of no length: its first address only.
            ("entry", 2, 13, 0x5000, 0),
        ]);
        assert_eq!(functions.at(0x1004).as_deref(), Some("mycrate::foo"));
        assert_eq!(functions.at(0x2004).as_deref(), Some("foo::bar()"));
        assert_eq!(functions.at(0x3004).as_deref(), Some("main.recordUsage"));
        assert_eq!(functions.at(0x4020).as_deref(), Some("long"));
        assert_eq!(functions.at(0x5000).as_deref(), Some("entry"));
        assert_eq!(functions.at(0x5001), None);
    }

    fn frame(function: &str, file: Option<&str>, inlined: bool) -> Frame {
        Frame {
            function: function.to_string(),
            file: file.map(str::to_string),
            line: file.map(|_| 1),
            inlined,
        }
    }

    #[test]
    fn a_go_package_ends_at_the_first_dot_after_its_last_slash() {
        assert_eq!(go_package("net/http.(*Client).Get"), "net/http");
        assert_eq!(go_package("main.(*service).getOrder"), "main");
        assert_eq!(
            go_package("github.com/lib/pq.(*conn).Query"),
            "github.com/lib/pq"
        );
        assert_eq!(go_package("runtime.gopark"), "runtime");
    }

    #[test]
    fn a_rust_crate_is_read_past_impls() {
        assert_eq!(
            rust_crate("tokio_truth::accepted::{closure#0}"),
            "tokio_truth"
        );
        assert_eq!(
            rust_crate("<tokio::time::sleep::Sleep as core::future::future::Future>::poll"),
            "tokio"
        );
        assert_eq!(rust_crate("<&T as core::fmt::Debug>::fmt"), "T");
    }

    #[test]
    fn go_the_library_call_is_past_the_runtime_and_before_the_program() {
        let root = "/usr/local/go/src/";
        let place = pick(
            vec![
                frame(
                    "runtime.gopark",
                    Some("/usr/local/go/src/runtime/proc.go"),
                    false,
                ),
                frame(
                    "runtime.selectgo",
                    Some(&format!("{root}runtime/select.go")),
                    false,
                ),
                frame(
                    "database/sql.(*DB).conn",
                    Some(&format!("{root}database/sql/sql.go")),
                    false,
                ),
                frame(
                    "database/sql.(*DB).query",
                    Some(&format!("{root}database/sql/sql.go")),
                    false,
                ),
                frame(
                    "main.(*service).getOrder",
                    Some("/src/orders/main.go"),
                    false,
                ),
                frame(
                    "net/http.HandlerFunc.ServeHTTP",
                    Some(&format!("{root}net/http/server.go")),
                    false,
                ),
            ],
            "orders",
        );
        assert_eq!(place.at, Some(4));
        assert_eq!(place.inside, Some(2));
    }

    #[test]
    fn go_a_lock_is_named_by_sync_not_by_what_it_is_made_of() {
        let root = "/usr/local/go/src/";
        let place = pick(
            vec![
                frame(
                    "runtime.gopark",
                    Some("/usr/local/go/src/runtime/proc.go"),
                    false,
                ),
                frame(
                    "runtime.semacquire1",
                    Some(&format!("{root}runtime/sema.go")),
                    false,
                ),
                frame(
                    "internal/sync.runtime_SemacquireMutex",
                    Some(&format!("{root}runtime/sema.go")),
                    false,
                ),
                frame(
                    "internal/sync.(*Mutex).lockSlow",
                    Some(&format!("{root}internal/sync/mutex.go")),
                    false,
                ),
                frame(
                    "sync.(*Mutex).Lock",
                    Some(&format!("{root}sync/mutex.go")),
                    true,
                ),
                frame("main.(*accessLog).line", Some("/src/orders/main.go"), false),
            ],
            "orders",
        );
        assert_eq!(place.at, Some(5));
        assert_eq!(place.inside, Some(4));
    }

    #[test]
    fn go_a_channel_in_the_program_itself_is_named_by_the_runtime() {
        let place = pick(
            vec![
                frame("runtime.gopark", None, false),
                frame("runtime.chanrecv", None, false),
                frame("runtime.chanrecv1", None, false),
                frame("main.(*service).getOrder", None, false),
            ],
            "orders",
        );
        assert_eq!(place.at, Some(3));
        assert_eq!(place.inside, Some(1));
    }

    #[test]
    fn rust_without_lines_the_program_is_the_crate_named_as_the_binary() {
        let place = pick(
            vec![
                frame("tokio::runtime::task::waker::clone_waker", None, false),
                frame(
                    "<tokio::time::sleep::Sleep as core::future::future::Future>::poll",
                    None,
                    false,
                ),
                frame("tokio_truth::accepted::{closure#0}", None, false),
                frame("tokio::runtime::task::raw::poll", None, false),
            ],
            "tokio_truth",
        );
        assert_eq!(place.at, Some(2));
        assert_eq!(place.inside, Some(1));
    }

    #[test]
    fn rust_the_library_call_is_not_what_a_select_puts_around_its_branches() {
        let cargo = Some("/home/u/.cargo/registry/src/x/tokio-1.0.0/src/lib.rs");
        let place = pick(
            vec![
                frame("tokio::runtime::task::waker::clone_waker", cargo, false),
                frame("register_by_ref", cargo, true),
                frame(
                    "<tokio::time::sleep::Sleep as core::future::future::Future>::poll",
                    cargo,
                    false,
                ),
                frame(
                    "<tokio::future::maybe_done::MaybeDone<tokio::time::sleep::Sleep> as core::future::future::Future>::poll",
                    cargo,
                    false,
                ),
                frame("{closure#7}", cargo, true),
                frame(
                    "<core::future::poll_fn::PollFn<edge::handle::{closure#0}::{closure#7}> as core::future::future::Future>::poll",
                    Some("/rustc/abc/library/core/src/future/poll_fn.rs"),
                    false,
                ),
                frame(
                    "edge::handle::{closure#0}",
                    Some("/src/edge/src/main.rs"),
                    false,
                ),
            ],
            "edge",
        );
        assert_eq!(place.at, Some(6));
        assert_eq!(place.inside, Some(2));
        // With nothing further in, the one that passes it on is all there is.
        let place = pick(
            vec![
                frame("tokio::runtime::task::waker::clone_waker", cargo, false),
                frame("{closure#7}", cargo, true),
                frame(
                    "<core::future::poll_fn::PollFn<edge::handle::{closure#0}::{closure#7}> as core::future::future::Future>::poll",
                    Some("/rustc/abc/library/core/src/future/poll_fn.rs"),
                    false,
                ),
                frame(
                    "edge::handle::{closure#0}",
                    Some("/src/edge/src/main.rs"),
                    false,
                ),
            ],
            "edge",
        );
        assert_eq!(place.inside, Some(2));
    }

    #[test]
    fn a_waking_thread_is_named_by_the_call_the_program_made() {
        let cargo = Some("/home/u/.cargo/registry/src/x/tokio-1.0.0/src/lib.rs");
        let own = Some("/src/edge/src/main.rs");
        let wake = |through: Frame| {
            pick(
                vec![
                    frame(
                        "tokio::runtime::scheduler::multi_thread::worker::<impl Handle>::schedule_task",
                        cargo,
                        false,
                    ),
                    frame("tokio::runtime::task::waker::wake_by_val", cargo, false),
                    frame(
                        "wake",
                        Some("/rustc/abc/library/core/src/task/wake.rs"),
                        true,
                    ),
                    through,
                    frame("edge::handle::{closure#0}::{closure#6}", own, false),
                ],
                "edge",
            )
        };
        let sent = wake(frame(
            "<tokio::sync::mpsc::bounded::Sender<u8>>::send::{closure#0}",
            cargo,
            false,
        ));
        assert_eq!(
            sent.through(),
            Some("<tokio::sync::mpsc::bounded::Sender<u8>>::send::{closure#0}")
        );
        // Inlined into the program's function: all there is of it.
        assert_eq!(
            wake(frame("notify_one", cargo, true)).through(),
            Some("notify_one")
        );
        // Nothing between the waker and the program: not the waker.
        assert_eq!(
            wake(frame(
                "tokio::runtime::task::raw::RawTask::schedule",
                cargo,
                false
            ))
            .through(),
            None
        );
    }

    #[test]
    fn rust_with_lines_the_program_is_what_is_not_from_rustc_or_cargo() {
        let cargo = "/home/u/.cargo/registry/src/index/tokio-1.49.0/src/";
        let place = pick(
            vec![
                frame(
                    "tokio::runtime::task::waker::clone_waker",
                    Some(&format!("{cargo}runtime/task/waker.rs")),
                    false,
                ),
                frame("poll_elapsed", Some(&format!("{cargo}time/sleep.rs")), true),
                frame(
                    "<tokio::time::sleep::Sleep as core::future::future::Future>::poll",
                    Some(&format!("{cargo}time/sleep.rs")),
                    false,
                ),
                frame("{async_fn#0}", Some("/home/u/app/src/main.rs"), true),
                frame(
                    "app::accepted::{closure#0}",
                    Some("/home/u/app/src/main.rs"),
                    false,
                ),
            ],
            "something-else",
        );
        assert_eq!(place.at, Some(3));
        assert_eq!(
            place.at_function.as_deref(),
            Some("app::accepted::{closure#0}")
        );
        assert_eq!(place.inside, Some(2));
    }

    #[test]
    fn the_lines_of_a_request_say_where_and_in_what() {
        let place = Rc::new(pick(
            vec![
                frame("runtime.gopark", None, false),
                frame("runtime.selectgo", None, false),
                frame("database/sql.(*DB).conn", None, false),
                frame(
                    "main.(*service).getOrder",
                    Some("/src/orders/main.go"),
                    false,
                ),
            ],
            "orders",
        ));
        let text = render(
            &[Waited {
                ns: 84_000_000,
                place,
                also: vec!["net/http.(*Transport).getConn".to_string()],
                woken: Some(WokenBy {
                    kind: Woken::Timer,
                    place: None,
                }),
                woken_ns: 84_000_000,
            }],
            1_000_000,
            2_000_000,
        );
        assert!(text.contains("waited at:"), "{text}");
        assert!(
            text.contains(
                "main.(*service).getOrder (main.go:1), in database/sql.(*DB).conn or net/http.(*Transport).getConn"
            ),
            "{text}"
        );
        assert!(text.contains("getConn; woken by a timer"), "{text}");
        assert!(text.contains("elsewhere"), "{text}");
        assert!(text.contains("to be run again once woken"), "{text}");
        assert_eq!(render(&[], 0, 0), "");
    }
}
