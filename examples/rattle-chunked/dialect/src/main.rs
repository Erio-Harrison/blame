//! The chunked body decoder of hyper 0.14.9 (src/proto/h1/decode.rs), as it was
//! before the fix for CVE-2021-32714. The states, the matches and the arithmetic
//! are hyper's; its asynchronous reader is a slice and a position here, and its
//! io::Error a text. hyper is Copyright (c) 2014-2021 Sean McArthur, under the
//! MIT licence in ../../LICENSE-hyper.
//!
//! `chunked FILE` decodes the file and says what it took as the body. The same
//! file is Rust (a `.rs` file is Rattle's Rust dialect), so `rustc` builds it too.

use std::env;
use std::fs::File;
use std::io::Read;
use std::process;

#[derive(Clone, Copy, PartialEq)]
enum ChunkedState {
    Size,
    SizeLws,
    Extension,
    SizeLf,
    Body,
    BodyCr,
    BodyLf,
    Trailer,
    TrailerLf,
    EndCr,
    EndLf,
    End,
}

const EOF: &str = "unexpected EOF during chunk size line";

fn byte(input: &[u8], at: &mut usize) -> Option<u8> {
    if *at < input.len() {
        let b = input[*at];
        *at += 1;
        Some(b)
    } else {
        None
    }
}

fn read_size(input: &[u8], at: &mut usize, size: &mut u64) -> Result<ChunkedState, &'static str> {
    let radix = 16;
    let b = match byte(input, at) {
        Some(b) => b,
        None => return Err(EOF),
    };
    match b {
        b'0'..=b'9' => {
            *size *= radix;
            *size += (b - b'0') as u64;
        }
        b'a'..=b'f' => {
            *size *= radix;
            *size += (b + 10 - b'a') as u64;
        }
        b'A'..=b'F' => {
            *size *= radix;
            *size += (b + 10 - b'A') as u64;
        }
        b'\t' | b' ' => return Ok(ChunkedState::SizeLws),
        b';' => return Ok(ChunkedState::Extension),
        b'\r' => return Ok(ChunkedState::SizeLf),
        _ => return Err("Invalid chunk size line: Invalid Size"),
    }
    Ok(ChunkedState::Size)
}

fn read_size_lws(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\t') | Some(b' ') => Ok(ChunkedState::SizeLws),
        Some(b';') => Ok(ChunkedState::Extension),
        Some(b'\r') => Ok(ChunkedState::SizeLf),
        Some(_) => Err("Invalid chunk size linear white space"),
    }
}

fn read_extension(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::SizeLf),
        Some(_) => Ok(ChunkedState::Extension),
    }
}

fn read_size_lf(input: &[u8], at: &mut usize, size: u64) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => {
            if size == 0 {
                Ok(ChunkedState::EndCr)
            } else {
                Ok(ChunkedState::Body)
            }
        }
        Some(_) => Err("Invalid chunk size LF"),
    }
}

fn read_body(
    input: &[u8],
    at: &mut usize,
    rem: &mut u64,
    body: &mut Vec<u8>,
) -> Result<ChunkedState, &'static str> {
    // cap remaining bytes at the max capacity of usize
    let rem_cap = if *rem > usize::MAX as u64 { usize::MAX } else { *rem as usize };

    let to_read = rem_cap;
    let left = input.len() - *at;
    let count = if to_read < left { to_read } else { left };

    if count == 0 {
        *rem = 0;
        return Err("end of file before message length reached");
    }
    body.extend_from_slice(&input[*at..*at + count]);
    *at += count;
    *rem -= count as u64;

    if *rem > 0 {
        Ok(ChunkedState::Body)
    } else {
        Ok(ChunkedState::BodyCr)
    }
}

fn read_body_cr(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::BodyLf),
        Some(_) => Err("Invalid chunk body CR"),
    }
}

fn read_body_lf(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => Ok(ChunkedState::Size),
        Some(_) => Err("Invalid chunk body LF"),
    }
}

fn read_trailer(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::TrailerLf),
        Some(_) => Ok(ChunkedState::Trailer),
    }
}

fn read_trailer_lf(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => Ok(ChunkedState::EndCr),
        Some(_) => Err("Invalid trailer end LF"),
    }
}

fn read_end_cr(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\r') => Ok(ChunkedState::EndLf),
        Some(_) => Ok(ChunkedState::Trailer),
    }
}

fn read_end_lf(input: &[u8], at: &mut usize) -> Result<ChunkedState, &'static str> {
    match byte(input, at) {
        None => Err(EOF),
        Some(b'\n') => Ok(ChunkedState::End),
        Some(_) => Err("Invalid chunk end LF"),
    }
}

fn step(
    state: ChunkedState,
    input: &[u8],
    at: &mut usize,
    size: &mut u64,
    body: &mut Vec<u8>,
) -> Result<ChunkedState, &'static str> {
    match state {
        ChunkedState::Size => read_size(input, at, size),
        ChunkedState::SizeLws => read_size_lws(input, at),
        ChunkedState::Extension => read_extension(input, at),
        ChunkedState::SizeLf => read_size_lf(input, at, *size),
        ChunkedState::Body => read_body(input, at, size, body),
        ChunkedState::BodyCr => read_body_cr(input, at),
        ChunkedState::BodyLf => read_body_lf(input, at),
        ChunkedState::Trailer => read_trailer(input, at),
        ChunkedState::TrailerLf => read_trailer_lf(input, at),
        ChunkedState::EndCr => read_end_cr(input, at),
        ChunkedState::EndLf => read_end_lf(input, at),
        ChunkedState::End => Ok(ChunkedState::End),
    }
}

fn main() {
    let arguments: Vec<String> = env::args().collect();
    if arguments.len() != 2 {
        eprintln!("chunked FILE");
        process::exit(2);
    }
    let mut input: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    match File::open(&arguments[1]) {
        Ok(mut file) => loop {
            let n = file.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            input.extend_from_slice(&chunk[..n]);
        },
        Err(_) => {
            eprintln!("cannot open {}", arguments[1]);
            process::exit(2);
        }
    }

    let mut state = ChunkedState::Size;
    let mut size = 0u64;
    let mut at = 0usize;
    let mut body: Vec<u8> = Vec::new();
    while state != ChunkedState::End {
        match step(state, &input, &mut at, &mut size, &mut body) {
            Ok(next) => state = next,
            Err(reason) => {
                println!("error: {}", reason);
                process::exit(1);
            }
        }
    }
    println!("body: {} bytes, left after it: {} bytes", body.len(), input.len() - at);
}
