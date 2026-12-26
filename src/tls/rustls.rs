//! TLS through rustls, user side: where in a Rust binary rustls takes in a
//! record's plaintext and is given plaintext to send. The kernel side is
//! `bpf/tls/rustls.h`.
//!
//! The functions are rustls 0.23's: what it is given to send goes through
//! `CommonState::send_appdata_encrypt`, and every record received after the
//! handshake through the `handle` of the state it is then in,
//! `ExpectTraffic` (one for a server and one for a client, for TLS 1.2 and
//! for TLS 1.3). Those are called through a table of methods, so they are
//! functions of their own in every build; the first keeps its symbol in
//! release builds with fat or thin LTO and one codegen unit. rustls 0.22 and
//! older inline it: their binaries are said to be not read.

use crate::runtime::elf::{Elf, find as contains};

/// Where rustls's plaintext is handed over: offsets in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rustls {
    pub received: Vec<u64>,
    pub sent: Vec<u64>,
}

/// A symbol (v0 or legacy mangling) of the method `method` (with its length
/// prefix) of rustls's `common_state::CommonState`.
fn is_common_state(name: &[u8], method: &[u8]) -> bool {
    let name = match contains(name, b".llvm.") {
        Some(at) => &name[..at],
        None => name,
    };
    if name.starts_with(b"_RNvM") {
        contains(name, b"6rustls12common_state").is_some()
            && name.ends_with(&[b"11CommonState".as_slice(), method].concat())
    } else if let Some(rest) = name.strip_prefix(b"_ZN6rustls12common_state11CommonState") {
        rest.strip_prefix(method)
            .and_then(|rest| rest.strip_prefix(b"17h"))
            .is_some_and(|hash| hash.len() == 17 && hash.ends_with(b"E"))
    } else {
        false
    }
}

/// A symbol (v0 or legacy mangling) of the `handle` of `ExpectTraffic`, the
/// state of a connection after its handshake, as rustls's `State`.
fn is_traffic_handle(name: &[u8]) -> bool {
    let name = match contains(name, b".llvm.") {
        Some(at) => &name[..at],
        None => name,
    };
    if name.starts_with(b"_RNvX") {
        contains(name, b"6rustls").is_some()
            && contains(name, b"13ExpectTrafficI").is_some()
            && contains(name, b"12common_state5State").is_some()
            && name.ends_with(b"E6handle")
    } else if name.starts_with(b"_ZN") {
        contains(
            name,
            b"..ExpectTraffic$u20$as$u20$rustls..common_state..State$LT$",
        )
        .is_some()
            && contains(name, b"$GT$6handle17h")
                .is_some_and(|at| name.len() == at + b"$GT$6handle17h".len() + 17)
            && name.ends_with(b"E")
    } else {
        false
    }
}

/// `Ok(None)`: no rustls in the binary. `Err`: rustls whose plaintext cannot
/// be read here, and why.
pub fn find(elf: &Elf) -> Result<Option<Rustls>, String> {
    let received = elf.functions_where(is_traffic_handle);
    let sent = elf.functions_where(|name| is_common_state(name, b"20send_appdata_encrypt"));
    if sent.is_empty()
        && elf
            .functions_where(|name| is_common_state(name, b"23take_received_plaintext"))
            .is_empty()
    {
        if elf
            .functions(&["6rustls", "process_new_packets"])
            .is_empty()
        {
            // No symbol of rustls: none in the program, or a program without
            // its symbols (stripped), which still holds the names rustls
            // logs under. Said then: its connections would be counted as
            // unread with no word on what holds them.
            return match contains(elf.image, b"rustls::common_state") {
                Some(_) => Err(
                    "rustls in a program without its symbols (stripped): where it hands \
                     over plaintext cannot be found"
                        .into(),
                ),
                None => Ok(None),
            };
        }
        return Err(
            "rustls found, but not where 0.23 hands over plaintext: an older rustls, or \
             those functions inlined"
                .into(),
        );
    }
    if sent.is_empty() {
        return Err(
            "rustls found, but not where 0.23 is given plaintext to send: an older rustls, \
             or that function inlined"
                .into(),
        );
    }
    if received.is_empty() {
        return Err(
            "rustls: where it is given plaintext to send found, not where it takes in a record's"
                .into(),
        );
    }
    let offsets = |addrs: Vec<u64>| -> Result<Vec<u64>, String> {
        addrs
            .into_iter()
            .map(|addr| {
                elf.file_offset(addr)
                    .ok_or_else(|| format!("rustls: {addr:#x} not in the file"))
            })
            .collect()
    };
    Ok(Some(Rustls {
        received: offsets(received)?,
        sent: offsets(sent)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_plaintext_is_given_to_send_is_told_by_its_symbol_in_both_manglings() {
        let tx = b"20send_appdata_encrypt".as_slice();
        assert!(is_common_state(
            b"_RNvMNtCs4kD4QdASFI9_6rustls12common_stateNtB2_11CommonState20send_appdata_encrypt.llvm.123",
            tx
        ));
        assert!(is_common_state(
            b"_ZN6rustls12common_state11CommonState20send_appdata_encrypt17h0123456789abcdefE",
            tx
        ));
        assert!(!is_common_state(
            b"_RNvMNtCs4kD4QdASFI9_6rustls12common_stateNtB2_11CommonState19send_some_plaintext",
            tx
        ));
    }

    #[test]
    fn a_record_handler_is_the_traffic_state_s_in_both_manglings() {
        for name in [
            b"_RNvXs7_NtNtCshgeSxElnBUb_6rustls6server5tls13NtB5_13ExpectTrafficINtNtB9_12common_state5StateNtNtB7_11server_conn20ServerConnectionDataE6handle".as_slice(),
            b"_RNvXs4_NtNtCshgeSxElnBUb_6rustls6server5tls12NtB5_13ExpectTrafficINtNtB9_12common_state5StateNtNtB7_11server_conn20ServerConnectionDataE6handle.llvm.77",
            b"_RNvXsg_NtNtCshgeSxElnBUb_6rustls6client5tls13NtB5_13ExpectTrafficINtNtB9_12common_state5StateNtNtB7_11client_conn20ClientConnectionDataE6handle",
            b"_ZN125_$LT$rustls..server..tls13..ExpectTraffic$u20$as$u20$rustls..common_state..State$LT$rustls..server..server_conn..ServerConnectionData$GT$$GT$6handle17h0123456789abcdefE",
        ] {
            assert!(is_traffic_handle(name), "{}", String::from_utf8_lossy(name));
        }
        for name in [
            // Another state of the handshake, another method of this one, and
            // the state of a connection over QUIC.
            b"_RNvXs5_NtNtCshgeSxElnBUb_6rustls6server5tls13NtB5_14ExpectFinishedINtNtB9_12common_state5StateNtNtB7_11server_conn20ServerConnectionDataE6handle".as_slice(),
            b"_RNvXs7_NtNtCshgeSxElnBUb_6rustls6server5tls13NtB5_13ExpectTrafficINtNtB9_12common_state5StateNtNtB7_11server_conn20ServerConnectionDataE22export_keying_material",
            b"_RNvXs8_NtNtCshgeSxElnBUb_6rustls6server5tls13NtB5_17ExpectQuicTrafficINtNtB9_12common_state5StateNtNtB7_11server_conn20ServerConnectionDataE6handle",
            b"_ZN125_$LT$rustls..server..tls13..ExpectFinished$u20$as$u20$rustls..common_state..State$LT$rustls..server..server_conn..ServerConnectionData$GT$$GT$6handle17h0123456789abcdefE",
        ] {
            assert!(!is_traffic_handle(name), "{}", String::from_utf8_lossy(name));
        }
    }
}
