//! Where a tokio task that serves an HTTP/2 stream keeps the stream's id.
//!
//! hyper spawns one task per stream, and the task holds a reference to its
//! stream. Where in the task that is depends on how the compiler laid the
//! future out, so it is found from the tasks themselves: the kernel side
//! sends the first bytes of every task a connection's task spawns, and a
//! position is said to hold in a task when what it has there
//!
//! - is odd (a stream the client opened),
//! - is a stream the frame parser saw the client open on that connection,
//! - is greater than what it held at the same connection's previous spawn.
//!
//! Each position is judged on what it showed itself, over all the tasks
//! looked at, and never on a single one:
//!
//! - One that shows the id it showed at the same connection's previous spawn
//!   is not a task's own stream: two tasks do not serve one stream. hyper's
//!   tasks have such a place, which holds the newest stream of the
//!   connection: odd, open, never going down, and the task's own stream one
//!   time in five.
//! - One that does not hold in a quarter of the tasks in which another does
//!   is not it either: stale memory, something else that happens to be odd.
//!   Not in a single one: the opening of a task's stream may not have been
//!   seen (its record was dropped; the frame parser had not found its place
//!   on a connection older than the agent), and then the true position does
//!   not hold where another may. Ruling a position out for one such task is
//!   what once left only the newest-stream position standing.
//!
//! Positions that pass both are trusted once each has shown enough streams
//! (a stream is an id on a connection: the same ids come up on every
//! connection), more than one id among them, and no other one could still
//! join them. A kind of task in which no
//! position holds, many times in a row, is given up on.

use std::collections::{HashMap, HashSet};

use crate::wire::{TASK_SAMPLE_LEN, TaskSampleEvent};

/// Different streams a position must have shown before it is trusted.
const STREAMS_NEEDED: usize = 8;
/// Different ids there must be among them: a place that holds one value in
/// every task is not a stream's id, on however many connections that value
/// is the id of a stream.
const IDS_NEEDED: usize = 2;
/// Spawns looked at before a kind of task is given up on.
const SAMPLES_MAX: u32 = 256;
/// Spawns in a row in which no position holds a stream id, before a kind of
/// task is taken for one that does not keep one.
const MISSES_MAX: u32 = 8;

/// What was found for one kind of task of one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Two positions that hold the id (the same one twice if there is only one).
    At(u16, u16),
    /// No position holds a stream id: not a task that serves streams.
    Nowhere,
}

/// Times a position may show the id it showed at the connection's previous
/// spawn before it is taken for something else than the task's stream.
const REPEATS_MAX: u32 = 2;
/// A position must hold in all but one in this many of the tasks in which
/// any position does.
const FAILS_ONE_IN: u32 = 4;

#[derive(Default)]
struct Position {
    /// Different streams (connection's task, id) it has shown while holding.
    seen: HashSet<(u64, u32)>,
    /// Different ids among them.
    ids: HashSet<u32>,
    /// Tasks in which it did not hold and another position did.
    fails: u32,
    /// Tasks in which it showed what it showed at the connection's previous spawn.
    repeats: u32,
}

#[derive(Default)]
struct Kind {
    samples: u32,
    /// Positions that have held at least once.
    positions: HashMap<u16, Position>,
    /// (connection task, position) -> the id it held last.
    last: HashMap<(u64, u16), u32>,
    /// Tasks in which some position held.
    held: u32,
    /// Spawns in a row in which no position held.
    misses: u32,
    done: bool,
}

#[derive(Default)]
pub struct Calibrator {
    kinds: HashMap<(u32, u64), Kind>,
}

impl Calibrator {
    /// Look at one new task. `opened` says whether the client opened a
    /// stream on a connection. Returns the verdict once, when it is reached.
    pub fn sample(
        &mut self,
        event: &TaskSampleEvent,
        opened: impl Fn(u64, u32) -> bool,
    ) -> Option<Found> {
        let kind = self.kinds.entry((event.hdr.pid, event.vtable)).or_default();
        if kind.done {
            return None;
        }
        kind.samples += 1;
        let mut holding = Vec::new();
        for at in (0..TASK_SAMPLE_LEN as u16).step_by(4) {
            let from = usize::from(at);
            let value =
                u32::from_ne_bytes(event.mem[from..from + 4].try_into().expect("four bytes"));
            if value & 1 == 0 || !opened(event.conn, value) {
                continue;
            }
            let last = kind.last.get(&(event.parent, at)).copied().unwrap_or(0);
            if value > last {
                holding.push((at, value));
            } else if value == last {
                kind.positions.entry(at).or_default().repeats += 1;
            }
        }
        if holding.is_empty() {
            kind.misses += 1;
        } else {
            kind.misses = 0;
            kind.held += 1;
            for &(at, value) in &holding {
                kind.last.insert((event.parent, at), value);
                let position = kind.positions.entry(at).or_default();
                position.seen.insert((event.parent, value));
                position.ids.insert(value);
            }
            for (at, position) in &mut kind.positions {
                if !holding.iter().any(|(held, _)| held == at) {
                    position.fails += 1;
                }
            }
        }
        let held = kind.held;
        let passes = |position: &Position| {
            position.repeats < REPEATS_MAX && position.fails * FAILS_ONE_IN <= held
        };
        let enough = |position: &Position| {
            position.seen.len() >= STREAMS_NEEDED && position.ids.len() >= IDS_NEEDED
        };
        let mut trusted: Vec<u16> = kind
            .positions
            .iter()
            .filter(|(_, position)| passes(position) && enough(position))
            .map(|(&at, _)| at)
            .collect();
        trusted.sort_unstable();
        // One that passes so far and has not shown enough yet: it may join them.
        let undecided = kind
            .positions
            .values()
            .any(|position| passes(position) && !enough(position));
        let verdict = if kind.misses >= MISSES_MAX {
            Some(Found::Nowhere)
        } else if !trusted.is_empty() && !undecided {
            Some(Found::At(
                trusted[0],
                *trusted.get(1).unwrap_or(&trusted[0]),
            ))
        } else if kind.samples >= SAMPLES_MAX {
            Some(Found::Nowhere)
        } else {
            None
        };
        if verdict.is_some() {
            *kind = Kind {
                done: true,
                ..Kind::default()
            };
        }
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::EventHeader;

    fn task(parent: u64, sid: u32, noise: u32) -> TaskSampleEvent {
        // SAFETY: plain integers and bytes; all zeroes is a valid value.
        let mut event: TaskSampleEvent = unsafe { std::mem::zeroed() };
        let hdr: EventHeader = unsafe { std::mem::zeroed() };
        event.hdr = hdr;
        event.hdr.pid = 42;
        event.vtable = 0x1000;
        event.conn = parent + 100;
        event.parent = parent;
        for (at, value) in [
            (316, sid),
            (380, sid),
            (40, 1),
            (44, noise),
            (48, noise | 1),
            (52, 2 * sid),
        ] {
            event.mem[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        event
    }

    #[test]
    fn the_positions_that_always_hold_the_stream_id_are_found() {
        let mut calibrator = Calibrator::default();
        let opened = |_conn: u64, sid: u32| sid < 1000;
        let mut verdict = None;
        let mut spawns = 0;
        // Two connections, ids going up on each, some refused in between.
        for (parent, sid) in [
            (1, 1),
            (2, 1),
            (1, 3),
            (1, 9),
            (2, 3),
            (1, 11),
            (1, 13),
            (2, 5),
            (1, 21),
            (1, 23),
            (1, 25),
            (1, 27),
        ] {
            spawns += 1;
            verdict = calibrator.sample(&task(parent, sid, spawns * 7919), opened);
            if verdict.is_some() {
                break;
            }
        }
        assert_eq!(verdict, Some(Found::At(316, 380)));
        // Eight different streams were needed, no more.
        assert_eq!(spawns, 8);
        // Decided: later samples of this kind say nothing.
        assert_eq!(calibrator.sample(&task(1, 99, 0), opened), None);
    }

    #[test]
    fn a_kind_of_task_without_a_stream_id_is_given_up_on() {
        let mut calibrator = Calibrator::default();
        // Nothing in it is a stream the client opened.
        for i in 1..MISSES_MAX {
            assert_eq!(
                calibrator.sample(&task(1, 5 + 2 * i, 12345), |_, _| false),
                None
            );
        }
        let verdict = calibrator.sample(&task(1, 99, 12345), |_, _| false);
        assert_eq!(verdict, Some(Found::Nowhere));
    }

    #[test]
    fn the_place_that_holds_the_connections_newest_stream_is_not_taken_for_it() {
        let mut calibrator = Calibrator::default();
        // On each of four connections the first task's stream went by unseen
        // (seen: ids from 3 on), as on connections older than the agent.
        let opened = |_conn: u64, sid: u32| (3..1000).contains(&sid);
        let mut verdict = None;
        // Streams come in threes; every task has the newest of its three at 448.
        'spawns: for batch in 0..40u32 {
            for parent in 1..=4u64 {
                for nth in 0..3u32 {
                    let sid = 1 + 2 * (3 * batch + nth);
                    let mut event = task(parent, sid, batch * 7919);
                    let newest = 1 + 2 * (3 * batch + 2);
                    event.mem[448..452].copy_from_slice(&newest.to_ne_bytes());
                    verdict = calibrator.sample(&event, opened);
                    if verdict.is_some() {
                        break 'spawns;
                    }
                }
            }
        }
        assert_eq!(verdict, Some(Found::At(316, 380)));
    }

    #[test]
    fn a_task_whose_stream_was_not_seen_opening_rules_nothing_out() {
        let mut calibrator = Calibrator::default();
        // The first one's opening went by unseen (seen: ids from 3 on).
        let opened = |_conn: u64, sid: u32| (3..1000).contains(&sid);
        let mut verdict = None;
        for (n, sid) in [1, 3, 5, 7, 9, 11, 13, 15, 17].into_iter().enumerate() {
            verdict = calibrator.sample(&task(1, sid, n as u32 * 7919), opened);
        }
        assert_eq!(verdict, Some(Found::At(316, 380)));
    }

    #[test]
    fn the_same_few_ids_on_many_connections_are_enough() {
        let mut calibrator = Calibrator::default();
        let opened = |_conn: u64, sid: u32| sid < 1000;
        let mut verdict = None;
        let mut spawns = 0;
        // Six connections with four streams each, a connection at a time.
        'spawns: for parent in 1..=6u64 {
            for sid in [1, 3, 5, 7] {
                spawns += 1;
                verdict = calibrator.sample(&task(parent, sid, spawns * 7919), opened);
                if verdict.is_some() {
                    break 'spawns;
                }
            }
        }
        assert_eq!(verdict, Some(Found::At(316, 380)));
        assert_eq!(spawns, 8);
    }

    #[test]
    fn one_id_on_every_connection_places_nothing() {
        let mut calibrator = Calibrator::default();
        let opened = |_conn: u64, sid: u32| sid < 1000;
        // Every connection has one stream, 1: the place that holds it and
        // the one that holds 1 in every task are not told apart.
        for parent in 1..=100u64 {
            assert_eq!(
                calibrator.sample(&task(parent, 1, parent as u32 * 7919), opened),
                None
            );
        }
    }
}
