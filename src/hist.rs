//! Histograms of request latency, as the kernel side keeps them per control
//! group (a quarter of a power of two per bucket), and how they are summed up
//! and shown.

use crate::wire::{RUNQ_BUCKETS, runq_bucket_range_us};

pub type Hist = [u64; RUNQ_BUCKETS as usize];

pub fn delta(current: &Hist, previous: &Hist) -> Hist {
    let mut out = [0u64; RUNQ_BUCKETS as usize];
    for k in 0..out.len() {
        out[k] = current[k].saturating_sub(previous[k]);
    }
    out
}

/// A percentile is reported only when at least this many samples lie beyond
/// it; with fewer, its value moves too much from one window to the next to be
/// read as a number (checked against a known-answer workload: p99.9 from
/// 10,000 samples spread over +-30-60%, from 100,000 over +-3-10%).
const TAIL_SAMPLES_MIN: u64 = 100;

/// Percentiles read off a bucketed histogram, interpolated linearly within
/// the bucket they fall in (buckets are a quarter of a power of two wide).
/// `max_us` is the upper bound of the highest non-empty bucket. A value in the
/// overflow bucket has no upper bound and is reported as that bucket's lower
/// bound.
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub samples: u64,
    pub p50_us: u64,
    /// `None` until enough samples lie beyond it; see [`TAIL_SAMPLES_MIN`].
    pub p99_us: Option<u64>,
    pub p999_us: Option<u64>,
    pub max_us: u64,
    pub in_overflow: bool,
}

/// A percentile for display: `-` when there are too few samples for it.
pub fn fmt_opt(value: Option<u64>, fmt: impl Fn(u64) -> String) -> String {
    value.map_or_else(|| "-".to_string(), fmt)
}

/// Samples needed before the percentile that leaves 1/`per` of them above it
/// is reported.
const fn min_samples(per: u64) -> u64 {
    TAIL_SAMPLES_MIN * per
}

/// The value below which `fraction` of the samples lie, in buckets whose
/// `[lo, hi)` in microseconds `range` says.
fn percentile(
    counts: &[u64],
    range: &impl Fn(usize) -> (u64, Option<u64>),
    samples: u64,
    fraction: f64,
) -> u64 {
    let rank = fraction * samples as f64;
    let mut below = 0u64;
    for (k, &count) in counts.iter().enumerate() {
        if count == 0 {
            continue;
        }
        if (below + count) as f64 >= rank {
            let (lo, hi) = range(k);
            let Some(hi) = hi else { return lo };
            let into = ((rank - below as f64) / count as f64).clamp(0.0, 1.0);
            return (lo as f64 + (hi - lo) as f64 * into).round() as u64;
        }
        below += count;
    }
    0
}

fn summarize(counts: &[u64], range: impl Fn(usize) -> (u64, Option<u64>)) -> Summary {
    let samples: u64 = counts.iter().sum();
    if samples == 0 {
        return Summary {
            samples,
            p50_us: 0,
            p99_us: None,
            p999_us: None,
            max_us: 0,
            in_overflow: false,
        };
    }
    let tail = |per: u64| {
        (samples >= min_samples(per))
            .then(|| percentile(counts, &range, samples, 1.0 - 1.0 / per as f64))
    };
    let max_bucket = counts.iter().rposition(|&count| count > 0).unwrap_or(0);
    let (lo, hi) = range(max_bucket);
    Summary {
        samples,
        p50_us: percentile(counts, &range, samples, 0.5),
        p99_us: tail(100),
        p999_us: tail(1000),
        max_us: hi.unwrap_or(lo),
        in_overflow: hi.is_none(),
    }
}

/// The kernel side's histogram summed up: percentiles within a quarter of
/// the value, and for the longest the upper edge of its bucket.
pub fn summary(hist: &Hist) -> Summary {
    summarize(hist, |k| runq_bucket_range_us(k as u32))
}

/// Buckets of [`Fine`] in a power of two, as a power of two.
const FINE_BITS: u32 = 6;

/// Latencies as the agent keeps them of the requests it is told of: a
/// microsecond a bucket below 64, then buckets a 64th of a power of two
/// wide. A percentile read off it is within 1.6% of the value, where the
/// kernel side's histogram, a quarter of a power of two a bucket, is within
/// a quarter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fine {
    /// As far as the highest bucket that has anything.
    counts: Vec<u64>,
}

fn fine_bucket(us: u64) -> usize {
    if us < 1 << FINE_BITS {
        return us as usize;
    }
    let top = 63 - us.leading_zeros();
    (((top - FINE_BITS + 1) as usize) << FINE_BITS)
        | ((us >> (top - FINE_BITS)) & ((1 << FINE_BITS) - 1)) as usize
}

fn fine_range_us(k: usize) -> (u64, Option<u64>) {
    if k < 1 << FINE_BITS {
        return (k as u64, Some(k as u64 + 1));
    }
    let top = (k >> FINE_BITS) as u32 + FINE_BITS - 1;
    let width = 1u64 << (top - FINE_BITS);
    let lo = (1u64 << top) + (k & ((1 << FINE_BITS) - 1)) as u64 * width;
    (lo, Some(lo.saturating_add(width)))
}

impl Fine {
    pub fn add(&mut self, latency_ns: u64) {
        let k = fine_bucket(latency_ns / 1000);
        if self.counts.len() <= k {
            self.counts.resize(k + 1, 0);
        }
        self.counts[k] += 1;
    }

    pub fn merge(&mut self, other: &Self) {
        if self.counts.len() < other.counts.len() {
            self.counts.resize(other.counts.len(), 0);
        }
        for (mine, theirs) in self.counts.iter_mut().zip(&other.counts) {
            *mine += theirs;
        }
    }

    pub fn samples(&self) -> u64 {
        self.counts.iter().sum()
    }

    /// Summed up, with the longest of the samples, which is known exactly:
    /// no percentile is above it.
    pub fn summary(&self, max_ns: u64) -> Summary {
        let max_us = max_ns / 1000;
        let read = summarize(&self.counts, fine_range_us);
        Summary {
            p50_us: read.p50_us.min(max_us),
            p99_us: read.p99_us.map(|us| us.min(max_us)),
            p999_us: read.p999_us.map(|us| us.min(max_us)),
            max_us,
            in_overflow: false,
            ..read
        }
    }
}

/// Microseconds, in the unit that keeps them short.
pub fn fmt_us(us: u64) -> String {
    match us {
        0..1000 => format!("{us}us"),
        1000..1_000_000 => format!("{:.1}ms", us as f64 / 1e3),
        _ => format!("{:.1}s", us as f64 / 1e6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hist(entries: &[(usize, u64)]) -> Hist {
        let mut h = [0u64; RUNQ_BUCKETS as usize];
        for &(k, count) in entries {
            h[k] = count;
        }
        h
    }

    #[test]
    fn empty_histogram_reports_zero_samples() {
        let s = summary(&hist(&[]));
        assert_eq!(
            (s.samples, s.p50_us, s.p99_us, s.p999_us, s.max_us),
            (0, 0, None, None, 0)
        );
    }

    #[test]
    fn percentiles_interpolate_within_the_bucket() {
        // Bucket 36 is [1024, 1280) us; the median falls halfway into it.
        let s = summary(&hist(&[(36, 200)]));
        assert_eq!(s.p50_us, 1152);
        assert_eq!(s.max_us, 1280);
        assert!(!s.in_overflow);
    }

    #[test]
    fn tail_percentiles_need_a_hundred_samples_beyond_them() {
        let few = summary(&hist(&[(8, 9_999)]));
        assert_eq!((few.p99_us, few.p999_us), (None, None));
        let s = summary(&hist(&[(8, 9_900), (36, 100)]));
        assert_eq!(s.samples, 10_000);
        assert_eq!(s.p99_us, Some(10)); // the top of bucket 8, [8, 10) us
        assert_eq!(s.p999_us, None);
        // Rank 99,900 is the last sample of bucket 20, [64, 80) us.
        let s = summary(&hist(&[(8, 99_000), (20, 900), (36, 100)]));
        assert_eq!(s.p999_us, Some(80));
    }

    #[test]
    fn overflow_bucket_is_reported_as_a_lower_bound_and_flagged() {
        let last = RUNQ_BUCKETS as usize - 1;
        let s = summary(&hist(&[(3, 1), (last, 1)]));
        assert_eq!(s.max_us, 1 << 25);
        assert!(s.in_overflow);
    }

    #[test]
    fn fine_buckets_follow_each_other_and_hold_what_is_put_in_them() {
        let mut next = 0;
        for k in 0..2000 {
            let (lo, hi) = fine_range_us(k);
            assert_eq!(lo, next, "bucket {k}");
            next = hi.unwrap();
            assert_eq!(fine_bucket(lo), k);
            assert_eq!(fine_bucket(next - 1), k);
            // No wider than a 64th of where it begins.
            assert!((next - lo) * 64 <= lo.max(64), "bucket {k}");
        }
        assert_eq!(fine_bucket(u64::MAX), fine_bucket(u64::MAX - 1));
    }

    #[test]
    fn a_fine_percentile_is_close_and_never_above_the_longest() {
        // Requests that all take about as long, where the kernel side's
        // buckets are furthest off: 20.5 to 21.5 ms.
        let mut fine = Fine::default();
        let mut coarse = [0u64; RUNQ_BUCKETS as usize];
        let samples: Vec<u64> = (0..20_000u64).map(|i| 20_500_000 + i * 50).collect();
        for ns in &samples {
            fine.add(*ns);
            coarse[crate::wire::runq_bucket(*ns) as usize] += 1;
        }
        let max_ns = *samples.last().unwrap();
        let s = fine.summary(max_ns);
        let within = |us: u64, exact_ns: u64| (us as f64 * 1e3 / exact_ns as f64 - 1.0).abs();
        assert!(within(s.p50_us, samples[10_000]) < 0.016, "{s:?}");
        assert!(within(s.p99_us.unwrap(), samples[19_800]) < 0.016, "{s:?}");
        assert!(s.p99_us.unwrap() <= s.max_us && s.max_us == max_ns / 1000);
        // What it is for: the coarse one says a p99 above every request.
        assert!(summary(&coarse).p99_us.unwrap() > max_ns / 1000);

        let mut one = Fine::default();
        one.add(20_480_000);
        assert_eq!(one.summary(20_480_000).p50_us, 20_480);
    }

    #[test]
    fn fine_histograms_add_up() {
        let (mut a, mut b) = (Fine::default(), Fine::default());
        a.add(5_000);
        b.add(70_000_000);
        b.add(5_000);
        a.merge(&b);
        assert_eq!(a.samples(), 3);
        assert_eq!(a.summary(70_000_000).max_us, 70_000);
    }

    #[test]
    fn window_delta_never_underflows() {
        let d = delta(&hist(&[(2, 5)]), &hist(&[(2, 7)]));
        assert_eq!(d[2], 0);
    }
}
