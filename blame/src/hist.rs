//! Histograms of waits, as the run-queue programs keep them (a quarter of a
//! power of two per bucket), and how they are summed up and shown: for
//! `blame top` and `blame slow`.

use blame_common::{RUNQ_BUCKETS, runq_bucket_range_us};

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

impl Summary {
    pub fn render(&self) -> String {
        let mut notes = String::new();
        if self.p999_us.is_none() && self.samples > 0 {
            notes += &format!(
                "  (p99.9 needs {} samples, p99 {})",
                min_samples(1000),
                min_samples(100)
            );
        }
        if self.in_overflow {
            notes += "  (overflow bucket: values are lower bounds)";
        }
        format!(
            "runq    samples={} p50_us={} p99_us={} p999_us={} max_us={}{notes}",
            self.samples,
            self.p50_us,
            fmt_opt(self.p99_us, |v| v.to_string()),
            fmt_opt(self.p999_us, |v| v.to_string()),
            self.max_us
        )
    }
}

/// Samples needed before the percentile that leaves 1/`per` of them above it
/// is reported.
const fn min_samples(per: u64) -> u64 {
    TAIL_SAMPLES_MIN * per
}

/// The value below which `fraction` of the samples lie.
fn percentile(hist: &Hist, samples: u64, fraction: f64) -> u64 {
    let rank = fraction * samples as f64;
    let mut below = 0u64;
    for (k, &count) in hist.iter().enumerate() {
        if count == 0 {
            continue;
        }
        if (below + count) as f64 >= rank {
            let (lo, hi) = runq_bucket_range_us(k as u32);
            let Some(hi) = hi else { return lo };
            let into = ((rank - below as f64) / count as f64).clamp(0.0, 1.0);
            return (lo as f64 + (hi - lo) as f64 * into).round() as u64;
        }
        below += count;
    }
    0
}

pub fn summary(hist: &Hist) -> Summary {
    let samples: u64 = hist.iter().sum();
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
        (samples >= min_samples(per)).then(|| percentile(hist, samples, 1.0 - 1.0 / per as f64))
    };
    let max_bucket = hist.iter().rposition(|&count| count > 0).unwrap_or(0);
    let (lo, hi) = runq_bucket_range_us(max_bucket as u32);
    Summary {
        samples,
        p50_us: percentile(hist, samples, 0.5),
        p99_us: tail(100),
        p999_us: tail(1000),
        max_us: hi.unwrap_or(lo),
        in_overflow: hi.is_none(),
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
        assert!(s.render().contains("p999_us=-"));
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
        assert!(s.render().contains("lower bounds"));
    }

    #[test]
    fn window_delta_never_underflows() {
        let d = delta(&hist(&[(2, 5)]), &hist(&[(2, 7)]));
        assert_eq!(d[2], 0);
    }
}
