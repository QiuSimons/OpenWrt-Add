//! Test-only timing summaries. Median rounds down to whole ns; P90 uses nearest rank.

pub(crate) fn median_p90(samples: &mut [u128]) -> (u128, u128) {
    assert!(!samples.is_empty(), "benchmark collected no samples");
    samples.sort_unstable();
    let n = samples.len();
    let median = samples[(n - 1) / 2].midpoint(samples[n / 2]);
    let p90 = samples[n - 1 - n / 10];
    (median, p90)
}

#[test]
fn timing_summary_handles_odd_even_and_exact_percentile_ranks() {
    assert_eq!(median_p90(&mut [4]), (4, 4));
    assert_eq!(median_p90(&mut [100, 2, 3]), (3, 100));
    assert_eq!(median_p90(&mut [23, 1, 10, 5]), (7, 23));
    assert_eq!(median_p90(&mut [u128::MAX; 2]), (u128::MAX, u128::MAX));
    for (n, median, p90) in [(10, 5, 9), (16, 8, 15), (32, 16, 29), (1000, 500, 900)] {
        let mut values: Vec<_> = (1..=n).rev().collect();
        assert_eq!(median_p90(&mut values), (median, p90));
    }
}
