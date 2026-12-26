# Contributing to bitrix-pace

[Architecture](ARCHITECTURE.md) · [Integration](GUIDE.md)

## Local checks

Use a current stable Rust toolchain with rustfmt and Clippy. Run these commands in the directory containing `Cargo.toml`.

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo doc --locked --no-deps
```

The tests use a synthetic timeline. Once dependencies are cached you may add `--offline` to Cargo test, Clippy and documentation commands. No Bitrix process, live peer or network simulator is required.

## Tests and changes

Start a short-lived branch from `main`. Keep tests with the private state machine in `src/lib.rs`. Add one regression case per behavior change. Use fixed MTUs, byte counts and durations. Derive time from an initial `Instant` and avoid sleeping.

The `sample` helper supplies aggregate round counters and calls the congestion and end-of-ACK callbacks. It skips actual packet processing and per-ACK growth. Use a transport integration test when a change depends on packet order or the Quinn runtime.

| Test area | Boundary worth checking |
| --- | --- |
| Startup | Limited rounds, improvement threshold, stale count |
| Rate estimate | Outliers, duplicate maxima, ten-sample eviction |
| Loss | Byte and fractional thresholds, caution expiry |
| Drain | Refresh period, two-round sequence, updated baseline |
| MTU and resets | Minimum window, reset at the latest MTU, cloned state |

For algorithm changes, include a short evaluation following the [measurement steps](GUIDE.md#3-check-behavior). Describe the path, baseline, sample count and observed tradeoffs. Keep real peer addresses, file names and transfer secrets out of traces.

## Integration checklist

Before merging, review the public factory signature and Quinn compatibility, update the architecture notes for changed thresholds and rerun checks. Commit the lockfile when intentionally changing this repository’s resolved dependencies. Applications consuming this crate resolve dependencies in their own lockfile. Update any vendored copy from the reviewed commit and rerun the consuming application's transport tests.
