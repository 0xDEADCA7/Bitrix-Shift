# bitrix-pace

A QUIC congestion controller extracted from Bitrix. Implements the Quinn 0.11 ControllerFactory interface. The crate depends only on quinn-proto and the Rust standard library.

[Integration guide](GUIDE.md) · [Architecture](ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md)

## Integration

With Quinn 0.11 in your application, run `cargo add --path ../bitrix-pace`. Configure the transport before opening connections.

```rust
let mut transport = quinn::TransportConfig::default();
transport.congestion_controller_factory(std::sync::Arc::new(bitrix_pace::Pace));
// Install transport on your Quinn client or server configuration.
```

The controller starts at 32 MTUs, samples delivered bytes and round-trip time, and periodically drains its queue to refresh the baseline latency. It probes for extra capacity and responds to loss and congestion signals. Application-limited rounds contribute to the rate history only when they beat the current estimate.

Run `cargo test --locked` for startup, rate filtering, loss thresholds, baseline refresh and MTU reset tests. Test throughput, latency and fairness on your own links before deployment. This crate handles congestion control only. Bitrix retains file framing, peer discovery and encryption.
