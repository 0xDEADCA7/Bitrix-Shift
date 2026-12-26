# Use Pace with Quinn

[Overview](README.md) · [Controller internals](ARCHITECTURE.md) · [Development](CONTRIBUTING.md)

## 1. Add the crate

Use a Rust toolchain supporting edition 2024 and the dependencies in the lockfile. In a Quinn 0.11 application next to the library checkout, run the following command.

```sh
cargo add --path ../bitrix-pace
```

For a vendored copy, replace the path with the directory containing the library manifest. Keep Quinn and the controller on compatible versions of `quinn-proto`. The library disables the default features on its direct dependency. Your application still chooses its runtime and TLS provider.

## 2. Configure the sender

This helper modifies an existing transport so your stream limits, timeouts and keepalive settings survive.

```rust
use std::sync::Arc;
use bitrix_pace::Pace;
use quinn::{ClientConfig, ServerConfig, TransportConfig};

fn install_pace(
    mut transport: TransportConfig,
    client: &mut ClientConfig,
    server: &mut ServerConfig,
) {
    transport.congestion_controller_factory(Arc::new(Pace));
    let transport = Arc::new(transport);
    client.transport_config(transport.clone());
    server.transport_config(transport);
}
```

Call the helper before installing the endpoint configurations. For a client-only or server-only program keep the relevant assignment. The sender controls congestion in its direction. If a client downloads from a server, install Pace on the server to affect the bulk response. A peer can use another controller.

## 3. Check behavior

1. Open a new connection and transfer a file large enough to last several refresh intervals.
2. Keep the payload, path, MTU and number of flows fixed. Compare against a run using the original transport configuration.
3. Record elapsed time, verified payload bytes, RTT under load and lost packets. Repeat with a competing flow, varying delay and a short transfer.
4. To revert, restore the original transport configuration and reconnect. Existing connections retain their controllers.

A higher sender window may make little difference when storage, receiver flow control or application scheduling limits throughput. A larger window can also increase queueing delay. Report both throughput and latency when evaluating a change.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The factory trait bound fails | Run `cargo tree -d` and check for incompatible copies of `quinn-proto`. |
| No change in a download | Verify the sender uses the new configuration and that the connection was opened afterward. |
| Unexpected dips during long transfers | Compare the timing with the two-round baseline refresh and check competing traffic. |
| No change for another transport | Only QUIC connections using this factory run Pace. Other network stacks retain their own controls. |
