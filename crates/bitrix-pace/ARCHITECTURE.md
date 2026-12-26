# How Pace chooses the congestion window

[Integration guide](GUIDE.md) · [Source](src/lib.rs) · [Testing](CONTRIBUTING.md)

Pace controls how many bytes a QUIC sender may have in flight. Quinn owns packet scheduling, transport, retransmission and ACK processing. The application chooses the controller when configuring Quinn. No wire-format change or negotiation is involved.

## State ownership

`Pace` is a stateless factory. Each `build(now, mtu)` creates an independent `Pacer` with its own window, delivery samples, RTT estimate and mode. Sharing the factory with `Arc` does not share congestion state. `clone_box` copies the current state.

| Callback | Effect |
| --- | --- |
| `on_ack` | Add delivered bytes and the ACK age to this round. Mark application-limited rounds. Grow the window in startup for non-limited ACKs. |
| `on_end_acks` | Close the round if an ACK covers a packet sent since the round started and more than 5 ms have elapsed. |
| `on_congestion_event` | Accumulate lost bytes. A zero-byte signal starts a caution interval. Persistent congestion resets state at the current MTU. |
| `on_mtu_update` | Replace the MTU and enforce the eight-MTU window floor. |
| `window` | Return the current byte limit. |

## Estimator

Each round estimates delivery in bytes per second from acknowledged bytes divided by elapsed time. The RTT sample averages ACK ages, with one vote per callback. The controller stores at most ten accepted rates. Startup and histories shorter than three use the maximum. Otherwise the second highest reduces the impact of one burst. An application-limited or drainage sample enters the history only if it beats the prior estimate.

A lower RTT pulls the baseline halfway toward the sample. In cruise, a rate drop below 90% of the prior estimate can raise the baseline by a quarter of the difference when the sender is active and the round is uncongested. The low RTT observed since refresh limits that increase.

```text
window_bytes = max(8 × MTU, floor(rate_bytes_per_second × base_RTT_seconds × gain) + 4 × MTU)
```

For example, 1,200,000 B/s, a 20 ms baseline, a gain of 1 and a 1,200-byte MTU produce a 28,800-byte window. Startup grows the initial window directly until it first calls this calculation.

## Modes

| Mode | Window policy | Transition |
| --- | --- | --- |
| Start | Start at 32 MTUs. Add non-limited acknowledged bytes. | Enter cruise after three active rounds without a rate increase above 25% of the tracked best, or if loss exceeds 5% and 20 MTUs. |
| Cruise | Probe for two of eight turns. A probe that beats the previous estimate by over 10% keeps its turn. | An active round more than 10 seconds after the last refresh triggers drain. |
| Drain | Use a gain of 0.5 for two rounds. The first can still reflect queued packets. | Take the second RTT as the baseline, reset the refresh clock, resume cruise with gain 1.25. |

In cruise a round is crowded if lost bytes exceed both 2% of delivered plus lost bytes and four MTUs. This starts a five-second caution interval and multiplies the extra gain by 0.7, with a floor of 1. Normal gains of 1.5 during probes and 1.25 otherwise drop to 1.25 and 1.02 divided by the estimated successful-delivery fraction while cautious. The loss estimate smooths samples capped at 30% during cautious non-probe turns.

At a cycle boundary with at least six active non-probe samples, mean RTT below 112% of baseline outside caution increases the extra gain by 25%. Otherwise the extra gain drops by 5%. Its range is 1 to 4.

## Limits

The measurements include ACK timing and scheduling effects. Reordering, delayed ACKs and short transfers can distort the estimates. There is no aggregate rate cap across connections, public tuning interface or guarantee of fairness. The constants above describe this implementation and may change between releases.
