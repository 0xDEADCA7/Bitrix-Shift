//! Как быстро слать пакеты.
//!
//! Обычный алгоритм (Cubic) принимает любую потерю за перегрузку и вдвое сбавляет
//! ход, хотя в Wi-Fi и на дальних линиях пакеты теряются и сами. Здесь скорость
//! считается по тому, сколько данных на самом деле доходит за один оборот до
//! собеседника, а перегрузка видна по росту задержки и потерь при ускорении.

use std::{
    any::Any,
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory};

/// Столько замеров скорости помним.
const MEMORY: usize = 10;
/// Как часто проверяем задержку без своей очереди.
const REFRESH: Duration = Duration::from_secs(10);
/// После потерь столько не занимаем очередь роутера.
const CAREFUL: Duration = Duration::from_secs(5);
/// Из скольких оборотов состоит цикл и сколько из них пробуем ускориться.
const CYCLE: u32 = 8;
const PROBE: u32 = 2;

#[derive(Debug, Default)]
pub struct Pace;

impl ControllerFactory for Pace {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Pacer::new(now, mtu))
    }
}

/// Что произошло за один оборот.
#[derive(Clone, Debug)]
struct Round {
    start: Instant,
    done: bool,
    delivered: u64,
    lost: u64,
    rtt: Duration,
    acks: u32,
    /// Отправителю нечего было слать: такой замер ничего не говорит о линии.
    idle: bool,
}

impl Round {
    fn new(start: Instant) -> Self {
        Self {
            start,
            done: false,
            delivered: 0,
            lost: 0,
            rtt: Duration::ZERO,
            acks: 0,
            idle: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    /// Разгон: окно удваивается, пока растёт скорость.
    Start,
    Cruise,
    /// Сбавили ход, чтобы увидеть задержку без очереди.
    Drain(u8),
}

#[derive(Clone, Debug)]
struct Pacer {
    mtu: u64,
    window: u64,
    mode: Mode,
    round: Round,
    /// Байт в секунду за последние обороты.
    rates: VecDeque<f64>,
    /// Задержка линии без очереди.
    base: Option<Duration>,
    /// Самый быстрый оборот с последней проверки.
    low: Duration,
    fresh: Instant,
    best: f64,
    stale: u8,
    turn: u32,
    careful: Option<Instant>,
    /// Потери, которые не проходят и на спокойном ходу.
    noise: f64,
    /// Во сколько раз окно больше расчётного: замеры на неровной линии занижены.
    boost: f64,
    /// Сумма задержек за цикл и число оборотов в ней.
    waits: (Duration, u32),
}

impl Pacer {
    fn new(now: Instant, mtu: u16) -> Self {
        Self {
            mtu: mtu.into(),
            window: 32 * u64::from(mtu),
            mode: Mode::Start,
            round: Round::new(now),
            rates: VecDeque::new(),
            base: None,
            low: Duration::MAX / 4,
            fresh: now,
            best: 0.0,
            stale: 0,
            turn: 0,
            careful: None,
            noise: 0.0,
            boost: 1.0,
            waits: Default::default(),
        }
    }

    /// Лучший замер, кроме одного: пакеты иногда приходят пачкой, и такой оборот
    /// показывает скорость, которой у линии нет.
    fn rate(&self) -> f64 {
        let (mut first, mut second) = (0.0, 0.0);
        for &r in &self.rates {
            if r > first {
                (first, second) = (r, first);
            } else if r > second {
                second = r;
            }
        }
        if self.mode == Mode::Start || self.rates.len() < 3 {
            first
        } else {
            second
        }
    }

    fn floor(&self) -> u64 {
        8 * self.mtu
    }

    /// Окно, при котором в пути `gain` объёмов линии.
    fn fit(&self, gain: f64) -> u64 {
        let base = self
            .base
            .unwrap_or(Duration::from_millis(100))
            .as_secs_f64();
        ((self.rate() * base * gain) as u64 + 4 * self.mtu).max(self.floor())
    }

    fn end_round(&mut self, now: Instant) {
        let r = std::mem::replace(&mut self.round, Round::new(now));
        let took = (now - r.start).as_secs_f64();
        let rate = r.delivered as f64 / took;
        let loss = r.lost as f64 / (r.lost + r.delivered).max(1) as f64;
        // Пара потерянных пакетов в коротком обороте ещё ни о чём не говорит.
        let crowded = loss > 0.02 && r.lost > 4 * self.mtu;
        let rtt = r.rtt / r.acks.max(1);
        let known = self.rate();

        self.low = self.low.min(rtt);
        let most = self.low * 2 + Duration::from_millis(5);
        self.base = Some(match self.base {
            None => rtt,
            // Задержка дрожит, и одному удачному обороту верим наполовину.
            Some(b) if rtt < b => (b + rtt) / 2,
            // Скорость упала, а ответы идут дольше: линия стоит недогруженной.
            Some(b) if self.mode == Mode::Cruise && !r.idle && rate < known * 0.9 && !crowded => {
                (b + (rtt - b) / 4).min(most.max(b))
            }
            Some(b) => b,
        });
        // Замер на сниженном ходу или без данных линию занижает.
        if rate > known || !(r.idle || matches!(self.mode, Mode::Drain(_))) {
            self.rates.push_back(rate);
            if self.rates.len() > MEMORY {
                self.rates.pop_front();
            }
        }

        match self.mode {
            Mode::Start => {
                if rate > self.best * 1.25 {
                    self.best = rate;
                    self.stale = 0;
                } else if !r.idle {
                    self.stale += 1;
                }
                // Разгон переполнил очередь или скорость перестала расти.
                if self.stale >= 3 || (loss > 0.05 && r.lost > 20 * self.mtu) {
                    self.mode = Mode::Cruise;
                    self.turn = PROBE;
                    self.window = self.fit(1.0);
                }
            }
            Mode::Drain(0) => {
                // Первый оборот ещё везёт старую очередь, второй уже чистый.
                self.mode = Mode::Drain(1);
            }
            Mode::Drain(_) => {
                self.base = Some(rtt);
                self.low = rtt;
                self.fresh = now;
                self.mode = Mode::Cruise;
                self.turn = 0;
                self.window = self.fit(1.25);
            }
            Mode::Cruise => {
                let probing = self.turn < PROBE;
                let careful = self.careful.is_some_and(|t| now - t < CAREFUL);
                if crowded {
                    self.careful = Some(now);
                }
                if !probing && careful {
                    self.noise += (loss.min(0.3) - self.noise) / 4.0;
                }
                if crowded {
                    self.boost = (self.boost * 0.7).max(1.0);
                }
                if !probing && !r.idle {
                    self.waits.0 += rtt;
                    self.waits.1 += 1;
                }
                // Линия оказалась быстрее, чем думали: продолжаем ускоряться.
                if !(probing && rate > known * 1.1) {
                    self.turn = (self.turn + 1) % CYCLE;
                }
                // Мы шлём с запасом, и на полной линии он стоял бы в очереди. Очереди нет:
                // линия не заполнена, как бы ни прыгали замеры.
                if self.turn == 0 && self.waits.1 >= CYCLE - PROBE {
                    let (sum, n) = std::mem::take(&mut self.waits);
                    let empty = sum / n < self.base.unwrap_or(sum).mul_f64(1.12);
                    self.boost = if empty && !careful {
                        self.boost * 1.25
                    } else {
                        self.boost * 0.95
                    }
                    .clamp(1.0, 4.0);
                }
                let gain = self.boost
                    * match (self.turn < PROBE, careful || crowded) {
                        (true, false) => 1.5,
                        (false, false) => 1.25,
                        (true, true) => 1.25 / (1.0 - self.noise),
                        (false, true) => 1.02 / (1.0 - self.noise),
                    };
                self.window = self.fit(gain);
                if now - self.fresh > REFRESH && !r.idle {
                    self.mode = Mode::Drain(0);
                    self.window = self.fit(0.5);
                }
            }
        }
    }
}

impl Controller for Pacer {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        _: &RttEstimator,
    ) {
        let r = &mut self.round;
        r.delivered += bytes;
        r.rtt += now - sent;
        r.acks += 1;
        r.idle |= app_limited;
        r.done |= sent >= r.start;
        if self.mode == Mode::Start && !app_limited {
            self.window += bytes;
        }
    }

    fn on_end_acks(&mut self, now: Instant, _: u64, _: bool, _: Option<u64>) {
        // На коротких линиях замер за один оборот слишком шумный.
        if self.round.done && now - self.round.start > Duration::from_millis(5) {
            self.end_round(now);
        }
    }

    fn on_congestion_event(&mut self, now: Instant, _: Instant, blackout: bool, lost: u64) {
        self.round.lost += lost;
        // Роутер сам предупредил о перегрузке.
        if lost == 0 {
            self.careful = Some(now);
        }
        if blackout {
            *self = Self::new(now, self.mtu as u16);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
        self.window = self.window.max(self.floor());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        32 * self.mtu
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_keeps_updated_mtu() {
        let now = Instant::now();
        let mut c = Arc::new(Pace).build(now, 1200);
        assert_eq!(c.window(), 32 * 1200);
        c.on_mtu_update(1400);
        c.on_congestion_event(now, now, true, 1200);
        assert_eq!(c.window(), 32 * 1400);
        assert_eq!(c.clone_box().window(), c.window());
    }

    fn sample(c: &mut Pacer, ms: u64, delivered: u64, lost: u64, idle: bool) {
        let elapsed = Duration::from_millis(ms);
        let now = c.round.start + elapsed;
        c.round.done = true;
        c.round.delivered = delivered;
        c.round.acks = 1;
        c.round.rtt = elapsed;
        c.round.idle = idle;
        if lost > 0 {
            c.on_congestion_event(now, c.round.start, false, lost);
        }
        c.on_end_acks(now, 0, false, None);
    }

    #[test]
    fn startup_needs_three_stale_active_rounds() {
        let mut c = Pacer::new(Instant::now(), 1200);
        sample(&mut c, 20, 24_000, 0, false);
        sample(&mut c, 20, 1_200, 0, true);
        assert_eq!(c.rates.len(), 1);
        for _ in 0..2 {
            sample(&mut c, 20, 24_000, 0, false);
        }
        assert_eq!(c.mode, Mode::Start);
        sample(&mut c, 20, 24_000, 0, false);
        assert_eq!(c.mode, Mode::Cruise);
        assert_eq!(c.window(), 24_000 + 4 * 1200);
    }

    #[test]
    fn cruise_filters_out_a_single_rate_spike() {
        let mut c = Pacer::new(Instant::now(), 1200);
        c.mode = Mode::Cruise;
        for bytes in [24_000, 48_000, 120_000] {
            sample(&mut c, 20, bytes, 0, false);
        }
        assert_eq!(c.rate(), 2_400_000.0);
        // An application-limited round still proves a higher rate is possible.
        sample(&mut c, 20, 60_000, 0, true);
        assert_eq!(c.rate(), 3_000_000.0);
        for _ in 0..MEMORY {
            sample(&mut c, 20, 24_000, 0, false);
        }
        assert_eq!(c.rates.len(), MEMORY);
        assert_eq!(c.rate(), 1_200_000.0);
    }

    #[test]
    fn loss_requires_both_fraction_and_byte_thresholds() {
        let mut c = Pacer::new(Instant::now(), 1200);
        c.mode = Mode::Cruise;
        c.turn = PROBE;
        sample(&mut c, 20, 24_000, 4 * 1200, false);
        assert_eq!(c.careful, None);
        sample(&mut c, 20, 294_000, 6_000, false);
        assert_eq!(c.careful, None);
        sample(&mut c, 20, 24_000, 6_000, false);
        assert_eq!(c.careful, Some(c.round.start));
        assert_eq!(c.window(), 24_480 + 4 * 1200);
    }

    #[test]
    fn drain_uses_second_round_to_refresh_baseline() {
        let mut c = Pacer::new(Instant::now(), 1200);
        c.mode = Mode::Cruise;
        c.round.start += REFRESH;
        sample(&mut c, 20, 24_000, 0, false);
        assert_eq!(c.mode, Mode::Drain(0));
        assert_eq!(c.window(), 12_000 + 4 * 1200);
        sample(&mut c, 30, 12_000, 0, false);
        assert_eq!(c.mode, Mode::Drain(1));
        sample(&mut c, 10, 6_000, 0, false);
        assert_eq!(c.mode, Mode::Cruise);
        assert_eq!(c.base, Some(Duration::from_millis(10)));
        assert_eq!(c.fresh, c.round.start);
        assert_eq!(c.window(), 15_000 + 4 * 1200);
    }
}
