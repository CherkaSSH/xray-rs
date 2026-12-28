//! Two-generation replay protection for authenticated request IDs and salts.

use std::{
    collections::HashSet,
    sync::Mutex,
    time::{Duration, Instant},
};

struct Generations {
    current: HashSet<Box<[u8]>>,
    previous: HashSet<Box<[u8]>>,
    last_rotation: Instant,
}

/// The preceding generation protects keys seen just before a rotation.
pub struct ReplayFilter {
    window: Duration,
    generations: Mutex<Generations>,
}

impl ReplayFilter {
    pub fn NewMapFilter(window: Duration) -> Self {
        Self {
            window,
            generations: Mutex::new(Generations {
                current: HashSet::new(),
                previous: HashSet::new(),
                last_rotation: Instant::now(),
            }),
        }
    }

    /// Atomically record a fresh key. Duplicates do not refresh their lifetime.
    #[must_use]
    pub fn Check(&self, key: &[u8]) -> bool {
        let mut state = self.generations.lock().unwrap_or_else(|e| e.into_inner());
        state.check(key, self.window, Instant::now())
    }
}

impl Generations {
    fn check(&mut self, key: &[u8], window: Duration, now: Instant) -> bool {
        if now.duration_since(self.last_rotation) >= window {
            std::mem::swap(&mut self.current, &mut self.previous);
            self.current.clear();
            self.last_rotation = now;
        }
        if self.previous.contains(key) || self.current.contains(key) {
            return false;
        }
        self.current.insert(key.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_filter() {
        let filter = ReplayFilter::NewMapFilter(Duration::from_secs(120));
        let mut sample = [0; 16];
        assert!(filter.Check(&sample));
        assert!(!filter.Check(&sample));
        sample[0] += 1;
        assert!(filter.Check(&sample));
    }

    #[test]
    fn previous_window_is_retained_once() {
        let window = Duration::from_secs(1);
        let filter = ReplayFilter::NewMapFilter(window);
        let mut state = filter.generations.lock().unwrap();
        let start = state.last_rotation;
        assert!(state.check(b"a", window, start));
        assert!(!state.check(b"a", window, start + window));
        assert!(state.check(b"b", window, start + window));
        assert!(state.check(b"a", window, start + window * 2));
        assert!(!state.check(b"b", window, start + window * 2));
    }

    #[test]
    fn only_one_concurrent_attempt_is_fresh() {
        let filter = ReplayFilter::NewMapFilter(Duration::from_secs(120));
        std::thread::scope(|scope| {
            let attempts: [_; 8] = std::array::from_fn(|_| scope.spawn(|| filter.Check(b"salt")));
            let accepted = attempts
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|&fresh| fresh)
                .count();
            assert_eq!(accepted, 1);
        });
    }
}
