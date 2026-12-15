//! Sliding-window anti-replay protection for 64-bit packet counters.

use crate::error::{Error, Result};

/// Window width in packets (128 bits).
const WINDOW_SIZE: u64 = 128;

/// Tracks seen 64-bit packet counters using a 128-packet sliding bitmap.
///
/// Out-of-order packets within `[highest - 127, highest]` are accepted once;
/// duplicates and packets older than the window are rejected.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    initialized: bool,
    highest: u64,
    bitmap: u128,
}

impl ReplayWindow {
    /// Create a fresh empty replay window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: 0,
        }
    }

    /// Check whether `counter` is acceptable without advancing the window.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayDetected`] if `counter` was already seen or is
    /// older than the window.
    pub fn check(&self, counter: u64) -> Result<()> {
        if !self.initialized || counter > self.highest {
            return Ok(());
        }
        let diff = self.highest - counter;
        if diff >= WINDOW_SIZE {
            return Err(Error::ReplayDetected);
        }
        if (self.bitmap & (1u128 << diff)) != 0 {
            return Err(Error::ReplayDetected);
        }
        Ok(())
    }

    /// Record `counter` as seen after AEAD authentication succeeds.
    ///
    /// Callers must call [`check`](Self::check) before decryption and
    /// `accept` only after authentication succeeds so unauthenticated packets
    /// cannot advance the window.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayDetected`] if `counter` is already marked or stale.
    pub fn accept(&mut self, counter: u64) -> Result<()> {
        self.check(counter)?;
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            self.bitmap = 1;
            return Ok(());
        }
        if counter > self.highest {
            let shift = counter - self.highest;
            self.bitmap = if shift >= WINDOW_SIZE {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = counter;
        } else {
            let diff = self.highest - counter;
            self.bitmap |= 1u128 << diff;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_in_order_and_out_of_order_once() {
        let mut w = ReplayWindow::new();
        assert!(w.accept(0).is_ok());
        assert!(w.accept(0).is_err());
        assert!(w.accept(5).is_ok());
        assert!(w.accept(3).is_ok());
        assert!(w.accept(3).is_err());
        assert!(w.accept(127).is_ok());
        assert!(w.accept(1).is_ok());
        assert!(w.accept(200).is_ok());
        assert!(w.accept(72).is_err());
        assert!(w.accept(73).is_ok());
    }
}
