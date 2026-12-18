// SPDX-License-Identifier: Apache-2.0

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Nonce;

/// How far behind the highest accepted nonce a cell may arrive.
///
/// WIRE_FORMAT.md requires a sliding window but does not size it.
pub(crate) const REPLAY_WINDOW: u64 = 2048;

const WORDS: usize = (REPLAY_WINDOW / 64) as usize;

/// The nonce was already accepted, or is too old to tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Replayed;

/// Proof that a nonce passed [`ReplayWindow::check`].
///
/// [`ReplayWindow::mark`] accepts nothing else, so `Epoch::open` cannot record a
/// nonce it forgot to check.
#[derive(Debug)]
#[must_use = "a checked nonce must be marked once its cell authenticates"]
pub(crate) struct Fresh(u64);

/// Which of the last [`REPLAY_WINDOW`] nonces of one epoch were accepted.
///
/// Checking and marking are separate steps because the AEAD runs between them.
/// If a check also recorded the nonce, a forged cell could use up the nonce of
/// a genuine one still in flight.
///
/// Zeroized on drop: WIRE_FORMAT.md asks for that along with the key, and the
/// bitmap is a record of which cells this node received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReplayWindow {
    highest: Option<u64>,
    // A ring: nonce n lives at bit n % REPLAY_WINDOW.
    seen: [u64; WORDS],
}

impl ReplayWindow {
    /// An empty window, which accepts any nonce.
    pub const fn new() -> Self {
        Self {
            highest: None,
            seen: [0; WORDS],
        }
    }

    /// The highest nonce recorded so far.
    pub fn highest(&self) -> Option<Nonce> {
        self.highest.map(Nonce::from_u64)
    }

    /// Decides whether a nonce is new, without recording it.
    pub fn check(&self, nonce: Nonce) -> Result<Fresh, Replayed> {
        let nonce = nonce.as_u64();
        match self.highest {
            Some(highest) if nonce <= highest => {
                let (word, bit) = position(nonce);
                if highest - nonce >= REPLAY_WINDOW || self.seen[word] & bit != 0 {
                    Err(Replayed)
                } else {
                    Ok(Fresh(nonce))
                }
            }
            _ => Ok(Fresh(nonce)),
        }
    }

    /// Records a nonce whose cell authenticated.
    ///
    /// Does nothing if the window has since moved past it.
    pub fn mark(&mut self, fresh: Fresh) {
        let Fresh(nonce) = fresh;
        match self.highest {
            Some(highest) if nonce <= highest => {
                if highest - nonce >= REPLAY_WINDOW {
                    return;
                }
            }
            Some(highest) if nonce - highest < REPLAY_WINDOW => {
                // The ring positions the window slides onto still hold bits
                // from one lap ago.
                for skipped in highest + 1..nonce {
                    let (word, bit) = position(skipped);
                    self.seen[word] &= !bit;
                }
                self.highest = Some(nonce);
            }
            _ => {
                self.seen = [0; WORDS];
                self.highest = Some(nonce);
            }
        }
        let (word, bit) = position(nonce);
        self.seen[word] |= bit;
    }
}

impl Drop for ReplayWindow {
    fn drop(&mut self) {
        self.highest.zeroize();
        self.seen.zeroize();
    }
}

impl ZeroizeOnDrop for ReplayWindow {}

const fn position(nonce: u64) -> (usize, u64) {
    let index = nonce % REPLAY_WINDOW;
    ((index / 64) as usize, 1 << (index % 64))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn accept(window: &mut ReplayWindow, nonce: u64) -> bool {
        match window.check(Nonce::from_u64(nonce)) {
            Ok(fresh) => {
                window.mark(fresh);
                true
            }
            Err(Replayed) => false,
        }
    }

    #[test]
    fn window_edge_is_exact() {
        let mut window = ReplayWindow::new();
        assert!(accept(&mut window, 5000));
        assert!(!accept(&mut window, 5000 - REPLAY_WINDOW));
        assert!(accept(&mut window, 5000 - REPLAY_WINDOW + 1));
        assert!(!accept(&mut window, 5000 - REPLAY_WINDOW + 1));
    }

    #[test]
    fn sliding_a_full_lap_forgets_the_old_lap() {
        let mut window = ReplayWindow::new();
        assert!(accept(&mut window, 10));
        // Same ring position as 10, one lap later.
        assert!(accept(&mut window, 10 + REPLAY_WINDOW));
        // Its neighbours, whose positions were never set.
        assert!(accept(&mut window, 11 + REPLAY_WINDOW));
        assert!(accept(&mut window, 9 + REPLAY_WINDOW));
    }

    #[test]
    fn marking_behind_the_window_is_ignored() {
        let mut window = ReplayWindow::new();
        let stale = window.check(Nonce::from_u64(3)).unwrap();
        assert!(accept(&mut window, 3 + REPLAY_WINDOW + 7));
        let before = window.clone();
        window.mark(stale);
        assert_eq!(window, before);
    }

    /// The ring must agree with the obvious implementation, a set of every
    /// accepted nonce, on a walk that mixes small steps, jumps and old nonces.
    #[test]
    fn ring_matches_a_set_model() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut window = ReplayWindow::new();
        let mut seen = BTreeSet::new();
        let mut highest = 0u64;
        for step in 0..50_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let nonce = match state % 8 {
                0 => highest + state / 8 % 5000,
                1..=3 => highest + state / 8 % 4,
                _ => highest.saturating_sub(state / 8 % 2200),
            };
            let expected = if step == 0 {
                true
            } else {
                nonce > highest || (highest - nonce < REPLAY_WINDOW && !seen.contains(&nonce))
            };
            assert_eq!(accept(&mut window, nonce), expected, "step {step}");
            if expected {
                seen.insert(nonce);
                highest = highest.max(nonce);
            }
            assert_eq!(window.highest(), Some(Nonce::from_u64(highest)));
        }
    }
}
