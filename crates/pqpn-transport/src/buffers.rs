//! Large buffers that are used in turn.

use std::collections::VecDeque;

use bytes::BytesMut;

/// How many buffers are kept.
const BUFFERS: usize = 16;

/// Buffers whose contents were passed on and may still be in use, the oldest first.
///
/// Allocating a large buffer for each use is slow: the allocator tends to return the
/// memory to the system, which clears it before it hands it out again.
#[derive(Debug, Default)]
pub(crate) struct BufferRing(VecDeque<BytesMut>);

impl BufferRing {
    /// An empty buffer with space for `size` bytes: the oldest one if nothing uses its
    /// contents any more, or else a new one.
    pub(crate) fn take(&mut self, size: usize) -> BytesMut {
        let reusable = self
            .0
            .front_mut()
            .is_some_and(|oldest| oldest.try_reclaim(size));
        let spare = if reusable { self.0.pop_front() } else { None };
        spare.unwrap_or_else(|| BytesMut::with_capacity(size))
    }

    /// Free the memory.
    pub(crate) fn clear(&mut self) {
        self.0 = VecDeque::new();
    }

    /// Keep what is left of a buffer after its contents were split off.
    pub(crate) fn put(&mut self, mut buffer: BytesMut) {
        buffer.clear();
        self.0.push_back(buffer);
        // The memory of the oldest is freed when its contents are no longer in use.
        if self.0.len() > BUFFERS {
            self.0.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn buffers_are_used_in_turn_but_not_while_in_use() {
        const SIZE: usize = 100_000;
        let mut ring = BufferRing::default();
        let fill = |ring: &mut BufferRing, n: u8| {
            let mut buffer = ring.take(SIZE);
            assert!(buffer.is_empty() && buffer.capacity() >= SIZE);
            buffer.resize(SIZE, n);
            let contents = buffer.split().freeze();
            ring.put(buffer);
            contents
        };
        // Ten are always in use, as if the receiver were slow.
        let mut in_use = VecDeque::new();
        let mut seen = HashSet::new();
        for n in 0..200 {
            let contents = fill(&mut ring, n);
            seen.insert(contents.as_ptr().addr());
            in_use.push_back((n, contents));
            if in_use.len() > 10 {
                let (n, contents) = in_use.pop_front().unwrap();
                assert!(contents.iter().all(|b| *b == n), "overwritten");
            }
        }
        assert!(seen.len() <= BUFFERS, "{}", seen.len());
        // If more are in use than are kept, it goes on with new ones.
        let held: Vec<_> = (0..40).map(|n| fill(&mut ring, n)).collect();
        assert!((0..).zip(&held).all(|(n, c)| c.iter().all(|b| *b == n)));
        assert_eq!(ring.0.len(), BUFFERS);
    }
}
