//! Dedicated single-threaded Tokio worker pool for cache-affine data-plane tasks.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::runtime::{Builder, Handle};
use tokio::sync::oneshot;

struct Worker {
    handle: Handle,
    _shutdown: oneshot::Sender<()>,
}

/// Pool of single-threaded Tokio runtimes, one per OS thread.
///
/// Pinning a connection's `h2` driver, writer, reader, and paired TUN device
/// onto a single worker keeps buffers L1/L2-hot on one core and eliminates
/// cross-core task migrations.
pub struct WorkerPool {
    workers: Vec<Worker>,
    next: AtomicUsize,
}

impl WorkerPool {
    /// Spawn `count` (clamped to `>= 1`) single-threaded Tokio worker threads.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if spawning an OS thread or building a Tokio
    /// runtime fails.
    pub fn new(count: usize) -> std::io::Result<Self> {
        let count = count.max(1);
        let mut workers = Vec::with_capacity(count);
        for i in 0..count {
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<std::io::Result<Handle>>(1);
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            std::thread::Builder::new()
                .name(format!("pqpn-worker-{i}"))
                .spawn(move || {
                    let rt = match Builder::new_current_thread().enable_all().build() {
                        Ok(rt) => rt,
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                            return;
                        }
                    };
                    if ready_tx.send(Ok(rt.handle().clone())).is_err() {
                        return;
                    }
                    rt.block_on(async {
                        let _ = shutdown_rx.await;
                    });
                })?;
            let handle = ready_rx.recv().map_err(|_| {
                std::io::Error::other("worker thread exited before initialization")
            })??;
            workers.push(Worker {
                handle,
                _shutdown: shutdown_tx,
            });
        }
        Ok(Self {
            workers,
            next: AtomicUsize::new(0),
        })
    }

    /// Default number of gateway connection workers (`1..=8` based on available
    /// parallelism).
    #[must_use]
    pub fn default_server_workers() -> usize {
        std::thread::available_parallelism().map_or(4, |n| n.get().clamp(1, 8))
    }

    /// Number of worker threads in the pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.workers.len()
    }

    /// Returns `true` if the pool has no workers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    /// Runtime handle for worker `idx` (wrapping modulo `len()`).
    #[must_use]
    pub fn handle(&self, idx: usize) -> &Handle {
        &self.workers[idx % self.workers.len()].handle
    }

    /// Spawn `fut` onto worker `idx`.
    pub fn spawn_on<F>(&self, idx: usize, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle(idx).spawn(fut)
    }

    /// Spawn `fut` onto the next worker in round-robin order.
    pub fn spawn_rr<F>(&self, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let idx = self.next.fetch_add(1, Ordering::Relaxed);
        self.spawn_on(idx, fut)
    }
}

impl fmt::Debug for WorkerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerPool")
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn workers_pin_tasks_and_nested_spawns_to_distinct_threads() {
        let pool = WorkerPool::new(2).expect("worker pool");
        assert_eq!(pool.len(), 2);
        assert!(!pool.is_empty());

        let t0 = pool
            .spawn_on(0, async {
                let outer = std::thread::current().id();
                let inner = tokio::spawn(async { std::thread::current().id() })
                    .await
                    .expect("inner");
                (outer, inner)
            })
            .await
            .expect("worker 0");

        let t1 = pool
            .spawn_on(1, async {
                let outer = std::thread::current().id();
                let inner = tokio::spawn(async { std::thread::current().id() })
                    .await
                    .expect("inner");
                (outer, inner)
            })
            .await
            .expect("worker 1");

        assert_eq!(t0.0, t0.1);
        assert_eq!(t1.0, t1.1);
        assert_ne!(t0.0, t1.0);
    }
}
