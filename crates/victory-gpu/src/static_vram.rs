//! Allocation lifetimes for explicitly opted-in, CPU-initialized static buffers.

use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
pub(crate) struct Pool {
    pub(crate) name: Arc<str>,
    pub(crate) active: AtomicBool,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

#[derive(Default)]
struct Ranges(BTreeMap<usize, Arc<Pool>>);

impl Ranges {
    fn insert(&mut self, at: usize, len: usize, name: Arc<str>) -> bool {
        let Some(end) = at.checked_add(len).filter(|_| at != 0 && len != 0) else {
            return false;
        };
        if self
            .0
            .range(..end)
            .next_back()
            .is_some_and(|(_, p)| p.end > at)
        {
            return false;
        }
        self.0.insert(
            at,
            Arc::new(Pool {
                name,
                start: at,
                active: AtomicBool::new(true),
                end,
            }),
        );
        true
    }

    fn containing(&self, at: usize, len: usize) -> Option<Arc<Pool>> {
        let (_, pool) = self.0.range(..=at).next_back()?;
        (len != 0 && at.checked_add(len)? <= pool.end).then(|| pool.clone())
    }

    fn forget(&mut self, at: usize, len: usize) {
        self.0.retain(|&start, pool| {
            let hit = if len == 0 {
                start == at
            } else {
                at < pool.end && start < at.saturating_add(len)
            };
            if hit {
                pool.active.store(false, Ordering::Release);
            }
            !hit
        });
    }
}

#[cfg(windows)]
static POOLS: RwLock<Ranges> = RwLock::new(Ranges(BTreeMap::new()));
#[cfg(windows)]
static ENABLED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
pub fn register_static_vram(at: usize, len: usize, name: Arc<str>) -> bool {
    if !POOLS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(at, len, name.clone())
    {
        return false;
    }
    ENABLED.store(true, Ordering::Release);
    tracing::info!(base = format_args!("{at:#x}"), bytes = len, pool = %name, "registered static VRAM pool");
    true
}

#[cfg(windows)]
pub(crate) fn containing(at: u64, len: u64) -> Option<Arc<Pool>> {
    if !ENABLED.load(Ordering::Acquire) {
        return None;
    }
    POOLS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .containing(at as usize, len as usize)
}

#[cfg(windows)]
pub(crate) fn forget(at: usize, len: usize) {
    if ENABLED.load(Ordering::Acquire) {
        POOLS
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .forget(at, len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_exact_and_remapping_invalidates_existing_copies() {
        let mut ranges = Ranges::default();
        assert!(ranges.insert(0x10000, 0x3000, "one".into()));
        assert!(ranges.insert(0x13000, 0x1000, "two".into()));
        assert!(!ranges.insert(0x12fff, 2, "overlap".into()));
        assert!(!ranges.insert(usize::MAX, 2, "wrap".into()));
        assert!(!ranges.insert(0x14000, 0, "empty".into()));
        assert!(ranges.containing(0x12fff, 2).is_none());
        let old = ranges.containing(0x10000, 0x3000).unwrap();
        assert_eq!((&*old.name, old.start, old.end), ("one", 0x10000, 0x13000));
        ranges.forget(0x11000, 0x1000);
        assert!(!old.active.load(Ordering::Acquire));
        assert!(ranges.containing(0x10000, 1).is_none());
        assert!(ranges.containing(0x13000, 1).is_some());
        ranges.forget(0x13000, 0);
        assert!(ranges.containing(0x13000, 1).is_none());
    }
}
