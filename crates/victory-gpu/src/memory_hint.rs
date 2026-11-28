//! Allocation hints for title memory managed through runtime shims.

use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(windows)]
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemoryHint {
    StaticVram(Arc<str>),
    CpuOnly(Arc<str>),
}

#[derive(Debug)]
pub(crate) struct Pool {
    pub(crate) hint: MemoryHint,
    pub(crate) active: AtomicBool,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

#[derive(Default)]
struct Ranges(BTreeMap<usize, Arc<Pool>>);

impl Ranges {
    fn insert(&mut self, at: usize, len: usize, hint: MemoryHint) -> bool {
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
                hint,
                start: at,
                active: AtomicBool::new(true),
                end,
            }),
        );
        true
    }

    fn containing(&self, at: usize, len: usize) -> Option<Arc<Pool>> {
        let (_, pool) = self.0.range(..=at).next_back()?;
        (matches!(pool.hint, MemoryHint::StaticVram(_))
            && len != 0
            && at.checked_add(len)? <= pool.end)
            .then(|| pool.clone())
    }

    fn cpu_only(&self, at: usize, len: usize) -> bool {
        len != 0
            && self
                .0
                .range(..at.saturating_add(len))
                .rev()
                .take_while(|(_, pool)| pool.end > at)
                .any(|(_, pool)| matches!(pool.hint, MemoryHint::CpuOnly(_)))
    }

    fn gpu_window(
        &self,
        mut start: usize,
        mut end: usize,
        from: usize,
        to: usize,
    ) -> Option<(usize, usize)> {
        for (_, pool) in self.0.range(..end).rev() {
            if pool.end <= start {
                break;
            }
            if !matches!(pool.hint, MemoryHint::CpuOnly(_)) {
                continue;
            }
            if pool.end <= from {
                // Keep the same alignment as an ordinary shadow window.
                start = start.max(pool.end.checked_next_multiple_of(1 << 16)?);
            } else if pool.start >= to {
                end = end.min(pool.start);
            } else {
                return None;
            }
        }
        (start <= from && to <= end && start < end).then(|| (start, end - start))
    }

    fn release_cpu_only<T>(&mut self, at: usize, free: impl FnOnce() -> (T, bool)) -> T {
        let (result, freed) = free();
        if freed
            && self
                .0
                .get(&at)
                .is_some_and(|pool| matches!(pool.hint, MemoryHint::CpuOnly(_)))
        {
            self.0.remove(&at);
        }
        result
    }

    fn forget(&mut self, at: usize, len: usize) {
        self.0.retain(|&start, pool| {
            // CPU-only private reservations stay excluded across decommit
            // and recommit. The allocation's release removes the hint.
            let hit = if matches!(pool.hint, MemoryHint::CpuOnly(_)) {
                false
            } else if len == 0 {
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
static CPU_ONLY: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
pub fn register_static_vram(at: usize, len: usize, name: Arc<str>) -> bool {
    register_memory_hint(at, len, MemoryHint::StaticVram(name))
}

#[cfg(windows)]
pub fn register_memory_hint(at: usize, len: usize, hint: MemoryHint) -> bool {
    let mut pools = POOLS.write().unwrap_or_else(|e| e.into_inner());
    if !pools.insert(at, len, hint.clone()) {
        return false;
    }
    ENABLED.store(true, Ordering::Release);
    if matches!(hint, MemoryHint::CpuOnly(_)) {
        CPU_ONLY.store(true, Ordering::Release);
    }
    drop(pools);
    match hint {
        MemoryHint::StaticVram(name) => {
            tracing::info!(base = format_args!("{at:#x}"), bytes = len, pool = %name, "registered static VRAM pool")
        }
        MemoryHint::CpuOnly(name) => {
            tracing::info!(base = format_args!("{at:#x}"), bytes = len, pool = %name, "registered CPU-only pool")
        }
    }
    true
}

#[cfg(windows)]
pub(crate) fn cpu_only(at: u64, len: u64) -> bool {
    CPU_ONLY.load(Ordering::Acquire)
        && POOLS
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cpu_only(at as usize, len as usize)
}

#[cfg(windows)]
pub(crate) fn has_cpu_only() -> bool {
    CPU_ONLY.load(Ordering::Acquire)
}

#[cfg(windows)]
pub(crate) fn gpu_window(window: (u64, u64), from: u64, to: u64) -> Option<(u64, u64)> {
    if !has_cpu_only() {
        return Some(window);
    }
    let (start, len) = window;
    let (start, len) = POOLS.read().unwrap_or_else(|e| e.into_inner()).gpu_window(
        start as usize,
        start.checked_add(len)? as usize,
        from as usize,
        to as usize,
    )?;
    Some((start as u64, len as u64))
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

/// Serialize a release with hint lookups and registrations so a failed
/// release keeps its exclusion and a reused address can take a new hint.
#[cfg(windows)]
pub fn release_cpu_only<T>(at: usize, free: impl FnOnce() -> (T, bool)) -> T {
    if !has_cpu_only() {
        return free().0;
    }
    POOLS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .release_cpu_only(at, free)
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
        assert!(ranges.insert(0x10000, 0x3000, MemoryHint::StaticVram("one".into())));
        assert!(ranges.insert(0x13000, 0x1000, MemoryHint::StaticVram("two".into())));
        assert!(!ranges.insert(0x12fff, 2, MemoryHint::StaticVram("overlap".into())));
        assert!(!ranges.insert(usize::MAX, 2, MemoryHint::StaticVram("wrap".into())));
        assert!(!ranges.insert(0x14000, 0, MemoryHint::StaticVram("empty".into())));
        assert!(ranges.containing(0x12fff, 2).is_none());
        let old = ranges.containing(0x10000, 0x3000).unwrap();
        assert_eq!(old.hint, MemoryHint::StaticVram("one".into()));
        assert_eq!((old.start, old.end), (0x10000, 0x13000));
        ranges.forget(0x11000, 0x1000);
        assert!(!old.active.load(Ordering::Acquire));
        assert!(ranges.containing(0x10000, 1).is_none());
        assert!(ranges.containing(0x13000, 1).is_some());
        ranges.forget(0x13000, 0);
        assert!(ranges.containing(0x13000, 1).is_none());
    }
}

#[cfg(test)]
#[test]
fn cpu_only_excludes_overlapping_ranges_until_release() {
    let mut ranges = Ranges::default();
    assert!(ranges.insert(0x20000, 0x3000, MemoryHint::CpuOnly("scratch".into())));
    assert!(ranges.insert(0x23000, 0x1000, MemoryHint::StaticVram("device".into())));
    assert_eq!(
        ranges.0[&0x20000].hint,
        MemoryHint::CpuOnly("scratch".into())
    );
    assert!(ranges.containing(0x20000, 1).is_none());
    assert!(!ranges.cpu_only(0x10000, 0x10000));
    assert!(ranges.cpu_only(0x1ffff, 2));
    assert!(ranges.cpu_only(0x20000, 0x3000));
    assert!(!ranges.cpu_only(0x23000, 1));
    assert_eq!(
        ranges.gpu_window(0x10000, 0x50000, 0x18000, 0x19000),
        Some((0x10000, 0x10000))
    );
    assert_eq!(
        ranges.gpu_window(0x10000, 0x50000, 0x30000, 0x31000),
        Some((0x30000, 0x20000))
    );
    assert_eq!(ranges.gpu_window(0x10000, 0x50000, 0x1ffff, 0x20001), None);
    ranges.forget(0x21000, 0x1000);
    assert!(ranges.cpu_only(0x21000, 1));
    ranges.release_cpu_only(0x20000, || ((), false));
    assert!(ranges.cpu_only(0x21000, 1));
    ranges.release_cpu_only(0x20000, || ((), true));
    assert!(!ranges.cpu_only(0x21000, 1));
    assert!(ranges.containing(0x23000, 1).is_some());
}

#[cfg(all(windows, test))]
#[test]
fn cpu_only_bypasses_shadow_allocation_and_dirty_tracking() {
    // No GPU device required: these paths must return before trying one.
    let at = 0x7000_0100_0000;
    let len = 0x20000;
    assert!(register_memory_hint(
        at,
        len,
        MemoryHint::CpuOnly("cpu_scratch".into())
    ));
    assert!(crate::shadow::find(at as u64, len as u64).is_none());
    assert!(crate::shadow::find_any(at as u64 - 4, 8).is_none());
    assert!(crate::shadow::by_address(at as u64, len as u64).is_none());
    assert!(crate::shadow::exact(at as u64, 4).is_none());
    assert!(crate::watch::track(at, len, true).is_none());
    assert!(crate::watch::writes(at, at + len, true).is_none());
    assert!(!crate::texture::committed(at as *const u8, len));
    assert_eq!(crate::texture::mapped_bytes(at as *const u8, len), 0);
    let old = crate::shadow::Shadow::unbacked(at as u64, std::ptr::null_mut(), len as u64, false);
    assert!(!old.asked_ahead());
    assert!(old.nothing_new(at, len));
    old.writing(at, len);
    assert_eq!(old.update(at, len), 0);
    assert_eq!(old.copy_back(at, len), 0);
    release_cpu_only(at, || ((), true));
}
