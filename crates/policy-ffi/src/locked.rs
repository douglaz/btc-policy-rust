//! Pages that never reach a disk, for the guardian's two keys and its PIN slots (`MAN-16`, `MAN-17`,
//! `MAN-21`). They are here because this crate is the only one that may hold unsafe code.

use rustix::mm::{madvise, mlock, mmap_anonymous, munmap, Advice, MapFlags, ProtFlags};
use std::ops::{Deref, DerefMut};
use std::ptr::{null_mut, NonNull};
use zeroize::Zeroize;

/// One value in pages of its own, which are locked against paging and left out of a dump. The value
/// stays in its place for life, however often its owner moves, and is wiped before the pages go back.
pub struct Locked<T: Zeroize>(NonNull<T>);

// SAFETY: `Locked` is the only owner of the value, and no page belongs to a thread.
unsafe impl<T: Zeroize + Send> Send for Locked<T> {}
unsafe impl<T: Zeroize + Sync> Sync for Locked<T> {}

impl<T: Zeroize + Default> Locked<T> {
    /// An empty value whose pages are locked already, for a secret to be written into.
    pub fn new() -> Result<Self, String> {
        const { assert!(size_of::<T>() > 0 && align_of::<T>() <= 4096) };
        let size = size_of::<T>();
        let protection = ProtFlags::READ | ProtFlags::WRITE;
        let refused = |err| {
            format!("no locked memory for a secret ({err}): raise the memory-lock limit of this process")
        };
        // SAFETY: this asks for new pages and touches none that exist.
        let pages = unsafe { mmap_anonymous(null_mut(), size, protection, MapFlags::PRIVATE) };
        let pages = pages.map_err(refused)?;
        let value = NonNull::new(pages.cast::<T>()).expect("a mapping has an address");
        // SAFETY: the pages are new, writable, aligned for `T` and at least as large.
        unsafe { value.write(T::default()) };
        let locked = Self(value);
        // SAFETY: both calls name the pages of this mapping only, and change none of their bytes.
        unsafe { mlock(pages, size).and_then(|()| madvise(pages, size, Advice::LinuxDontDump)) }
            .map_err(refused)?;
        Ok(locked)
    }
}

impl<T: Zeroize> Deref for Locked<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: `new` wrote a value, and it lives until `drop`.
        unsafe { self.0.as_ref() }
    }
}

impl<T: Zeroize> DerefMut for Locked<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`, and `self` is borrowed for as long as the value is.
        unsafe { self.0.as_mut() }
    }
}

impl<T: Zeroize> Drop for Locked<T> {
    fn drop(&mut self) {
        self.zeroize();
        // SAFETY: nothing else refers to the value or to its pages, and neither is used again.
        unsafe {
            self.0.drop_in_place();
            let _ = munmap(self.0.as_ptr().cast(), size_of::<T>());
        }
    }
}
