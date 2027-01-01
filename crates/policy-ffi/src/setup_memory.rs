//! Erase allocations freed during setup TLS exchanges. The TLS library owns
//! buffers containing decrypted plaintext and drops them without giving the
//! caller mutable access to them.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

thread_local! {
    static ERASE: Cell<bool> = const { Cell::new(false) };
}

pub struct SetupAllocator;

fn erasing() -> bool {
    ERASE.try_with(Cell::get).unwrap_or(false)
}

/// Erase allocations freed on this thread until the exchange ends. The guard
/// restores the enclosing scope if the exchange unwinds.
pub fn wipe_freed<T>(exchange: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            ERASE.set(self.0);
        }
    }
    let _restore = Restore(ERASE.replace(true));
    exchange()
}

// SAFETY: The allocator preserves the System allocator's pointer and layout
// contract. Erasure touches only the caller's still allocated region; it never
// reads its bytes or touches any other allocation.
unsafe impl GlobalAlloc for SetupAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid layout.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        if erasing() {
            for offset in 0..layout.size() {
                // SAFETY: Every offset is inside this allocation. Writing a byte
                // has no alignment or initialization requirement.
                unsafe { address.add(offset).write_volatile(0) };
            }
            compiler_fence(Ordering::SeqCst);
        }
        // SAFETY: The pointer and layout are the ones used by System.
        unsafe { System.dealloc(address, layout) }
    }

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if !erasing() {
            // SAFETY: The caller supplies System's original pointer and layout.
            return unsafe { System.realloc(address, layout, size) };
        }
        let Ok(new_layout) = Layout::from_size_align(size, layout.align()) else {
            return ptr::null_mut();
        };
        // SAFETY: The new layout has the original alignment and a valid size.
        let new = unsafe { System.alloc(new_layout) };
        if !new.is_null() {
            // SAFETY: Both ranges are valid and separately allocated. The byte
            // copy preserves the initialization state of the original bytes.
            unsafe {
                ptr::copy_nonoverlapping(address, new, layout.size().min(size));
                self.dealloc(address, layout);
            }
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::FileExt;

    #[global_allocator]
    static ALLOCATOR: SetupAllocator = SetupAllocator;

    #[test]
    fn allocations_freed_during_setup_are_erased() {
        let memory = File::open("/proc/self/mem").unwrap();
        let mut found = [0; 64];
        wipe_freed(|| {
            let mut allocation = vec![0x59u8; 256];
            let address = allocation.as_ptr() as u64;
            memory.read_exact_at(&mut found, address + 128).unwrap();
            assert_eq!(found, [0x59; 64]);
            allocation.reserve_exact(256);
            assert_ne!(allocation.as_ptr() as u64, address);
            // The kernel can inspect the region without dereferencing a freed
            // pointer in Rust. Leave allocator metadata at the front alone.
            memory.read_exact_at(&mut found, address + 128).unwrap();
            assert_eq!(found, [0; 64]);
            let address = allocation.as_ptr() as u64;
            drop(allocation);
            memory.read_exact_at(&mut found, address + 128).unwrap();
            assert_eq!(found, [0; 64]);
        });
    }
}
