//! Zeroed memory for the scratchpad and the dataset, aligned so that each 64-byte item
//! lies in one cache line and, on Linux, the kernel can back it with 2 MiB pages.
#![allow(unsafe_code)]
use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

const ALIGN: usize = 2 * 1024 * 1024;

pub struct Pages {
    ptr: NonNull<u64>,
    words: usize,
}
// SAFETY: `Pages` owns its memory and hands it out only through the usual borrows.
unsafe impl Send for Pages {}
// SAFETY: as above.
unsafe impl Sync for Pages {}
impl Pages {
    fn layout(words: usize) -> Layout {
        let bytes = words.checked_mul(8).filter(|b| *b > 0);
        Layout::from_size_align(bytes.expect("valid size"), ALIGN).expect("valid layout")
    }
    pub fn new(words: usize) -> Self {
        let layout = Self::layout(words);
        // SAFETY: the layout has a size above zero; every word is written before use.
        unsafe {
            let Some(ptr) = NonNull::new(alloc(layout).cast::<u64>()) else {
                handle_alloc_error(layout)
            };
            large(ptr.as_ptr().cast(), layout.size());
            ptr.as_ptr().write_bytes(0, words);
            Self { ptr, words }
        }
    }
}
impl Deref for Pages {
    type Target = [u64];
    fn deref(&self) -> &[u64] {
        // SAFETY: `new` allocated and zeroed this many words.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.words) }
    }
}
impl DerefMut for Pages {
    fn deref_mut(&mut self) -> &mut [u64] {
        // SAFETY: as above, and `self` is borrowed alone.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.words) }
    }
}
impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with the same layout.
        unsafe { dealloc(self.ptr.as_ptr().cast(), Self::layout(self.words)) }
    }
}

/// Asks for 2 MiB pages, which need no privilege on Linux. Only a hint: a refusal leaves
/// ordinary pages. Windows grants them only to accounts with a special right.
#[cfg(target_os = "linux")]
unsafe fn large(at: *mut u8, bytes: usize) {
    unsafe extern "C" {
        fn madvise(at: *mut u8, bytes: usize, advice: i32) -> i32;
    }
    const HUGEPAGE: i32 = 14;
    // SAFETY: the range is whole pages of one allocation, and this advice never changes
    // its contents.
    unsafe { madvise(at, bytes / ALIGN * ALIGN, HUGEPAGE) };
}
#[cfg(not(target_os = "linux"))]
unsafe fn large(_: *mut u8, _: usize) {}

#[cfg(test)]
mod tests {
    #[test]
    fn pages_are_zeroed_aligned_and_writable() {
        for words in [1, 8, 262_144, 262_144 + 8] {
            let mut p = super::Pages::new(words);
            assert_eq!((p.len(), p.as_ptr() as usize % super::ALIGN), (words, 0));
            assert!(p.iter().all(|w| *w == 0));
            p[words - 1] = 7;
            assert_eq!(p[words - 1], 7);
        }
    }
}
