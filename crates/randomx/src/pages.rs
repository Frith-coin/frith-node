//! Zeroed memory for the scratchpad and the dataset, aligned so that each 64-byte item
//! lies in one cache line and the system can back it with 2 MiB pages: on Linux by a hint,
//! on Windows where the account has the right to lock pages in memory.
#![allow(unsafe_code)]
use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

const ALIGN: usize = 2 * 1024 * 1024;

pub struct Pages {
    ptr: NonNull<u64>,
    words: usize,
    /// From `win::alloc` instead of the ordinary allocator.
    #[cfg(windows)]
    large: bool,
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
        #[cfg(windows)]
        if let Some(ptr) = win::alloc(layout.size()) {
            let ptr = ptr.cast();
            return Self {
                ptr,
                words,
                large: true,
            };
        }
        // SAFETY: the layout has a size above zero; every word is written before use.
        unsafe {
            let Some(ptr) = NonNull::new(alloc(layout).cast::<u64>()) else {
                handle_alloc_error(layout)
            };
            large(ptr.as_ptr().cast(), layout.size());
            ptr.as_ptr().write_bytes(0, words);
            Self {
                ptr,
                words,
                #[cfg(windows)]
                large: false,
            }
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
        #[cfg(windows)]
        if self.large {
            return win::free(self.ptr.cast());
        }
        // SAFETY: allocated in `new` with the same layout.
        unsafe { dealloc(self.ptr.as_ptr().cast(), Self::layout(self.words)) }
    }
}

/// Asks for 2 MiB pages, which need no privilege on Linux. Only a hint: a refusal leaves
/// ordinary pages.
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

#[cfg(windows)]
pub mod win {
    //! Large pages on Windows. They need the right "Lock pages in memory", which an
    //! administrator gives to an account and which counts from its next sign-in.
    use std::ffi::c_void;
    use std::io::{Error, Result};
    use std::ptr::{NonNull, null, null_mut};
    use std::sync::LazyLock;

    const RIGHT: &str = "SeLockMemoryPrivilege";
    const NOT_ALL_ASSIGNED: i32 = 1300;
    #[repr(C)]
    struct Luid {
        low: u32,
        high: i32,
    }
    #[repr(C)]
    struct Privileges {
        count: u32,
        luid: Luid,
        attributes: u32,
    }
    #[repr(C)]
    struct Attributes {
        length: u32,
        root: isize,
        name: *const c_void,
        attributes: u32,
        security: *const c_void,
        quality: *const c_void,
    }
    /// Lengths in bytes, without the closing zero.
    #[repr(C)]
    struct Text {
        length: u16,
        maximum: u16,
        buffer: *const u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
        fn GetLargePageMinimum() -> usize;
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(handle: isize) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn LookupPrivilegeValueW(system: *const u16, name: *const u16, luid: *mut Luid) -> i32;
        fn AdjustTokenPrivileges(
            token: isize,
            disable_all: i32,
            new: *const Privileges,
            size: u32,
            old: *mut c_void,
            needed: *mut u32,
        ) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: i32,
            out: *mut c_void,
            size: u32,
            needed: *mut u32,
        ) -> i32;
        fn LsaOpenPolicy(
            system: *const Text,
            attributes: *const Attributes,
            access: u32,
            policy: *mut isize,
        ) -> i32;
        fn LsaAddAccountRights(
            policy: isize,
            account: *const c_void,
            rights: *const Text,
            count: u32,
        ) -> i32;
        fn LsaNtStatusToWinError(status: i32) -> u32;
        fn LsaClose(policy: isize) -> i32;
    }

    /// This process's token, closed when dropped.
    struct Token(isize);
    impl Token {
        fn open() -> Result<Self> {
            let mut token = 0;
            // Query, and adjust privileges.
            // SAFETY: `token` outlives the call that fills it.
            match unsafe { OpenProcessToken(GetCurrentProcess(), 0x8 | 0x20, &mut token) } {
                0 => Err(Error::last_os_error()),
                _ => Ok(Self(token)),
            }
        }
    }
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: opened in `open`, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn enable() -> Result<()> {
        let token = Token::open()?;
        let name: Vec<u16> = RIGHT.encode_utf16().chain([0]).collect();
        let luid = Luid { low: 0, high: 0 };
        let mut new = Privileges {
            count: 1,
            luid,
            attributes: 2,
        };
        // SAFETY: every pointer is to a live local of the type the call expects, and the
        // name ends with a zero.
        unsafe {
            if LookupPrivilegeValueW(null(), name.as_ptr(), &mut new.luid) == 0 {
                return Err(Error::last_os_error());
            }
            let done = AdjustTokenPrivileges(token.0, 0, &new, 0, null_mut(), null_mut());
            // The call succeeds even when the account does not have the right.
            let e = Error::last_os_error();
            match done == 0 || e.raw_os_error() == Some(NOT_ALL_ASSIGNED) {
                true => Err(e),
                false => Ok(()),
            }
        }
    }
    /// Whether this process may use large pages.
    pub fn allowed() -> bool {
        static ON: LazyLock<bool> = LazyLock::new(|| enable().is_ok());
        *ON
    }
    /// Gives the account that runs this process the right to large pages, from its next
    /// sign-in on. Needs an administrator.
    pub fn allow() -> Result<()> {
        let token = Token::open()?;
        // Room for a TOKEN_USER and the longest account id, aligned for its pointer.
        let mut user = [0u64; 32];
        let mut needed = 0;
        let size = size_of_val(&user) as u32;
        let name: Vec<u16> = RIGHT.encode_utf16().collect();
        let length = (name.len() * 2) as u16;
        let right = Text {
            length,
            maximum: length,
            buffer: name.as_ptr(),
        };
        let attributes = Attributes {
            length: size_of::<Attributes>() as u32,
            root: 0,
            name: null(),
            attributes: 0,
            security: null(),
            quality: null(),
        };
        let mut policy = 0;
        let check = |status: i32| match status {
            0 => Ok(()),
            // SAFETY: takes and returns plain numbers.
            s => Err(Error::from_raw_os_error(
                unsafe { LsaNtStatusToWinError(s) } as i32,
            )),
        };
        // SAFETY: every pointer is to a live local; class 1 fills `user` with a TOKEN_USER,
        // whose first field points to the account id inside the same buffer.
        unsafe {
            if GetTokenInformation(token.0, 1, user.as_mut_ptr().cast(), size, &mut needed) == 0 {
                return Err(Error::last_os_error());
            }
            let account = user.as_ptr().cast::<*const c_void>().read();
            // Create accounts, and look up names.
            check(LsaOpenPolicy(
                null(),
                &attributes,
                0x10 | 0x800,
                &mut policy,
            ))?;
            let added = check(LsaAddAccountRights(policy, account, &right, 1));
            LsaClose(policy);
            added
        }
    }

    /// Zeroed memory in large pages, or nothing where the right or enough unbroken memory
    /// is missing.
    pub(super) fn alloc(bytes: usize) -> Option<NonNull<c_void>> {
        // SAFETY: takes nothing and returns a number.
        let page = unsafe { GetLargePageMinimum() };
        if page != super::ALIGN || !allowed() {
            return None;
        }
        let bytes = bytes.checked_next_multiple_of(page)?;
        // Reserve, commit and large pages, for reading and writing.
        // SAFETY: a fresh mapping; null on failure.
        NonNull::new(unsafe { VirtualAlloc(null_mut(), bytes, 0x2000_3000, 0x04) })
    }
    pub(super) fn free(ptr: NonNull<c_void>) {
        // SAFETY: a mapping from `alloc`, released once.
        unsafe { VirtualFree(ptr.as_ptr(), 0, 0x8000) };
    }
}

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
