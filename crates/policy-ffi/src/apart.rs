//! A program that is started apart from this one: in a session of its own, and with no open file of this
//! process. The hook of an alarm runs so. It is here because this crate is the only one that may hold unsafe
//! code.

use rustix::io::{fcntl_getfd, fcntl_setfd, Errno, FdFlags};
use std::io::Result;
use std::os::fd::BorrowedFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// The three standard streams stay as the command sets them.
pub fn apart(command: &mut Command) -> Result<()> {
    // The library's own files close by themselves. One that this process was born with does not.
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let number = entry?.file_name().to_str().and_then(|name| name.parse().ok());
        let Some(number) = number.filter(|number| *number > 2) else {
            continue;
        };
        // SAFETY: the number serves for two calls that read and set a flag of the descriptor. If its file is
        // closed meanwhile, they refuse, and if another file has the number, that one closes by itself too.
        let file = unsafe { BorrowedFd::borrow_raw(number) };
        match fcntl_getfd(file).and_then(|flags| fcntl_setfd(file, flags | FdFlags::CLOEXEC)) {
            Ok(()) | Err(Errno::BADF) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let session = || rustix::process::setsid().map(drop).map_err(Into::into);
    // SAFETY: between the fork and the start of the program this makes one system call and allocates nothing.
    unsafe { command.pre_exec(session) };
    Ok(())
}
