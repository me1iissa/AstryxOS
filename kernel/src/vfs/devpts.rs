//! `/dev/pts`: a character device for the slave of each pseudo-terminal pair
//! that has a master (pts(4)).  The table of pairs is in `drivers::pty`; names
//! come and go with it and cannot be made or removed here.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::{FileStat, FileSystemOps, FileType, VfsError, VfsResult};
use crate::drivers::pty;

pub const ROOT_INODE: u64 = 0x1000;

/// Slave `n` is inode `n + 1`.
pub fn pair_number(inode: u64) -> u64 { inode.wrapping_sub(1) }

/// st_dev of the slaves, the same for a name and for a descriptor, which does not
/// know the mount: ttyname(3) compares them.
pub const DEV: u64 = 16;

pub struct DevPts;

/// The attributes that every node has.
pub fn node(inode: u64) -> FileStat {
    let rdev = if inode == ROOT_INODE { 0 } else { 136 << 8 | pair_number(inode) };
    FileStat { inode, rdev, dev: DEV, ..Default::default() }
}

/// The slave of pair `n`, if its name exists.
pub fn slave_stat(n: u64) -> Option<FileStat> {
    let (permissions, (uid, gid)) = pty::attributes(n)?;
    Some(FileStat { file_type: FileType::PtySlave, permissions, uid, gid, ..node(n + 1) })
}

impl FileSystemOps for DevPts {
    fn name(&self) -> &str { "devpts" }

    fn create_file(&self, _: u64, _: &str) -> VfsResult<u64> { Err(VfsError::PermissionDenied) }
    fn create_dir(&self, _: u64, _: &str) -> VfsResult<u64> { Err(VfsError::PermissionDenied) }
    fn remove(&self, _: u64, _: &str) -> VfsResult<()> { Err(VfsError::PermissionDenied) }

    fn lookup(&self, _: u64, name: &str) -> VfsResult<u64> {
        // Only the decimal number as it is listed: not "+1" or "01".
        name.parse::<u64>().ok()
            .filter(|&n| pty::attributes(n).is_some() && n.to_string() == name)
            .map(|n| n + 1).ok_or(VfsError::NotFound)
    }

    // An open gives a descriptor for the pair, so these are not reached.
    fn read(&self, _: u64, _: u64, _: &mut [u8]) -> VfsResult<usize> { Err(VfsError::InvalidArg) }
    fn write(&self, _: u64, _: u64, _: &[u8]) -> VfsResult<usize> { Err(VfsError::InvalidArg) }
    fn truncate(&self, _: u64, _: u64) -> VfsResult<()> { Err(VfsError::InvalidArg) }

    fn stat(&self, inode: u64) -> VfsResult<FileStat> {
        if inode == ROOT_INODE {
            return Ok(FileStat { file_type: FileType::Directory, permissions: 0o755, ..node(inode) });
        }
        slave_stat(pair_number(inode)).ok_or(VfsError::NotFound)
    }

    fn readdir(&self, inode: u64) -> VfsResult<Vec<(String, u64, FileType)>> {
        if inode != ROOT_INODE { return Err(VfsError::NotADirectory); }
        Ok(pty::named().into_iter().map(|n| (n.to_string(), n + 1, FileType::CharDevice)).collect())
    }

    fn chmod(&self, inode: u64, mode: u32) -> VfsResult<()> {
        if inode != ROOT_INODE { pty::set_mode(pair_number(inode), mode); }
        Ok(())
    }

    /// A login gives the terminal to its user.
    fn chown(&self, inode: u64, uid: u32, gid: u32) -> VfsResult<()> {
        if inode == ROOT_INODE { return Err(VfsError::Unsupported); }
        pty::set_owner(pair_number(inode), uid, gid);
        Ok(())
    }
}
