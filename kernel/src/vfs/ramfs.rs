//! RAM Filesystem (ramfs)
//!
//! A simple in-memory filesystem for AstryxOS. All data is stored in the
//! kernel heap. Files and directories are backed by `Vec<u8>`.
//! This serves as the root filesystem and /tmp.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

use super::{now_ns, FileSystemOps, FileStat, FileType, NewNode, Unlink, VfsError, VfsResult, alloc_inode_number};

/// Entry type within a directory.
#[derive(Clone)]
struct DirEntry {
    name: String,
    inode: u64,
    file_type: FileType,
    /// The entry's `readdir_keyed` key, which no other entry has had.  Newer
    /// entries have smaller ones: they come before the position of a listing in
    /// progress, so a program that makes files as it reads a directory gets to
    /// the end of it.
    key: u64,
}

impl DirEntry {
    fn new(name: &str, inode: u64, file_type: FileType) -> Self {
        static NEXT_KEY: AtomicU64 = AtomicU64::new(1 << 62); // counts down
        DirEntry { name: String::from(name), inode, file_type, key: NEXT_KEY.fetch_sub(1, Ordering::Relaxed) }
    }
}

/// An inode in the ramfs.
struct RamInode {
    inode: u64,
    body: Body,
    permissions: u32,
    uid: u32,
    gid: u32,
    /// The names it has; for a directory, 2 and one for each subdirectory (its own
    /// name, its "." and their "..").  0 once the last name is removed.
    nlink: u32,
    /// The device that a device node stands for.
    rdev: u64,
    /// Times of last access, modification and status change (POSIX XBD 4.8), in
    /// nanoseconds since the Epoch.
    atime: u64,
    mtime: u64,
    ctime: u64,
}

enum Body {
    File(Vec<u8>),
    Dir(Vec<DirEntry>),
    SymLink(String),
    /// A FIFO, socket or device node: a name with attributes and no contents.
    Special(FileType),
}

impl RamInode {
    fn new(inode: u64, body: Body, node: &NewNode) -> Self {
        let now = now_ns();
        RamInode {
            inode,
            permissions: node.permissions & 0o7777,
            uid: node.uid,
            gid: node.gid,
            nlink: if matches!(body, Body::Dir(_)) { 2 } else { 1 },
            rdev: node.rdev,
            atime: now,
            mtime: now,
            ctime: now,
            body,
        }
    }

    fn file_type(&self) -> FileType {
        match self.body {
            Body::File(_) => FileType::RegularFile,
            Body::Dir(_) => FileType::Directory,
            Body::SymLink(_) => FileType::SymLink,
            Body::Special(file_type) => file_type,
        }
    }

    fn is_dir(&self) -> bool {
        matches!(self.body, Body::Dir(_))
    }

    fn entries(&self) -> VfsResult<&Vec<DirEntry>> {
        match &self.body {
            Body::Dir(entries) => Ok(entries),
            _ => Err(VfsError::NotADirectory),
        }
    }

    fn entries_mut(&mut self) -> VfsResult<&mut Vec<DirEntry>> {
        match &mut self.body {
            Body::Dir(entries) => Ok(entries),
            _ => Err(VfsError::NotADirectory),
        }
    }

    fn entry(&self, name: &str) -> VfsResult<Option<&DirEntry>> {
        Ok(self.entries()?.iter().find(|e| e.name == name))
    }

    /// The contents, or the entries of a directory, have changed.
    fn modified(&mut self) {
        self.mtime = now_ns();
        self.ctime = self.mtime;
    }

    /// It has lost a name.
    fn unlinked(&mut self) {
        self.nlink = if self.is_dir() { 0 } else { self.nlink.saturating_sub(1) };
        self.ctime = now_ns();
    }
}

/// RAM filesystem instance.
pub struct RamFs {
    inodes: Mutex<Vec<RamInode>>,
    root_inode: u64,
}

impl RamFs {
    /// Create a new ramfs with an empty root directory.
    pub fn new() -> Self {
        let root_ino = 1u64; // root is always inode 1
        let root = RamInode::new(root_ino, Body::Dir(Vec::new()), &NewNode::new(FileType::Directory, 0o755));

        Self {
            inodes: Mutex::new(alloc::vec![root]),
            root_inode: root_ino,
        }
    }

    pub fn root_inode(&self) -> u64 {
        self.root_inode
    }

    fn find_inode_idx(inodes: &[RamInode], inode: u64) -> Option<usize> {
        inodes.iter().position(|n| n.inode == inode)
    }

    fn find(inodes: &[RamInode], inode: u64) -> VfsResult<&RamInode> {
        inodes.iter().find(|n| n.inode == inode).ok_or(VfsError::NotFound)
    }

    fn find_mut(inodes: &mut [RamInode], inode: u64) -> VfsResult<&mut RamInode> {
        inodes.iter_mut().find(|n| n.inode == inode).ok_or(VfsError::NotFound)
    }

    /// Make an inode and give it a name in `parent`: EEXIST if there is one.
    fn add(&self, parent: u64, name: &str, body: Body, node: &NewNode) -> VfsResult<u64> {
        let mut inodes = self.inodes.lock();
        let dir = Self::find_mut(&mut inodes, parent)?;
        if dir.entry(name)?.is_some() {
            return Err(VfsError::FileExists);
        }
        if dir.nlink == 0 {
            return Err(VfsError::NotFound); // removed, but open
        }
        let new = RamInode::new(alloc_inode_number(), body, node);
        let inode = new.inode;
        dir.entries_mut()?.push(DirEntry::new(name, inode, new.file_type()));
        dir.nlink += new.is_dir() as u32;
        dir.modified();
        inodes.push(new);
        Ok(inode)
    }
}

impl FileSystemOps for RamFs {
    fn name(&self) -> &str {
        "ramfs"
    }

    /// ramfs opts in to the VFS path cache (positive + negative dentries):
    /// names are case-sensitive byte strings, every directory mutation flows
    /// through the VFS helpers (which invalidate), and the namespace is not
    /// externally synthesized.  See `FileSystemOps::lookup_cacheable`.
    fn lookup_cacheable(&self) -> bool {
        true
    }

    fn is_in_memory(&self) -> bool {
        true
    }

    fn create_file(&self, parent_inode: u64, name: &str) -> VfsResult<u64> {
        self.create(parent_inode, name, &NewNode::new(FileType::RegularFile, 0o644))
    }

    fn create_dir(&self, parent_inode: u64, name: &str) -> VfsResult<u64> {
        self.create(parent_inode, name, &NewNode::new(FileType::Directory, 0o755))
    }

    fn create(&self, parent_inode: u64, name: &str, node: &NewNode) -> VfsResult<u64> {
        let body = match node.file_type {
            FileType::RegularFile => Body::File(Vec::new()),
            FileType::Directory => Body::Dir(Vec::new()),
            special => Body::Special(special),
        };
        self.add(parent_inode, name, body, node)
    }

    fn remove(&self, parent_inode: u64, name: &str) -> VfsResult<()> {
        let inode = self.unlink_entry(parent_inode, name, Unlink::Any)?;
        self.remove_inode(inode)
    }

    fn lookup(&self, parent_inode: u64, name: &str) -> VfsResult<u64> {
        let inodes = self.inodes.lock();
        Self::find(&inodes, parent_inode)?.entry(name)?.map(|e| e.inode).ok_or(VfsError::NotFound)
    }

    fn read(&self, inode: u64, offset: u64, buf: &mut [u8]) -> VfsResult<usize> {
        let mut inodes = self.inodes.lock();
        let node = Self::find_mut(&mut inodes, inode)?;
        let data = match &node.body {
            Body::File(data) => &data[..],
            Body::SymLink(target) => target.as_bytes(),
            Body::Dir(_) => return Err(VfsError::IsADirectory),
            Body::Special(_) => return Err(VfsError::InvalidArg),
        };
        let off = offset as usize;
        if off >= data.len() {
            return Ok(0);
        }
        let to_read = (data.len() - off).min(buf.len());
        buf[..to_read].copy_from_slice(&data[off..off + to_read]);
        node.atime = now_ns(); // C2: update atime on read
        Ok(to_read)
    }

    fn write(&self, inode: u64, offset: u64, data_in: &[u8]) -> VfsResult<usize> {
        let mut inodes = self.inodes.lock();
        let node = Self::find_mut(&mut inodes, inode)?;
        let data = match &mut node.body {
            Body::File(data) => data,
            Body::Dir(_) => return Err(VfsError::IsADirectory),
            _ => return Err(VfsError::InvalidArg),
        };
        let off = offset as usize;
        let end = off + data_in.len();

        // Grow file if necessary.
        if end > data.len() {
            data.resize(end, 0);
        }

        data[off..end].copy_from_slice(data_in);
        node.modified();
        Ok(data_in.len())
    }

    fn stat(&self, inode: u64) -> VfsResult<FileStat> {
        let inodes = self.inodes.lock();
        let node = Self::find(&inodes, inode)?;
        Ok(FileStat {
            inode,
            file_type: node.file_type(),
            size: match &node.body {
                Body::File(data) => data.len(),
                Body::Dir(entries) => entries.len(),
                Body::SymLink(target) => target.len(),
                Body::Special(_) => 0,
            } as u64,
            permissions: node.permissions,
            nlink: node.nlink as u64,
            uid: node.uid,
            gid: node.gid,
            rdev: node.rdev,
            ..Default::default()
        }.with_times(node.atime, node.mtime, node.ctime))
    }

    fn readdir(&self, inode: u64) -> VfsResult<Vec<(String, u64, FileType)>> {
        // Oldest first.
        Ok(self.readdir_keyed(inode)?.into_iter().rev().map(|(_, name, ino, ft)| (name, ino, ft)).collect())
    }

    fn readdir_keyed(&self, inode: u64) -> VfsResult<Vec<(u64, String, u64, FileType)>> {
        let inodes = self.inodes.lock();
        let entries = Self::find(&inodes, inode)?.entries()?;
        Ok(entries.iter().rev().map(|e| (e.key, e.name.clone(), e.inode, e.file_type)).collect())
    }

    fn truncate(&self, inode: u64, size: u64) -> VfsResult<()> {
        let mut inodes = self.inodes.lock();
        let node = Self::find_mut(&mut inodes, inode)?;
        match &mut node.body {
            Body::File(data) => data.resize(size as usize, 0),
            Body::Dir(_) => return Err(VfsError::IsADirectory),
            _ => return Err(VfsError::InvalidArg),
        }
        node.modified();
        Ok(())
    }

    /// POSIX-compliant rename per `rename(2)`.
    ///
    /// References:
    /// - POSIX.1-2017 rename(2) <https://pubs.opengroup.org/onlinepubs/9699919799/functions/rename.html>
    /// - Linux rename(2) man page <https://man7.org/linux/man-pages/man2/rename.2.html>
    ///
    /// Error semantics enforced here (otherwise userspace tools relying on
    /// `rename` for atomicity — config-file replace, mailbox spool, etc. —
    /// see surprising results):
    ///
    /// * `old_name` / `new_name` of `.` or `..` → `EINVAL`.
    /// * Source does not exist → `ENOENT`.
    /// * Rename to self (same parent + same name) → success, no-op.
    /// * Overwriting a non-empty directory → `ENOTEMPTY`.
    /// * Mismatched types on overwrite:
    ///   - non-dir over dir → `EISDIR`
    ///   - dir over non-dir → `ENOTDIR`
    /// * Renaming a directory into its own descendant → `EINVAL` (POSIX:
    ///   "The new pathname contained a path prefix of the old.")
    fn rename(&self, old_parent: u64, old_name: &str, new_parent: u64, new_name: &str,
              noreplace: bool) -> VfsResult<Option<u64>> {
        // POSIX rename(2): "If either the old or new argument names `.` or
        // `..`, rename() shall fail." (EINVAL).
        if old_name == "." || old_name == ".." || new_name == "." || new_name == ".." {
            return Err(VfsError::InvalidArg);
        }
        // Empty names are nonsensical at this layer; callers (`resolve_parent`)
        // already reject them, but defend-in-depth here.
        if old_name.is_empty() || new_name.is_empty() {
            return Err(VfsError::InvalidArg);
        }

        let mut inodes = self.inodes.lock();

        // Locate source.  Both parents must exist and be directories.
        let old_parent_idx = Self::find_inode_idx(&inodes, old_parent).ok_or(VfsError::NotFound)?;
        let target_inode = inodes[old_parent_idx].entry(old_name)?.ok_or(VfsError::NotFound)?.inode;

        let new_parent_idx = Self::find_inode_idx(&inodes, new_parent).ok_or(VfsError::NotFound)?;
        let existing_target_inode = inodes[new_parent_idx].entry(new_name)?.map(|e| e.inode);

        if noreplace && existing_target_inode.is_some() {
            return Err(VfsError::FileExists);
        }
        if inodes[new_parent_idx].nlink == 0 {
            return Err(VfsError::NotFound); // removed, but open
        }

        // POSIX: "If the old argument and the new argument resolve to either
        // the same existing directory entry or different directory entries
        // for the same existing file, rename() shall return successfully and
        // perform no other action."
        if existing_target_inode == Some(target_inode) {
            return Ok(None);
        }

        // Determine source type — needed for type-mismatch checks below and
        // for the descendant-loop check.
        let target_idx = Self::find_inode_idx(&inodes, target_inode).ok_or(VfsError::NotFound)?;
        let target_is_dir = inodes[target_idx].is_dir();

        // POSIX EINVAL: "The link named by `new` is a directory that contains
        // any entries that name an ancestor of the source."  Practically:
        // forbid `rename("/a", "/a/b/c")` because that would orphan the
        // sub-tree under "a" once we re-link it.
        //
        // Walk up from `new_parent` via entries scanning until we either find
        // `target_inode` (loop!) or run out of parents.  Implemented as a
        // bounded BFS over the entry graph because ramfs has no back-pointer.
        if target_is_dir {
            // Quick reject: if new_parent IS the target itself, that's a
            // direct loop attempt.
            if new_parent == target_inode {
                return Err(VfsError::InvalidArg);
            }
            // Walk descendants of target_inode and check for new_parent.
            // Bounded by the total number of inodes (cannot exceed the
            // current FS size).
            let mut stack: Vec<u64> = alloc::vec![target_inode];
            let mut visited = 0usize;
            let cap = inodes.len() + 1;
            while let Some(cur) = stack.pop() {
                visited += 1;
                if visited > cap {
                    // Defensive: cycle in directory graph (shouldn't happen
                    // in ramfs, but corrupt state must not livelock the rename).
                    break;
                }
                if cur == new_parent {
                    return Err(VfsError::InvalidArg);
                }
                if let Some(ci) = Self::find_inode_idx(&inodes, cur) {
                    if let Body::Dir(entries) = &inodes[ci].body {
                        // Only directories can contain new_parent.
                        stack.extend(entries.iter()
                            .filter(|e| e.file_type == FileType::Directory).map(|e| e.inode));
                    }
                }
            }
        }

        // Handle overwrite: if `new_name` already exists in `new_parent`,
        // POSIX requires atomic replace with type-compatibility rules.
        if let Some(existing) = existing_target_inode {
            let existing_idx = Self::find_inode_idx(&inodes, existing).ok_or(VfsError::NotFound)?;
            let existing_is_dir = inodes[existing_idx].is_dir();

            // Type-compatibility (POSIX rename(2)):
            //   * If `old` names a directory, `new` must either not exist
            //     or be an empty directory.
            //   * If `old` is not a directory, `new` must not be a directory.
            if target_is_dir && !existing_is_dir {
                return Err(VfsError::NotADirectory);
            }
            if !target_is_dir && existing_is_dir {
                return Err(VfsError::IsADirectory);
            }
            if existing_is_dir && !inodes[existing_idx].entries()?.is_empty() {
                return Err(VfsError::NotEmpty);
            }

            // The entry of the displaced inode, below, gets the new one and
            // keeps its key: the name exists throughout.
        }

        // All checks passed — perform the rename atomically (single lock,
        // single inodes vector mutation sequence).
        // A directory takes its ".." along, and a replaced one loses it.
        let file_type = inodes[target_idx].file_type();
        let old_dir = &mut inodes[old_parent_idx];
        old_dir.entries_mut()?.retain(|e| e.name != old_name);
        old_dir.nlink -= target_is_dir as u32;
        old_dir.modified();

        let new_dir = &mut inodes[new_parent_idx];
        let entries = new_dir.entries_mut()?;
        match entries.iter_mut().find(|e| e.name == new_name) {
            Some(e) => (e.inode, e.file_type) = (target_inode, file_type),
            None => entries.push(DirEntry::new(new_name, target_inode, file_type)),
        }
        new_dir.nlink += (target_is_dir && existing_target_inode.is_none()) as u32;
        new_dir.modified();

        inodes[target_idx].ctime = now_ns();
        if let Some(existing) = existing_target_inode {
            Self::find_mut(&mut inodes, existing)?.unlinked();
        }

        Ok(existing_target_inode)
    }

    fn symlink(&self, parent_inode: u64, name: &str, target: &str) -> VfsResult<u64> {
        let node = NewNode::new(FileType::SymLink, 0o777);
        self.add(parent_inode, name, Body::SymLink(String::from(target)), &node)
    }

    fn readlink(&self, inode: u64) -> VfsResult<String> {
        let inodes = self.inodes.lock();
        match &Self::find(&inodes, inode)?.body {
            Body::SymLink(target) => Ok(target.clone()),
            _ => Err(VfsError::InvalidArg),
        }
    }

    fn chmod(&self, inode: u64, mode: u32) -> VfsResult<()> {
        let mut inodes = self.inodes.lock();
        let node = Self::find_mut(&mut inodes, inode)?;
        node.permissions = mode & 0o7777;
        node.ctime = now_ns();
        Ok(())
    }

    fn chown(&self, inode: u64, uid: u32, gid: u32) -> VfsResult<()> {
        let mut inodes = self.inodes.lock();
        let node = Self::find_mut(&mut inodes, inode)?;
        (node.uid, node.gid) = (uid, gid);
        node.ctime = now_ns();
        Ok(())
    }

    fn utimes(&self, inode: u64, atime: Option<u64>, mtime: Option<u64>) -> VfsResult<()> {
        let mut inodes = self.inodes.lock();
        let node = Self::find_mut(&mut inodes, inode)?;
        node.atime = atime.unwrap_or(node.atime);
        node.mtime = mtime.unwrap_or(node.mtime);
        node.ctime = now_ns();
        Ok(())
    }

    fn link(&self, target_inode: u64, parent_inode: u64, name: &str) -> VfsResult<()> {
        let mut inodes = self.inodes.lock();
        let dir = Self::find(&inodes, parent_inode)?;
        if dir.entry(name)?.is_some() {
            return Err(VfsError::FileExists);
        }
        let dir_removed = dir.nlink == 0;
        let target = Self::find_mut(&mut inodes, target_inode)?;
        if target.is_dir() {
            return Err(VfsError::NotPermitted);
        }
        if target.nlink == 0 || dir_removed {
            return Err(VfsError::NotFound); // only open, without a name
        }
        target.nlink = target.nlink.checked_add(1).ok_or(VfsError::TooManyLinks)?;
        target.ctime = now_ns();
        let file_type = target.file_type();
        let dir = Self::find_mut(&mut inodes, parent_inode)?;
        dir.entries_mut()?.push(DirEntry::new(name, target_inode, file_type));
        dir.modified();
        Ok(())
    }

    fn unlink_entry(&self, parent_inode: u64, name: &str, kind: Unlink) -> VfsResult<u64> {
        let mut inodes = self.inodes.lock();
        let target = Self::find(&inodes, parent_inode)?.entry(name)?.ok_or(VfsError::NotFound)?.inode;
        let node = Self::find_mut(&mut inodes, target)?;
        let is_dir = node.is_dir();
        kind.check(is_dir)?;
        if is_dir && !node.entries()?.is_empty() {
            return Err(VfsError::NotEmpty);
        }
        node.unlinked();
        let dir = Self::find_mut(&mut inodes, parent_inode)?;
        dir.entries_mut()?.retain(|e| e.name != name);
        dir.nlink -= is_dir as u32;
        dir.modified();
        Ok(target)
    }

    fn remove_inode(&self, inode: u64) -> VfsResult<()> {
        // A file that still has a name stays.
        self.inodes.lock().retain(|n| n.inode != inode || n.nlink > 0);
        Ok(())
    }
}
