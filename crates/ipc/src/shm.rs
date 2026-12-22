//! Sealed shared-memory framebuffers (ARCHITECTURE section 2.4).
//!
//! The worker creates a `memfd`, gives it the exact size of the remote screen, allocates every
//! page of it (`fallocate`), seals it against shrinking, growing and further sealing, maps it
//! writable and sends it. The main process checks the arriving descriptor (readable, shared
//! memory, the three seals, the size its message states, at least as many allocated bytes as
//! that size) and only then maps it read-only.
//!
//! # What the checks guarantee, and what they do not
//!
//! Reading a mapping past the end of its file raises `SIGBUS`. The size seals make that
//! impossible: once they are checked, the worker can no longer shrink the file under the main
//! process's mapping. A second way to `SIGBUS` remains: a read of a page that was never allocated
//! (a hole) makes the kernel allocate it at that moment, and under strict overcommit
//! (`vm.overcommit_memory = 2`) that allocation can fail with `SIGBUS`. Hence the worker
//! allocates every page before sealing, and the main process refuses a buffer with fewer
//! allocated bytes than its size. That count cannot see where the blocks are: a worker could
//! allocate blocks past the end (`fallocate(FALLOC_FL_KEEP_SIZE)`) and leave the buffer itself
//! sparse. The seals do not stop holes either (`fallocate(FALLOC_FL_PUNCH_HOLE)`,
//! `madvise(MADV_REMOVE)`). So the worker's seccomp filter (`crates/sandbox`) allows
//! `fallocate` only with mode 0 and denies `MADV_REMOVE`. The guarantee is: no `SIGBUS` from
//! shrinking, ever; none from holes as long as the
//! worker's sandbox holds; and under the default overcommit settings a hole is filled with a fresh
//! zero page or the allocation goes to the OOM killer, not `SIGBUS`.
//!
//! The worker keeps writing into its buffers, so the bytes the main process reads may change
//! while it reads them and may be anything at all: they are pixels, copied out and uploaded,
//! never parsed. The main process therefore never forms a Rust reference to the mapping; it copies
//! with raw pointer reads ([`ReadOnlyBuffer::copy_rect`]).

use std::ffi::c_void;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::Arc;

use rustix::fs::{FallocateFlags, FileType, MemfdFlags, OFlags, SealFlags};
use rustix::io::Errno;
use rustix::mm::{MapFlags, ProtFlags};
use serde::{Deserialize, Serialize};

use crate::error::{Error, FdRejection, FrameError, GeometryError};
use crate::message::DamageRect;

/// The largest width or height of a framebuffer, in pixels.
pub const MAX_DIMENSION: u32 = 16_384;

/// The largest framebuffer, in bytes (256 MiB: 8192 × 8192, or three 4K monitors side by side,
/// at four bytes per pixel). A hostile worker can make the main process map at most
/// [`crate::MAX_BUFFERS`] of these per session.
pub const MAX_BUFFER_BYTES: usize = 256 * 1024 * 1024;

/// `TMPFS_MAGIC` from `linux/magic.h`: the file system type of `memfd` files that are not huge
/// page backed (`shmem`).
pub(crate) const TMPFS_MAGIC: u64 = 0x0102_1994;

/// The seals a framebuffer must carry before the main process maps it.
pub(crate) const REQUIRED_SEALS: SealFlags = SealFlags::SHRINK
    .union(SealFlags::GROW)
    .union(SealFlags::SEAL);

/// How the pixels of a framebuffer are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PixelFormat {
    /// 32 bits per pixel, `0xXXRRGGBB` in native (little-endian) order: bytes B, G, R, unused.
    /// This is Qt's `QImage::Format_RGB32` and DRM's `XRGB8888`, so it uploads without conversion.
    Xrgb8888,
}

impl PixelFormat {
    /// Bytes per pixel.
    pub const fn bytes_per_pixel(self) -> u32 {
        match self {
            PixelFormat::Xrgb8888 => 4,
        }
    }
}

/// The size and layout of a framebuffer. Rows are packed: the stride is the width times the bytes
/// per pixel. A geometry outside the limits cannot be constructed or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "GeometryWire", into = "GeometryWire")]
pub struct BufferGeometry {
    width: u32,
    height: u32,
    format: PixelFormat,
}

/// The encoded form of [`BufferGeometry`], checked on its way in.
#[derive(Serialize, Deserialize)]
struct GeometryWire {
    width: u32,
    height: u32,
    format: PixelFormat,
}

impl TryFrom<GeometryWire> for BufferGeometry {
    type Error = GeometryError;

    fn try_from(wire: GeometryWire) -> Result<Self, GeometryError> {
        BufferGeometry::new(wire.width, wire.height, wire.format)
    }
}

impl From<BufferGeometry> for GeometryWire {
    fn from(geometry: BufferGeometry) -> Self {
        GeometryWire {
            width: geometry.width,
            height: geometry.height,
            format: geometry.format,
        }
    }
}

impl BufferGeometry {
    /// A geometry of `width` × `height` pixels, each side 1 to [`MAX_DIMENSION`], at most
    /// [`MAX_BUFFER_BYTES`] in all.
    pub fn new(width: u32, height: u32, format: PixelFormat) -> Result<Self, GeometryError> {
        if !(1..=MAX_DIMENSION).contains(&width) || !(1..=MAX_DIMENSION).contains(&height) {
            return Err(GeometryError::Dimensions {
                width,
                height,
                max: MAX_DIMENSION,
            });
        }
        // Both sides are at most 2^14 and a pixel at most 4 bytes, so this is at most 2^30 and
        // cannot overflow a u64.
        let bytes = u64::from(width) * u64::from(height) * u64::from(format.bytes_per_pixel());
        if bytes > MAX_BUFFER_BYTES as u64 {
            return Err(GeometryError::TooLarge {
                max: MAX_BUFFER_BYTES,
            });
        }
        Ok(Self {
            width,
            height,
            format,
        })
    }

    /// Width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The pixel format.
    pub fn format(&self) -> PixelFormat {
        self.format
    }

    /// Bytes from the start of one row to the start of the next.
    pub fn stride(&self) -> usize {
        // At most 2^14 × 4: fits any usize.
        self.width as usize * self.format.bytes_per_pixel() as usize
    }

    /// The size of the buffer in bytes, at most [`MAX_BUFFER_BYTES`].
    pub fn byte_len(&self) -> usize {
        self.stride() * self.height as usize
    }

    /// The rectangle covering the whole buffer.
    pub fn full_rect(&self) -> DamageRect {
        DamageRect::covering(self)
    }

    /// Checks that `rect` is not empty and lies entirely inside this geometry.
    pub fn check_rect(&self, rect: &DamageRect) -> Result<(), FrameError> {
        let inside = |start: u32, len: u32, limit: u32| {
            len > 0 && start.checked_add(len).is_some_and(|end| end <= limit)
        };
        if inside(rect.x(), rect.width(), self.width)
            && inside(rect.y(), rect.height(), self.height)
        {
            Ok(())
        } else {
            Err(FrameError::RectOutOfBounds {
                x: rect.x(),
                y: rect.y(),
                width: rect.width(),
                height: rect.height(),
            })
        }
    }
}

/// A memory mapping of a whole file, unmapped on drop.
#[derive(Debug)]
struct Mapping {
    ptr: NonNull<c_void>,
    len: usize,
}

// SAFETY: `Mapping` owns its pages like a `Box<[u8]>` owns its allocation; it is only an address
// and a length, and nothing about it is tied to the thread that created it.
unsafe impl Send for Mapping {}
// SAFETY: shared references to a `Mapping` give only the address and length; reading and writing
// the pages goes through the owning buffer types, whose methods keep Rust's aliasing rules.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Maps all `len` bytes of `fd`, shared.
    fn new(fd: BorrowedFd<'_>, len: usize, prot: ProtFlags) -> Result<Self, Error> {
        // SAFETY: a null hint lets the kernel choose a fresh address range, so no existing memory
        // is replaced. `len` is the file's size, sealed so it cannot change under the mapping.
        let ptr =
            unsafe { rustix::mm::mmap(std::ptr::null_mut(), len, prot, MapFlags::SHARED, fd, 0) }?;
        // A successful `mmap` never returns null for a null hint (the zero page is never mapped
        // there), but a null would be a kernel bug we refuse rather than trust.
        let ptr = NonNull::new(ptr).ok_or(Error::Io(Errno::FAULT.into()))?;
        Ok(Self { ptr, len })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` are exactly the range `mmap` returned, and no reference into it
        // outlives `self` (the owning buffers hand out only borrows of `self`).
        // An error here would mean the range was not mapped; nothing can be done in a destructor.
        let _ = unsafe { rustix::mm::munmap(self.ptr.as_ptr(), self.len) };
    }
}

/// The worker's side of a framebuffer: a sealed `memfd` mapped writable.
#[derive(Debug)]
pub struct WritableBuffer {
    map: Mapping,
    fd: OwnedFd,
    geometry: BufferGeometry,
}

impl WritableBuffer {
    /// Creates a sealed shared-memory buffer for `geometry`, filled with zeros, with every page
    /// allocated (so the memory is committed now, not on first use).
    ///
    /// The `memfd` is close-on-exec and, where the kernel offers it (Linux 6.3), not executable
    /// (`MFD_NOEXEC_SEAL`).
    pub fn new(geometry: BufferGeometry) -> Result<Self, Error> {
        let fd = create_memfd()?;
        let len = geometry.byte_len();
        rustix::fs::ftruncate(&fd, len as u64)?;
        // Allocate every page now, so that the main process never reads a hole (module docs).
        rustix::fs::fallocate(&fd, FallocateFlags::empty(), 0, len as u64)?;
        rustix::fs::fcntl_add_seals(&fd, REQUIRED_SEALS)?;
        let map = Mapping::new(fd.as_fd(), len, ProtFlags::READ | ProtFlags::WRITE)?;
        Ok(Self { map, fd, geometry })
    }

    /// The buffer's geometry.
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// The pixels, row after row, to write into.
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        // SAFETY: the mapping is `len` bytes, readable and writable, and lives as long as `self`.
        // Only this process writes it (the main process, which is trusted, maps it read-only),
        // and `&mut self` makes this the only reference in this process.
        unsafe { std::slice::from_raw_parts_mut(self.map.ptr.as_ptr().cast::<u8>(), self.map.len) }
    }

    /// The pixels, row after row.
    pub fn pixels(&self) -> &[u8] {
        // SAFETY: as in `pixels_mut`; `&self` excludes a concurrent `&mut` in this process, and
        // the main process never writes the mapping.
        unsafe { std::slice::from_raw_parts(self.map.ptr.as_ptr().cast::<u8>(), self.map.len) }
    }

    /// The descriptor to send to the main process.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Creates the `memfd`, asking for `MFD_NOEXEC_SEAL` and falling back without it on kernels older
/// than 6.3, which refuse the unknown flag with `EINVAL`.
fn create_memfd() -> Result<OwnedFd, Error> {
    const NAME: &str = "my-cm-framebuffer";
    let base = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    match rustix::fs::memfd_create(NAME, base | MemfdFlags::NOEXEC_SEAL) {
        Err(Errno::INVAL) => Ok(rustix::fs::memfd_create(NAME, base)?),
        other => Ok(other?),
    }
}

/// The main process's side of a framebuffer: a checked `memfd` mapped read-only.
///
/// A handle: clones share the one mapping, which is unmapped when the last clone is dropped. So a
/// frame being uploaded keeps its pages mapped even if the worker replaces the buffer meanwhile.
#[derive(Debug, Clone)]
pub struct ReadOnlyBuffer {
    map: Arc<Mapping>,
    geometry: BufferGeometry,
}

impl ReadOnlyBuffer {
    /// Checks a received descriptor and maps it read-only.
    ///
    /// The descriptor must be open for reading, a regular file in shared memory (`memfd`, not
    /// huge page backed), sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`, exactly as
    /// large as `geometry` says, and fully allocated. The seals are checked before the size: once
    /// they are in place the size can no longer change, so the size checked is the size mapped.
    /// The descriptor is closed once mapped; the mapping does not need it.
    pub fn from_fd(fd: OwnedFd, geometry: BufferGeometry) -> Result<Self, Error> {
        let stat = rustix::fs::fstat(&fd)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(FdRejection::NotARegularFile.into());
        }
        let flags = rustix::fs::fcntl_getfl(&fd)?;
        let access = flags & OFlags::ACCMODE;
        if flags.contains(OFlags::PATH) || !(access == OFlags::RDONLY || access == OFlags::RDWR) {
            return Err(FdRejection::NotReadable.into());
        }
        let statfs = rustix::fs::fstatfs(&fd)?;
        // `f_type` is a signed C long on some architectures; magic numbers are compared as bits.
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let fs_type = statfs.f_type as u64;
        if fs_type != TMPFS_MAGIC {
            return Err(FdRejection::NotSharedMemory.into());
        }
        let seals = match rustix::fs::fcntl_get_seals(&fd) {
            Ok(seals) => seals,
            // Files that do not support sealing answer `EINVAL`.
            Err(Errno::INVAL) => SealFlags::empty(),
            Err(errno) => return Err(errno.into()),
        };
        if !seals.contains(REQUIRED_SEALS) {
            return Err(FdRejection::MissingSeals {
                present: seals.bits(),
            }
            .into());
        }
        let len = geometry.byte_len();
        let sealed = rustix::fs::fstat(&fd)?;
        let actual = u64::try_from(sealed.st_size).unwrap_or(u64::MAX);
        if actual != len as u64 {
            return Err(FdRejection::WrongSize {
                expected: len as u64,
                actual,
            }
            .into());
        }
        // `st_blocks` counts 512-byte units whatever the file system's block size.
        #[allow(clippy::useless_conversion, clippy::unnecessary_cast)]
        let allocated = (sealed.st_blocks as u64).saturating_mul(512);
        if allocated < len as u64 {
            return Err(FdRejection::Sparse {
                expected: len as u64,
                allocated,
            }
            .into());
        }
        let map = Mapping::new(fd.as_fd(), len, ProtFlags::READ)?;
        Ok(Self {
            map: Arc::new(map),
            geometry,
        })
    }

    /// Whether `other` is a handle to the same mapping.
    pub(crate) fn same_mapping(&self, other: &ReadOnlyBuffer) -> bool {
        Arc::ptr_eq(&self.map, &other.map)
    }

    /// The buffer's geometry.
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// The size of the mapping in bytes.
    pub fn len(&self) -> usize {
        self.map.len
    }

    /// Always false: a geometry is at least one pixel.
    pub fn is_empty(&self) -> bool {
        self.map.len == 0
    }

    /// The start of the read-only mapping, for handing to a GPU upload. Valid while this handle
    /// (or a clone of it) is alive. The bytes behind it may change at any time (the worker writes
    /// them); read them only by copying, never through a Rust reference, and only within
    /// [`len`](Self::len) bytes.
    pub fn as_ptr(&self) -> *const u8 {
        self.map.ptr.as_ptr().cast::<u8>().cast_const()
    }

    /// Copies the pixels of `rect` into `dst`, row after row with no padding, so `dst` must be
    /// exactly `rect.width × rect.height × bytes per pixel` long.
    pub fn copy_rect(&self, rect: &DamageRect, dst: &mut [u8]) -> Result<(), FrameError> {
        self.geometry.check_rect(rect)?;
        let bpp = self.geometry.format.bytes_per_pixel() as usize;
        let row_bytes = rect.width() as usize * bpp;
        let expected = row_bytes * rect.height() as usize;
        if dst.len() != expected {
            return Err(FrameError::Destination {
                expected,
                actual: dst.len(),
            });
        }
        let stride = self.geometry.stride();
        let base = self.as_ptr();
        for (row, out) in dst.chunks_exact_mut(row_bytes).enumerate() {
            let offset = (rect.y() as usize + row) * stride + rect.x() as usize * bpp;
            // SAFETY: `check_rect` proved x + width ≤ buffer width and y + height ≤ buffer
            // height, so `offset + row_bytes` ≤ stride × height = the mapping's length, and the
            // mapping is readable and alive for `&self` (the `Arc` keeps it mapped).
            // Said plainly: this is a formally racy read. The worker, another process, may write
            // these bytes while they are copied, and Rust's memory model does not define such a
            // race. It is the accepted practice for shared-memory pixel buffers (Wayland's
            // `wl_shm` compositors read client buffers the same way): the read goes through a raw
            // pointer, no reference to the shared bytes is ever formed, the destination is ours
            // alone, and any interleaving of bytes is still a valid `[u8]` (torn pixels at worst,
            // which are only drawn, never interpreted).
            unsafe {
                std::ptr::copy_nonoverlapping(base.add(offset), out.as_mut_ptr(), row_bytes);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geometry(width: u32, height: u32) -> Result<BufferGeometry, Error> {
        Ok(BufferGeometry::new(width, height, PixelFormat::Xrgb8888)?)
    }

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Result<DamageRect, Error> {
        DamageRect::new(x, y, width, height).ok_or(Error::Frame(FrameError::RectOutOfBounds {
            x,
            y,
            width,
            height,
        }))
    }

    #[test]
    fn geometry_limits() -> Result<(), Error> {
        assert!(BufferGeometry::new(0, 10, PixelFormat::Xrgb8888).is_err());
        assert!(BufferGeometry::new(10, 0, PixelFormat::Xrgb8888).is_err());
        assert!(BufferGeometry::new(MAX_DIMENSION + 1, 1, PixelFormat::Xrgb8888).is_err());
        assert!(BufferGeometry::new(MAX_DIMENSION, 4096, PixelFormat::Xrgb8888).is_ok());
        assert_eq!(
            BufferGeometry::new(MAX_DIMENSION, MAX_DIMENSION, PixelFormat::Xrgb8888),
            Err(GeometryError::TooLarge {
                max: MAX_BUFFER_BYTES
            })
        );
        assert_eq!(geometry(3, 2)?.byte_len(), 24);
        assert_eq!(geometry(3, 2)?.stride(), 12);
        Ok(())
    }

    #[test]
    fn decoding_refuses_an_invalid_geometry() {
        let wire = GeometryWire {
            width: 0,
            height: 5,
            format: PixelFormat::Xrgb8888,
        };
        let bytes = postcard::to_allocvec(&wire).unwrap_or_default();
        assert!(!bytes.is_empty());
        assert!(postcard::from_bytes::<BufferGeometry>(&bytes).is_err());
    }

    #[test]
    fn rect_checks_are_overflow_safe() -> Result<(), Error> {
        let g = geometry(100, 50)?;
        assert!(g.check_rect(&rect(0, 0, 100, 50)?).is_ok());
        assert!(g.check_rect(&rect(99, 49, 1, 1)?).is_ok());
        assert!(g.check_rect(&rect(1, 0, 100, 1)?).is_err());
        assert!(g.check_rect(&rect(0, 50, 1, 1)?).is_err());
        assert!(g.check_rect(&rect(MAX_DIMENSION - 1, 0, 1, 1)?).is_err());
        assert_eq!(g.full_rect(), rect(0, 0, 100, 50)?);
        // Empty and overflowing rectangles cannot even be made.
        assert!(DamageRect::new(0, 0, 0, 1).is_none());
        assert!(DamageRect::new(u32::MAX, 0, 2, 1).is_none());
        Ok(())
    }

    #[test]
    fn writable_buffer_is_sealed_and_sized() -> Result<(), Error> {
        let mut buffer = WritableBuffer::new(geometry(4, 3)?)?;
        assert_eq!(buffer.pixels().len(), 48);
        assert!(buffer.pixels().iter().all(|&b| b == 0));
        buffer.pixels_mut()[0] = 7;
        let seals = rustix::fs::fcntl_get_seals(buffer.fd())?;
        assert!(seals.contains(REQUIRED_SEALS));
        // The seals hold: the size can change neither way.
        assert!(rustix::fs::ftruncate(buffer.fd(), 0).is_err());
        assert!(rustix::fs::ftruncate(buffer.fd(), 4096).is_err());
        // Every page is allocated before the buffer leaves the worker.
        let stat = rustix::fs::fstat(buffer.fd())?;
        assert!(stat.st_blocks as u64 * 512 >= 48);
        Ok(())
    }

    #[test]
    fn read_only_buffer_sees_the_writers_pixels() -> Result<(), Error> {
        let g = geometry(4, 3)?;
        let mut writer = WritableBuffer::new(g)?;
        for (i, byte) in writer.pixels_mut().iter_mut().enumerate() {
            *byte = i as u8;
        }
        let fd = rustix::io::dup(writer.fd())?;
        let reader = ReadOnlyBuffer::from_fd(fd, g)?;
        assert_eq!(reader.len(), 48);
        // Pixels (1,1) to (2,2): rows 1 and 2 (stride 16), bytes 4..12 of each row.
        let mut out = [0u8; 16];
        reader.copy_rect(&rect(1, 1, 2, 2)?, &mut out)?;
        assert_eq!(
            out,
            [
                20, 21, 22, 23, 24, 25, 26, 27, 36, 37, 38, 39, 40, 41, 42, 43
            ]
        );
        // A later write is visible through the shared mapping.
        writer.pixels_mut()[47] = 0xaa;
        let mut last = [0u8; 4];
        reader.copy_rect(&rect(3, 2, 1, 1)?, &mut last)?;
        assert_eq!(last, [44, 45, 46, 0xaa]);
        Ok(())
    }

    #[test]
    fn copy_rect_checks_bounds_and_destination() -> Result<(), Error> {
        let g = geometry(4, 3)?;
        let writer = WritableBuffer::new(g)?;
        let reader = ReadOnlyBuffer::from_fd(rustix::io::dup(writer.fd())?, g)?;
        let mut out = [0u8; 4];
        assert!(matches!(
            reader.copy_rect(&rect(4, 0, 1, 1)?, &mut out),
            Err(FrameError::RectOutOfBounds { .. })
        ));
        let mut wrong = [0u8; 5];
        assert_eq!(
            reader.copy_rect(&rect(0, 0, 1, 1)?, &mut wrong),
            Err(FrameError::Destination {
                expected: 4,
                actual: 5
            })
        );
        Ok(())
    }

    #[test]
    fn unsealed_memfd_is_refused() -> Result<(), Error> {
        let fd = rustix::fs::memfd_create("test", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
        rustix::fs::ftruncate(&fd, 48)?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(fd, geometry(4, 3)?),
            Err(Error::FdRejected(FdRejection::MissingSeals { .. }))
        ));
        Ok(())
    }

    #[test]
    fn partly_sealed_memfd_is_refused() -> Result<(), Error> {
        let fd = rustix::fs::memfd_create("test", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
        rustix::fs::ftruncate(&fd, 48)?;
        // Without F_SEAL_GROW the file could still grow; without F_SEAL_SEAL nothing stops a
        // later change. Both seals are required, not just F_SEAL_SHRINK.
        rustix::fs::fcntl_add_seals(&fd, SealFlags::SHRINK)?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(fd, geometry(4, 3)?),
            Err(Error::FdRejected(FdRejection::MissingSeals { .. }))
        ));
        Ok(())
    }

    #[test]
    fn memfd_without_sealing_support_is_refused() -> Result<(), Error> {
        // Created without MFD_ALLOW_SEALING: it carries F_SEAL_SEAL and nothing else.
        let fd = rustix::fs::memfd_create("test", MemfdFlags::CLOEXEC)?;
        rustix::fs::ftruncate(&fd, 48)?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(fd, geometry(4, 3)?),
            Err(Error::FdRejected(FdRejection::MissingSeals { .. }))
        ));
        Ok(())
    }

    #[test]
    fn wrongly_sized_memfd_is_refused() -> Result<(), Error> {
        let writer = WritableBuffer::new(geometry(4, 3)?)?;
        let fd = rustix::io::dup(writer.fd())?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(fd, geometry(4, 4)?),
            Err(Error::FdRejected(FdRejection::WrongSize {
                expected: 64,
                actual: 48
            }))
        ));
        Ok(())
    }

    #[test]
    fn non_files_are_refused() -> Result<(), Error> {
        let (a, _b) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(a, geometry(1, 1)?),
            Err(Error::FdRejected(FdRejection::NotARegularFile))
        ));
        let (read, _write) = std::io::pipe()?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(read.into(), geometry(1, 1)?),
            Err(Error::FdRejected(FdRejection::NotARegularFile))
        ));
        Ok(())
    }

    #[test]
    fn regular_files_outside_shared_memory_are_refused() -> Result<(), Error> {
        // A regular file on procfs: never shared memory, wherever the build runs (a file in the
        // target folder would be on tmpfs when the target folder is).
        let file = std::fs::File::open("/proc/self/status")?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(file.into(), geometry(1, 1)?),
            Err(Error::FdRejected(FdRejection::NotSharedMemory))
        ));
        Ok(())
    }

    #[test]
    fn sparse_memfd_is_refused() -> Result<(), Error> {
        // Sealed and of the right size, but no page allocated: every read would fault one in.
        let fd = rustix::fs::memfd_create("test", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
        rustix::fs::ftruncate(&fd, 48)?;
        rustix::fs::fcntl_add_seals(&fd, REQUIRED_SEALS)?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(fd, geometry(4, 3)?),
            Err(Error::FdRejected(FdRejection::Sparse {
                expected: 48,
                allocated: 0
            }))
        ));
        Ok(())
    }

    #[test]
    fn write_only_descriptor_is_refused() -> Result<(), Error> {
        let writer = WritableBuffer::new(geometry(4, 3)?)?;
        // The same memfd reopened write-only through /proc.
        let path = format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&writer.fd())
        );
        let write_only = rustix::fs::open(
            path.as_str(),
            OFlags::WRONLY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(write_only, geometry(4, 3)?),
            Err(Error::FdRejected(FdRejection::NotReadable))
        ));
        Ok(())
    }

    #[test]
    fn huge_page_memfd_is_refused() -> Result<(), Error> {
        let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING | MemfdFlags::HUGETLB;
        let Ok(fd) = rustix::fs::memfd_create("test", flags) else {
            // This kernel offers no huge page memfds, so none can arrive either.
            return Ok(());
        };
        assert!(matches!(
            ReadOnlyBuffer::from_fd(fd, geometry(1, 1)?),
            Err(Error::FdRejected(FdRejection::NotSharedMemory))
        ));
        Ok(())
    }

    #[test]
    fn plain_shared_memory_file_is_refused() -> Result<(), Error> {
        // A file in /dev/shm is on tmpfs like a memfd, but cannot be sealed: it reports only
        // F_SEAL_SEAL, so its size could change under a mapping.
        let path = format!("/dev/shm/my-cm-ipc-test-{}", std::process::id());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        std::fs::remove_file(&path)?;
        file.set_len(4)?;
        assert!(matches!(
            ReadOnlyBuffer::from_fd(file.into(), geometry(1, 1)?),
            Err(Error::FdRejected(FdRejection::MissingSeals { .. }))
        ));
        Ok(())
    }
}
