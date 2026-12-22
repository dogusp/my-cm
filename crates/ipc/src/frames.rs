//! Both sides' bookkeeping of a session's framebuffers, and the hand-over protocol of
//! ARCHITECTURE section 2.4 that it enforces.
//!
//! A buffer belongs to the worker until a [`crate::FromWorker::Damage`] hands it over, and to the
//! main process until it sends [`crate::ToWorker::BufferReleased`]. The worker writes only into
//! buffers it owns, replaces (on a resize) only buffers it owns, and hands over only a buffer it
//! owns. The main process's [`FrameReceiver`] refuses a worker that breaks this; the worker's
//! [`FrameSender`] cannot break it.
//!
//! The main process keeps one texture per session and uploads only the damaged rectangles of each
//! frame into it. So a frame's buffer needs correct pixels only inside its own rectangles, and the
//! rectangles are everything that changed since the previous frame. When no buffer is free, the
//! worker keeps adding to the pending damage instead of queueing frames: intermediate frames are
//! dropped, never queued without bound.

use crate::bounded::BoundedVec;
use crate::error::{Error, FrameError};
use crate::message::{BufferId, DamageRect, FromWorker, MAX_BUFFERS, MAX_DAMAGE_RECTS, ToWorker};
use crate::shm::{BufferGeometry, ReadOnlyBuffer, WritableBuffer};

#[derive(Debug)]
struct RecvSlot {
    buffer: ReadOnlyBuffer,
    held: bool,
}

/// The main process's side: at most [`MAX_BUFFERS`] buffers are mapped at any time, whatever the
/// worker sends.
#[derive(Debug, Default)]
pub(crate) struct FrameReceiver {
    slots: [Option<RecvSlot>; MAX_BUFFERS as usize],
}

/// A frame the main process holds: the buffer (kept mapped by this handle) and the rectangles to
/// upload from it, each checked to lie inside the buffer.
///
/// Hand it back with [`crate::AsyncMainEndpoint::release`] once the rectangles are copied; until
/// then the worker cannot write into that buffer. A clone of [`buffer`](Self::buffer) may outlive
/// the release (for an upload still running): the mapping stays valid, though the worker may then
/// write into it again.
#[derive(Debug)]
pub struct HeldFrame {
    id: BufferId,
    buffer: ReadOnlyBuffer,
    rects: BoundedVec<DamageRect, MAX_DAMAGE_RECTS>,
}

impl HeldFrame {
    /// Which of the session's buffers this is.
    pub fn id(&self) -> BufferId {
        self.id
    }

    /// The buffer, mapped read-only.
    pub fn buffer(&self) -> &ReadOnlyBuffer {
        &self.buffer
    }

    /// The rectangles that changed since the previous frame; each lies inside the buffer and
    /// there is at least one.
    pub fn rects(&self) -> &[DamageRect] {
        &self.rects
    }
}

impl FrameReceiver {
    /// The slot of `id`. A `BufferId` is below `MAX_BUFFERS` by construction (also when decoded),
    /// and `slots` has `MAX_BUFFERS` entries, so the index is always in range.
    fn slot(&mut self, id: BufferId) -> &mut Option<RecvSlot> {
        &mut self.slots[usize::from(id.index())]
    }

    /// Whether the worker may replace buffer `id` now: not while the main process holds it.
    /// Checked before the new buffer is mapped, so a refused one is never mapped.
    pub(crate) fn check_attach(&self, id: BufferId) -> Result<(), Error> {
        let held = self.slots[usize::from(id.index())]
            .as_ref()
            .is_some_and(|slot| slot.held);
        if held {
            return Err(FrameError::BufferHeld(id.index()).into());
        }
        Ok(())
    }

    /// Takes a buffer the worker sent, replacing the earlier buffer with the same id (its
    /// mapping lives on while a clone of it does). Refused if the main process holds that buffer.
    pub(crate) fn attach(&mut self, id: BufferId, buffer: ReadOnlyBuffer) -> Result<(), Error> {
        self.check_attach(id)?;
        *self.slot(id) = Some(RecvSlot {
            buffer,
            held: false,
        });
        Ok(())
    }

    /// Checks a frame: `id` is a buffer the worker owns, the rectangles are non-empty and each
    /// inside it. Then the buffer is held until [`release`](Self::release). A refused frame
    /// changes nothing.
    pub(crate) fn damage(
        &mut self,
        id: BufferId,
        rects: BoundedVec<DamageRect, MAX_DAMAGE_RECTS>,
    ) -> Result<HeldFrame, Error> {
        let slot = self
            .slot(id)
            .as_mut()
            .ok_or(FrameError::UnknownBuffer(id.index()))?;
        if slot.held {
            return Err(FrameError::BufferHeld(id.index()).into());
        }
        if rects.is_empty() {
            return Err(FrameError::EmptyDamage.into());
        }
        let geometry = slot.buffer.geometry();
        for rect in rects.iter() {
            geometry.check_rect(rect)?;
        }
        slot.held = true;
        Ok(HeldFrame {
            id,
            buffer: slot.buffer.clone(),
            rects,
        })
    }

    /// Hands a held frame back; returns the message to send. Refused for a frame that is not
    /// this receiver's current held buffer.
    pub(crate) fn release(&mut self, frame: HeldFrame) -> Result<ToWorker, Error> {
        match self.slot(frame.id).as_mut() {
            Some(slot) if slot.held && slot.buffer.same_mapping(&frame.buffer) => {
                slot.held = false;
                Ok(ToWorker::BufferReleased { buffer: frame.id })
            }
            _ => Err(FrameError::BufferNotHeld(frame.id.index()).into()),
        }
    }
}

#[derive(Debug)]
struct SendSlot {
    buffer: WritableBuffer,
    held: bool,
    /// Made for an earlier geometry; replaced when the main process releases it.
    stale: bool,
    /// Sent to the main process. A buffer is drawn into only once the main process has it.
    announced: bool,
}

/// The worker's side: owns the session's buffers, hands out only a free one, and keeps the
/// damage that is still to be sent.
#[derive(Debug, Default)]
pub(crate) struct FrameSender {
    geometry: Option<BufferGeometry>,
    slots: [Option<SendSlot>; MAX_BUFFERS as usize],
    pending: Vec<DamageRect>,
}

/// The buffer a worker draws a frame into ([`crate::AsyncWorkerEndpoint::present`]).
#[derive(Debug)]
pub struct FrameTarget<'a> {
    pixels: &'a mut [u8],
    geometry: BufferGeometry,
    rects: &'a [DamageRect],
}

impl FrameTarget<'_> {
    /// The buffer's pixels, row after row ([`BufferGeometry::stride`] bytes per row).
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        self.pixels
    }

    /// The buffer's geometry.
    pub fn geometry(&self) -> BufferGeometry {
        self.geometry
    }

    /// The rectangles to write: everything that changed since the previous frame. Only these
    /// are read by the main process; the rest of the buffer may hold anything.
    pub fn rects(&self) -> &[DamageRect] {
        self.rects
    }
}

impl FrameSender {
    fn slot(&mut self, id: BufferId) -> &mut Option<SendSlot> {
        // In range: see `FrameReceiver::slot`.
        &mut self.slots[usize::from(id.index())]
    }

    /// Sets the screen size: makes new buffers for the slots the worker owns now and marks the
    /// held ones to be replaced when they come back. New buffers are to be sent
    /// ([`unannounced`](Self::unannounced)). The whole screen becomes pending damage.
    pub(crate) fn resize(&mut self, geometry: BufferGeometry) -> Result<(), Error> {
        for id in BufferId::all() {
            let slot = self.slot(id);
            match slot {
                Some(s) if s.held => s.stale = true,
                _ => {
                    *slot = Some(SendSlot {
                        buffer: WritableBuffer::new(geometry)?,
                        held: false,
                        stale: false,
                        announced: false,
                    });
                }
            }
        }
        self.geometry = Some(geometry);
        self.pending = vec![geometry.full_rect()];
        Ok(())
    }

    /// The buffers made but not yet sent to the main process, in order.
    pub(crate) fn unannounced(&self) -> Vec<BufferId> {
        BufferId::all()
            .filter(|&id| {
                self.slots[usize::from(id.index())]
                    .as_ref()
                    .is_some_and(|slot| !slot.announced)
            })
            .collect()
    }

    /// Records that buffer `id` reached the main process.
    pub(crate) fn mark_announced(&mut self, id: BufferId) {
        if let Some(slot) = self.slot(id) {
            slot.announced = true;
        }
    }

    /// The buffer of `id`, to send.
    pub(crate) fn buffer(&self, id: BufferId) -> Option<&WritableBuffer> {
        self.slots[usize::from(id.index())]
            .as_ref()
            .map(|slot| &slot.buffer)
    }

    /// Records a changed area of the screen. Past [`MAX_DAMAGE_RECTS`] rectangles, all of them
    /// merge into their bounding box.
    pub(crate) fn add_damage(&mut self, rect: DamageRect) -> Result<(), Error> {
        let geometry = self.geometry.ok_or(FrameError::NoBuffers)?;
        geometry.check_rect(&rect)?;
        if self.pending.len() < MAX_DAMAGE_RECTS {
            self.pending.push(rect);
        } else {
            let merged = self.pending.iter().fold(rect, |all, r| all.union(r));
            self.pending = vec![merged];
        }
        Ok(())
    }

    /// The main process handed `id` back. A buffer made for an earlier geometry is replaced
    /// now, and the new one is to be sent ([`unannounced`](Self::unannounced)).
    pub(crate) fn released(&mut self, id: BufferId) -> Result<(), Error> {
        let geometry = self.geometry;
        let slot = self
            .slot(id)
            .as_mut()
            .filter(|slot| slot.held)
            .ok_or(FrameError::BufferNotHeld(id.index()))?;
        slot.held = false;
        if let (true, Some(geometry)) = (slot.stale, geometry) {
            slot.buffer = WritableBuffer::new(geometry)?;
            slot.stale = false;
            slot.announced = false;
        }
        Ok(())
    }

    /// If there is pending damage and a free buffer the main process has: lets `draw` write the pending rectangles into
    /// it, marks it held and returns the message that hands it over. `None` when there is
    /// nothing to send or no free buffer (the damage stays pending for the next call).
    pub(crate) fn present(
        &mut self,
        draw: impl FnOnce(FrameTarget<'_>),
    ) -> Result<Option<FromWorker>, Error> {
        let Some(geometry) = self.geometry else {
            return Ok(None);
        };
        if self.pending.is_empty() {
            return Ok(None);
        }
        let free = BufferId::all()
            .zip(self.slots.iter_mut())
            .find_map(|(id, slot)| {
                slot.as_mut()
                    .filter(|slot| slot.announced && !slot.held && !slot.stale)
                    .map(|slot| (id, slot))
            });
        let Some((id, slot)) = free else {
            return Ok(None);
        };
        let pending = std::mem::take(&mut self.pending);
        draw(FrameTarget {
            pixels: slot.buffer.pixels_mut(),
            geometry,
            rects: &pending,
        });
        slot.held = true;
        Ok(Some(FromWorker::Damage {
            buffer: id,
            rects: BoundedVec::new(pending)?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shm::PixelFormat;

    fn pair(width: u32, height: u32) -> Result<(WritableBuffer, ReadOnlyBuffer), Error> {
        let geometry = BufferGeometry::new(width, height, PixelFormat::Xrgb8888)?;
        let writer = WritableBuffer::new(geometry)?;
        let reader = ReadOnlyBuffer::from_fd(rustix::io::dup(writer.fd())?, geometry)?;
        Ok((writer, reader))
    }

    fn id(index: u8) -> Result<BufferId, Error> {
        BufferId::new(index).ok_or(Error::Frame(FrameError::UnknownBuffer(index)))
    }

    fn rects(
        list: &[(u32, u32, u32, u32)],
    ) -> Result<BoundedVec<DamageRect, MAX_DAMAGE_RECTS>, Error> {
        let mut out = Vec::new();
        for &(x, y, w, h) in list {
            out.push(DamageRect::new(x, y, w, h).ok_or(Error::Frame(FrameError::EmptyDamage))?);
        }
        Ok(BoundedVec::new(out)?)
    }

    const WHOLE: (u32, u32, u32, u32) = (0, 0, 8, 4);

    fn announce_all(sender: &mut FrameSender) {
        for id in sender.unannounced() {
            sender.mark_announced(id);
        }
    }

    #[test]
    fn the_hand_over_cycle() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        let (_w0, r0) = pair(8, 4)?;
        let (_w1, r1) = pair(8, 4)?;
        frames.attach(id(0)?, r0)?;
        frames.attach(id(1)?, r1)?;
        let first = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        assert_eq!(first.buffer().len(), 128);
        let second = frames.damage(id(1)?, rects(&[WHOLE])?)?;
        assert_eq!(
            frames.release(first)?,
            ToWorker::BufferReleased { buffer: id(0)? }
        );
        frames.damage(id(0)?, rects(&[WHOLE])?)?;
        frames.release(second)?;
        Ok(())
    }

    #[test]
    fn protocol_violations_are_refused() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE])?),
            Err(Error::Frame(FrameError::UnknownBuffer(0)))
        ));
        let (_w0, r0) = pair(8, 4)?;
        frames.attach(id(0)?, r0)?;
        assert!(matches!(
            frames.damage(id(0)?, rects(&[])?),
            Err(Error::Frame(FrameError::EmptyDamage))
        ));
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE, (7, 0, 2, 1)])?),
            Err(Error::Frame(FrameError::RectOutOfBounds { .. }))
        ));
        // Refused frames leave the buffer with the worker.
        let held = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(matches!(
            frames.damage(id(0)?, rects(&[WHOLE])?),
            Err(Error::Frame(FrameError::BufferHeld(0)))
        ));
        let (_w, replacement) = pair(16, 8)?;
        assert!(matches!(
            frames.attach(id(0)?, replacement),
            Err(Error::Frame(FrameError::BufferHeld(0)))
        ));
        frames.release(held)?;
        Ok(())
    }

    #[test]
    fn a_frame_of_another_receiver_is_not_released_here() -> Result<(), Error> {
        let mut ours = FrameReceiver::default();
        let mut theirs = FrameReceiver::default();
        let (_w0, r0) = pair(8, 4)?;
        let (_w1, r1) = pair(8, 4)?;
        ours.attach(id(0)?, r0)?;
        theirs.attach(id(0)?, r1)?;
        let _held = ours.damage(id(0)?, rects(&[WHOLE])?)?;
        let foreign = theirs.damage(id(0)?, rects(&[WHOLE])?)?;
        assert!(matches!(
            ours.release(foreign),
            Err(Error::Frame(FrameError::BufferNotHeld(0)))
        ));
        Ok(())
    }

    #[test]
    fn an_old_mapping_outlives_its_replacement() -> Result<(), Error> {
        let mut frames = FrameReceiver::default();
        let (mut w0, r0) = pair(8, 4)?;
        w0.pixels_mut().fill(0x11);
        frames.attach(id(0)?, r0)?;
        let frame = frames.damage(id(0)?, rects(&[WHOLE])?)?;
        let upload = frame.buffer().clone();
        frames.release(frame)?;
        // The worker resizes: buffer 0 is replaced and its writer dropped.
        drop(w0);
        let (_w, bigger) = pair(16, 8)?;
        frames.attach(id(0)?, bigger)?;
        // The upload still running reads the old pages.
        let mut pixel = [0u8; 4];
        let corner = DamageRect::new(7, 3, 1, 1).ok_or(Error::Frame(FrameError::EmptyDamage))?;
        upload.copy_rect(&corner, &mut pixel)?;
        assert_eq!(pixel, [0x11; 4]);
        Ok(())
    }

    #[test]
    fn the_sender_hands_out_only_free_buffers_and_keeps_damage() -> Result<(), Error> {
        let mut sender = FrameSender::default();
        assert!(matches!(
            sender.add_damage(DamageRect::new(0, 0, 1, 1).ok_or(Error::Closed)?),
            Err(Error::Frame(FrameError::NoBuffers))
        ));
        let geometry = BufferGeometry::new(8, 4, PixelFormat::Xrgb8888)?;
        sender.resize(geometry)?;
        assert_eq!(sender.unannounced(), vec![id(0)?, id(1)?]);
        // Nothing is drawn into a buffer the main process does not have yet.
        assert!(sender.present(|_| {})?.is_none());
        announce_all(&mut sender);
        // The first frame is the whole screen.
        let mut seen = Vec::new();
        let first = sender.present(|target| seen = target.rects().to_vec())?;
        assert_eq!(seen, vec![geometry.full_rect()]);
        assert!(matches!(first, Some(FromWorker::Damage { buffer, .. }) if buffer == id(0)?));
        // Nothing pending: no frame.
        assert!(sender.present(|_| {})?.is_none());
        let dot = DamageRect::new(1, 1, 1, 1).ok_or(Error::Closed)?;
        sender.add_damage(dot)?;
        assert!(
            matches!(sender.present(|_| {})?, Some(FromWorker::Damage { buffer, .. }) if buffer == id(1)?)
        );
        // Both held: the next damage waits, and gathers.
        let other = DamageRect::new(5, 2, 2, 2).ok_or(Error::Closed)?;
        sender.add_damage(dot)?;
        sender.add_damage(other)?;
        let mut drew = false;
        assert!(sender.present(|_| drew = true)?.is_none());
        assert!(!drew);
        sender.released(id(0)?)?;
        assert!(sender.unannounced().is_empty());
        let mut seen = Vec::new();
        let next = sender.present(|target| seen = target.rects().to_vec())?;
        assert_eq!(seen, vec![dot, other]);
        assert!(matches!(next, Some(FromWorker::Damage { buffer, .. }) if buffer == id(0)?));
        // A release of a buffer the main process does not hold is refused.
        assert!(sender.released(id(0)?).is_ok());
        assert!(matches!(
            sender.released(id(0)?),
            Err(Error::Frame(FrameError::BufferNotHeld(0)))
        ));
        Ok(())
    }

    #[test]
    fn damage_beyond_the_limit_merges() -> Result<(), Error> {
        let mut sender = FrameSender::default();
        sender.resize(BufferGeometry::new(1000, 10, PixelFormat::Xrgb8888)?)?;
        announce_all(&mut sender);
        sender.present(|_| {})?;
        for x in 0..=MAX_DAMAGE_RECTS as u32 {
            sender.add_damage(DamageRect::new(x, 0, 1, 1).ok_or(Error::Closed)?)?;
        }
        let mut seen = Vec::new();
        sender.present(|target| seen = target.rects().to_vec())?;
        assert_eq!(
            seen,
            vec![DamageRect::new(0, 0, MAX_DAMAGE_RECTS as u32 + 1, 1).ok_or(Error::Closed)?]
        );
        Ok(())
    }

    #[test]
    fn a_resize_replaces_held_buffers_when_they_return() -> Result<(), Error> {
        let mut sender = FrameSender::default();
        sender.resize(BufferGeometry::new(8, 4, PixelFormat::Xrgb8888)?)?;
        announce_all(&mut sender);
        sender.present(|_| {})?;
        let bigger = BufferGeometry::new(16, 8, PixelFormat::Xrgb8888)?;
        // Buffer 0 is held: only buffer 1 is replaced now.
        sender.resize(bigger)?;
        assert_eq!(sender.unannounced(), vec![id(1)?]);
        announce_all(&mut sender);
        let mut size = 0;
        let frame = sender.present(|mut target| size = target.pixels_mut().len())?;
        assert!(matches!(frame, Some(FromWorker::Damage { buffer, .. }) if buffer == id(1)?));
        assert_eq!(size, bigger.byte_len());
        // Buffer 0 comes back and is replaced at the new size, to be sent before it is used.
        sender.released(id(0)?)?;
        assert_eq!(sender.unannounced(), vec![id(0)?]);
        assert_eq!(sender.buffer(id(0)?).map(|b| b.geometry()), Some(bigger));
        Ok(())
    }
}
