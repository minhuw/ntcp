// SPDX-License-Identifier: MIT
//! Owned unread fast-RX `RxFrame` FIFO staging queue shared by `ntcp-native`
//! and `ntcp-socket`.

use ntcp_io::RxFrame;
use std::collections::VecDeque;

/// Reusable per-connection FIFO overflow queue of owned unread fast-RX frames
/// (always strictly older than any transient borrowed burst slot).
///
/// Tracks exact unread byte count and pinned frame truesize so pipelined
/// `Endpoint::fast_path_tx_reply_pipelined` / `fast_path_tx_pure_ack_pipelined` compute
/// bit-exact `select_receive_window` while staying on `FAST_PATH_OK`.
#[derive(Default)]
pub struct PendingFastRx {
    pub frames: VecDeque<RxFrame>,
    pub bytes: usize,
    pub truesize: u32,
}

impl PendingFastRx {
    #[inline(always)]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[inline(always)]
    pub fn frame_count_u16(&self) -> u16 {
        self.frames.len().min(usize::from(u16::MAX)) as u16
    }

    #[inline(always)]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    #[inline(always)]
    pub fn truesize(&self) -> u32 {
        self.truesize
    }

    #[inline(always)]
    pub fn push_back(&mut self, frame: RxFrame) {
        if frame.is_empty() {
            return;
        }
        self.bytes += frame.len();
        self.truesize = self
            .truesize
            .saturating_add(frame.truesize().min(u32::MAX as usize) as u32);
        self.frames.push_back(frame);
    }

    #[inline(always)]
    pub fn pop_front(&mut self) -> Option<RxFrame> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        self.truesize = self
            .truesize
            .saturating_sub(frame.truesize().min(u32::MAX as usize) as u32);
        Some(frame)
    }

    /// Drain up to `dst.len()` bytes from the front of the queue into `dst`,
    /// advancing partial frames in place while preserving exact pinned truesize
    /// until each frame is completely consumed.
    #[inline]
    pub fn read_into(&mut self, dst: &mut [u8]) -> usize {
        let mut copied = 0usize;
        while copied < dst.len() {
            let Some(front) = self.frames.front_mut() else {
                break;
            };
            let slice = front.as_slice();
            let take = slice.len().min(dst.len() - copied);
            dst[copied..copied + take].copy_from_slice(&slice[..take]);
            copied += take;
            if take == slice.len() {
                let popped = self.frames.pop_front().expect("front exists");
                self.bytes -= take;
                self.truesize = self
                    .truesize
                    .saturating_sub(popped.truesize().min(u32::MAX as usize) as u32);
            } else {
                front.advance(take);
                self.bytes -= take;
            }
        }
        copied
    }

    /// Non-destructively copy up to `dst.len()` bytes from the front of the queue.
    #[inline]
    pub fn peek_into(&self, dst: &mut [u8]) -> usize {
        let mut copied = 0usize;
        for frame in &self.frames {
            if copied >= dst.len() {
                break;
            }
            let slice = frame.as_slice();
            let take = slice.len().min(dst.len() - copied);
            dst[copied..copied + take].copy_from_slice(&slice[..take]);
            copied += take;
        }
        copied
    }

    #[inline]
    pub fn clear(&mut self) -> bool {
        let had = !self.frames.is_empty();
        self.frames.clear();
        self.bytes = 0;
        self.truesize = 0;
        had
    }

    #[cold]
    #[inline(never)]
    pub fn drain_to_options(&mut self) -> Vec<Option<RxFrame>> {
        let mut out = Vec::with_capacity(self.frames.len());
        while let Some(frame) = self.frames.pop_front() {
            out.push(Some(frame));
        }
        self.bytes = 0;
        self.truesize = 0;
        out
    }

    #[cold]
    #[inline(never)]
    pub fn restore_from_options(&mut self, frames: Vec<Option<RxFrame>>) {
        for frame in frames.into_iter().flatten() {
            self.push_back(frame);
        }
    }
}
