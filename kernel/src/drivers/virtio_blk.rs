//! virtio-blk (virtio specification section 5.2): a disk of 512-byte
//! sectors behind one request queue.
//!
//! Every request is a descriptor chain: a 16-byte header (type, sector), the
//! data pages and a one-byte status the device writes last. Data goes
//! through DMA pages owned by the driver (bounce buffers), so callers can
//! pass any kernel buffer. A transfer larger than one chain is split into
//! several chains submitted together, so the device overlaps them.
//! MSI-X completion interrupts wake request waiters after a short spin.
//! Devices without an accepted queue vector retain yielding polling.

use super::virtio::{AsyncQueue, Buffer, Transport, VirtioError};
use crate::arch::timer::Deadline;
use crate::block::{BlockDev, BlockError, SECTOR_SIZE};
use crate::mem::{alloc_frame, phys_to_virt, PAGE_SIZE};
use crate::pci;
use crate::sync::KMutex;
use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

const MAX_IRQ_DISKS: usize = 16;
static DISKS: AtomicUsize = AtomicUsize::new(0);
static COMPLETIONS: [crate::waitq::WaitQueue; MAX_IRQ_DISKS] =
    [const { crate::waitq::WaitQueue::new() }; MAX_IRQ_DISKS];
static IRQ_COUNTS: [AtomicUsize; MAX_IRQ_DISKS] = [const { AtomicUsize::new(0) }; MAX_IRQ_DISKS];
static SLEPT: [AtomicUsize; MAX_IRQ_DISKS] = [const { AtomicUsize::new(0) }; MAX_IRQ_DISKS];
static COMPLETION_GEN: [core::sync::atomic::AtomicU64; MAX_IRQ_DISKS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; MAX_IRQ_DISKS];

fn completion_interrupt(index: u64) {
    if let Some(queue) = COMPLETIONS.get(index as usize) {
        if crate::smp::diagnostics_enabled() {
            IRQ_COUNTS[index as usize].fetch_add(1, Ordering::Relaxed);
        }
        COMPLETION_GEN[index as usize].fetch_add(1, Ordering::Release);
        queue.wake_all();
    }
}

pub fn log_stats() {
    for index in 0..DISKS.load(Ordering::Relaxed).min(MAX_IRQ_DISKS) {
        crate::kprintln!(
            "virtio-blk{index}: {} completion interrupts, {} completions after sleeping",
            IRQ_COUNTS[index].load(Ordering::Relaxed),
            SLEPT[index].load(Ordering::Relaxed)
        );
    }
}

/// Transitional and modern virtio-blk PCI device ids.
pub const DEVICE_IDS: [u16; 2] = [0x1001, 0x1042];

const F_RO: u64 = 1 << 5;
const F_FLUSH: u64 = 1 << 9;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const S_OK: u8 = 0;

/// Largest DMA run per request: 1 MiB. The queue size caps it; probes with a
/// smaller queue use fewer pages.
const MAX_DATA_PAGES: usize = 256;
const PAGE: usize = PAGE_SIZE as usize;
/// Chains submitted together for one call: the device works on them
/// concurrently, so a read-ahead run overlaps disk latency.
const SLOTS: usize = 4;
const TIMEOUT_MS: u64 = 5000;
const SPIN_POLLS: u32 = 1000;

// TEMP per-request timing.
static OPS: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
static OP_CYCLES: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
static OP_MAX: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
static OP_BYTES: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];
static OP_WAIT: [core::sync::atomic::AtomicU64; 3] = [const { core::sync::atomic::AtomicU64::new(0) }; 3];

fn slot(dir: Dir) -> usize {
    match dir {
        Dir::Read => 0,
        Dir::Write => 1,
        Dir::Flush => 2,
    }
}

/// (calls, total TSC cycles, max cycles, bytes, queue-wait cycles) per
/// direction: read, write, flush.
pub fn request_stats() -> [(u64, u64, u64, u64, u64); 3] {
    core::array::from_fn(|i| {
        let l = |a: &core::sync::atomic::AtomicU64| a.load(core::sync::atomic::Ordering::Relaxed);
        (l(&OPS[i]), l(&OP_CYCLES[i]), l(&OP_MAX[i]), l(&OP_BYTES[i]), l(&OP_WAIT[i]))
    })
}

struct Inner {
    queue: AsyncQueue,
    /// One header/status frame per slot: request header at offset 0, status
    /// byte at offset 16.
    headers: Vec<u64>,
    /// DMA data pages, `pages_per_slot` per slot.
    data: Vec<u64>,
    /// Descriptor chain templates side by side, `pages_per_slot + 2` per
    /// slot. Kept off the stack because the request path runs on deep
    /// write-back stacks.
    chains: alloc::boxed::Box<[Buffer]>,
    pages_per_slot: usize,
    /// Set after a timeout: the device may still own the buffers.
    failed: bool,
    /// Slots reserved by an in-flight request, with the head token the
    /// queue reported for its chain and whether its completion was reaped.
    busy: [bool; SLOTS],
    slot_head: [Option<u16>; SLOTS],
    slot_done: [bool; SLOTS],
}

pub struct VirtioBlk {
    name: String,
    location: pci::Address,
    capacity: u64,
    read_only: bool,
    can_flush: bool,
    data_pages: usize,
    inner: KMutex<Inner>,
    _transport: Transport,
    interrupt_index: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Read,
    Write,
    Flush,
}

impl VirtioBlk {
    pub fn probe(dev: &pci::Device, name: String) -> Result<VirtioBlk, VirtioError> {
        let t = Transport::new(dev)?;
        let features = t.negotiate(F_RO | F_FLUSH)?;
        let index = DISKS.fetch_add(1, Ordering::Relaxed);
        let vector = if index < MAX_IRQ_DISKS {
            crate::irq::allocate(completion_interrupt, index as u64).and_then(|vector| {
                let (address, data) = crate::arch::apic::msi_message(vector);
                if dev.enable_msix(address, data).is_ok() {
                    Some(vector)
                } else {
                    crate::irq::free(vector);
                    None
                }
            })
        } else {
            None
        };
        let queue = t.setup_async_queue(0, vector.map(|_| 0))?;
        let interrupt_index = vector.filter(|_| queue.has_interrupts()).map(|_| index);
        if let Some(vector) = vector {
            if interrupt_index.is_some() {
                crate::kprintln!("virtio-blk{index}: completion interrupts via MSI-X on vector {vector:#x}");
            } else {
                crate::irq::free(vector);
            }
        }
        // Each slot owns a chain and a status byte; keep one chain's worth of
        // descriptors for every slot.
        let pages_per_slot = (queue.size() as usize - 2 * SLOTS) / SLOTS;
        let pages_per_slot = pages_per_slot.min(MAX_DATA_PAGES / SLOTS);
        if pages_per_slot < 2 {
            return Err(VirtioError::NoQueue);
        }
        let pages = pages_per_slot * SLOTS;
        let mut headers = Vec::with_capacity(SLOTS);
        for _ in 0..SLOTS {
            headers.push(alloc_frame().ok_or(VirtioError::OutOfMemory)?);
        }
        let mut data = Vec::with_capacity(pages);
        for _ in 0..pages {
            data.push(alloc_frame().ok_or(VirtioError::OutOfMemory)?);
        }
        let chains = alloc::vec![Buffer { phys: 0, len: 0, device_writes: false }; SLOTS * (pages_per_slot + 2)]
            .into_boxed_slice();
        t.driver_ok();
        let capacity = t.device_config_u64(0);
        crate::kprintln!(
            "virtio-blk {}: {} at {}, {} sectors ({} MiB){}{}, queue {} entries at {:#x}",
            name,
            format!("{:04x}:{:04x}", dev.vendor, dev.device),
            dev.addr,
            capacity,
            capacity >> 11,
            if features & F_RO != 0 { ", read-only" } else { "" },
            if features & F_FLUSH != 0 { ", flush" } else { "" },
            queue.size(),
            queue.phys()
        );
        Ok(VirtioBlk {
            name,
            location: dev.addr,
            capacity,
            read_only: features & F_RO != 0,
            can_flush: features & F_FLUSH != 0,
            data_pages: pages,
            inner: KMutex::new(Inner {
                queue,
                headers,
                data,
                chains,
                pages_per_slot,
                failed: false,
                busy: [false; SLOTS],
                slot_head: [None; SLOTS],
                slot_done: [false; SLOTS],
            }),
            _transport: t,
            interrupt_index,
        })
    }

    /// Runs one request. `len` bytes of data are staged in the DMA pages.
    fn request(
        &self,
        dir: Dir,
        lba: u64,
        len: usize,
        stage: impl FnOnce(&[u64]),
        fetch: impl FnOnce(&[u64]),
    ) -> Result<(), BlockError> {
        let diag = crate::smp::diagnostics_enabled();
        let t0 = crate::arch::timer::tsc();
        let deadline = Deadline::after_ms(TIMEOUT_MS);
        let kind = match dir {
            Dir::Read => T_IN,
            Dir::Write => T_OUT,
            Dir::Flush => T_FLUSH,
        };
        let pages = len.div_ceil(PAGE);
        let mut page_list: Vec<u64> = Vec::with_capacity(pages);
        let lock_start = crate::arch::timer::tsc();
        let mut g = self.inner.lock();
        let wait_cycles = if diag { crate::arch::timer::tsc().wrapping_sub(lock_start) } else { 0 };
        if g.failed {
            return Err(BlockError::Io);
        }
        let per_slot = g.pages_per_slot;
        if pages > per_slot * SLOTS {
            return Err(BlockError::InvalidRequest);
        }
        let chunks = pages.div_ceil(per_slot).max(1);
        let mut slots = [0usize; SLOTS];
        loop {
            if g.failed {
                return Err(BlockError::Io);
            }
            let mut free = [0usize; SLOTS];
            let mut n = 0;
            for (i, &busy) in g.busy.iter().enumerate() {
                if !busy && n < SLOTS {
                    free[n] = i;
                    n += 1;
                }
            }
            if n >= chunks {
                for i in 0..chunks {
                    let sidx = free[i];
                    slots[i] = sidx;
                    g.busy[sidx] = true;
                    g.slot_head[sidx] = None;
                    g.slot_done[sidx] = false;
                }
                break;
            }
            drop(g);
            if deadline.expired() {
                return Err(BlockError::Io);
            }
            crate::sched::yield_now();
            g = self.inner.lock();
        }
        for i in 0..chunks {
            let first = i * per_slot;
            let count = pages.saturating_sub(first).min(per_slot);
            let sidx = slots[i];
            let base = sidx * per_slot;
            page_list.extend_from_slice(&g.data[base..base + count]);
        }
        drop(g);
        stage(&page_list);
        let mut g = self.inner.lock();
        if g.failed {
            for i in 0..chunks {
                let sidx = slots[i];
                g.busy[sidx] = false;
                g.slot_head[sidx] = None;
                g.slot_done[sidx] = false;
            }
            return Err(BlockError::Io);
        }
        {
            let Inner { headers, data, chains, .. } = &mut *g;
            for i in 0..chunks {
                let first = i * per_slot;
                let count = pages.saturating_sub(first).min(per_slot);
                let sidx = slots[i];
                let header = headers[sidx];
                let hv = phys_to_virt(header);
                // SAFETY: the header frame belongs to this slot and the device
                // does not own it until the chain below is queued.
                unsafe {
                    core::ptr::write_volatile(hv as *mut u32, kind);
                    core::ptr::write_volatile((hv + 4) as *mut u32, 0);
                    core::ptr::write_volatile((hv + 8) as *mut u64, lba + (first * PAGE / SECTOR_SIZE) as u64);
                    core::ptr::write_volatile((hv + 16) as *mut u8, 0xFF);
                }
                let cbase = sidx * (per_slot + 2);
                let chain = &mut chains[cbase..cbase + count + 2];
                chain[0] = Buffer { phys: header, len: 16, device_writes: false };
                for j in 0..count {
                    let n = (len - (first + j) * PAGE).min(PAGE) as u32;
                    chain[1 + j] = Buffer { phys: data[sidx * per_slot + j], len: n, device_writes: dir == Dir::Read };
                }
                chain[1 + count] = Buffer { phys: header + 16, len: 1, device_writes: true };
            }
        }
        // All chains of this call are queued before the doorbell: the device
        // then reads them concurrently instead of one round trip each.
        {
            let Inner { queue, chains, slot_head, slot_done, .. } = &mut *g;
            for i in 0..chunks {
                let sidx = slots[i];
                let count = pages.saturating_sub(i * per_slot).min(per_slot);
                let cbase = sidx * (per_slot + 2);
                // The slot sizing above guarantees room for every chain.
                let head = queue.add(&chains[cbase..cbase + count + 2]).expect("chains fit the queue");
                slot_head[sidx] = Some(head);
                slot_done[sidx] = false;
            }
            queue.kick();
        }
        drop(g);

        let mut completed = false;
        let mut polls = 0u32;
        while !completed {
            let gen = self
                .interrupt_index
                .map_or(0, |index| COMPLETION_GEN[index].load(core::sync::atomic::Ordering::Acquire));
            let mut drained = false;
            {
                let mut g = self.inner.lock();
                if g.failed {
                    return Err(BlockError::Io);
                }
                while let Some((head, _len)) = g.queue.pop_used() {
                    let mut matched = false;
                    for sidx in 0..SLOTS {
                        if g.busy[sidx] && !g.slot_done[sidx] && g.slot_head[sidx] == Some(head) {
                            g.slot_done[sidx] = true;
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        crate::kprintln!(
                            "virtio-blk {}: used an unknown descriptor {}; disk disabled",
                            self.name,
                            head
                        );
                        g.failed = true;
                        return Err(BlockError::Io);
                    }
                    drained = true;
                }
                let mut all_done = true;
                for i in 0..chunks {
                    if !g.slot_done[slots[i]] {
                        all_done = false;
                        break;
                    }
                }
                if all_done {
                    completed = true;
                }
            }
            if completed {
                break;
            }
            if deadline.expired() {
                let mut g = self.inner.lock();
                crate::kprintln!("virtio-blk {}: request timed out; disk disabled", self.name);
                g.failed = true;
                return Err(BlockError::Io);
            }
            if drained {
                polls = 0;
            } else if polls < SPIN_POLLS {
                polls += 1;
                core::hint::spin_loop();
            } else if let Some(index) = self.interrupt_index.filter(|_| {
                crate::arch::timer::healthy()
                    && crate::sched::current_tid() != 0
                    && crate::arch::cpu::interrupts_enabled()
            }) {
                let mut checks = 0;
                let result = crate::waitq::block_on(&[&COMPLETIONS[index]], Some(deadline.tick()), || {
                    checks += 1;
                    (COMPLETION_GEN[index].load(core::sync::atomic::Ordering::Acquire) != gen).then_some(())
                });
                match result {
                    Ok(()) => {
                        if checks > 2 && diag {
                            SLEPT[index].fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    // A thread being killed (its process exiting) or a slice
                    // that ended still has a request the device owns: it
                    // keeps waiting for the completion, bounded by the
                    // deadline above, instead of disabling the disk for every
                    // other process.
                    Err(fernt_abi::Errno::Interrupted) => crate::sched::yield_now(),
                    Err(fernt_abi::Errno::TimedOut) => {}
                    Err(e) => {
                        crate::kprintln!(
                            "virtio-blk {}: waiting for a completion failed ({e:?}); disk disabled",
                            self.name
                        );
                        self.inner.lock().failed = true;
                        return Err(BlockError::Io);
                    }
                }
            } else {
                crate::sched::yield_now();
            }
        }
        {
            let mut g = self.inner.lock();
            for i in 0..chunks {
                let sidx = slots[i];
                let header = g.headers[sidx];
                // SAFETY: the device has returned this chain.
                let status = unsafe { core::ptr::read_volatile((phys_to_virt(header) + 16) as *const u8) };
                if status != S_OK {
                    for j in 0..chunks {
                        let s = slots[j];
                        g.busy[s] = false;
                        g.slot_head[s] = None;
                        g.slot_done[s] = false;
                    }
                    return Err(BlockError::Io);
                }
            }
        }
        fetch(&page_list);
        {
            let mut g = self.inner.lock();
            for i in 0..chunks {
                let sidx = slots[i];
                g.busy[sidx] = false;
                g.slot_head[sidx] = None;
                g.slot_done[sidx] = false;
            }
        }
        if diag {
            let dt = crate::arch::timer::tsc().wrapping_sub(t0);
            let s = slot(dir);
            OPS[s].fetch_add(1, Ordering::Relaxed);
            OP_CYCLES[s].fetch_add(dt, Ordering::Relaxed);
            OP_MAX[s].fetch_max(dt, Ordering::Relaxed);
            OP_BYTES[s].fetch_add(len as u64, Ordering::Relaxed);
            OP_WAIT[s].fetch_add(wait_cycles, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn stage_pages(pages: &[u64], buf: &[u8]) {
    for (chunk, &page) in buf.chunks(PAGE).zip(pages) {
        // SAFETY: each DMA page is a whole frame owned by the driver.
        unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), phys_to_virt(page) as *mut u8, chunk.len()) };
    }
}

fn fetch_pages(pages: &[u64], buf: &mut [u8]) {
    for (chunk, &page) in buf.chunks_mut(PAGE).zip(pages) {
        // SAFETY: as in `stage_pages`; the device has finished with the page.
        unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(page) as *const u8, chunk.as_mut_ptr(), chunk.len()) };
    }
}

impl BlockDev for VirtioBlk {
    fn name(&self) -> &str {
        &self.name
    }

    fn describe(&self) -> String {
        format!("virtio-blk at PCI {}", self.location)
    }

    fn sector_count(&self) -> u64 {
        self.capacity
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn max_sectors(&self) -> usize {
        self.data_pages * PAGE / SECTOR_SIZE
    }

    fn read_blocks(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let len = buf.len();
        self.request(Dir::Read, lba, len, |_| {}, |pages| fetch_pages(pages, buf))
    }

    fn write_blocks(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.request(Dir::Write, lba, buf.len(), |pages| stage_pages(pages, buf), |_| {})
    }

    fn flush(&self) -> Result<(), BlockError> {
        if !self.can_flush {
            return Ok(());
        }
        self.request(Dir::Flush, 0, 0, |_| {}, |_| {})
    }
}
