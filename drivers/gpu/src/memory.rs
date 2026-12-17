// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Host-testable GPU memory-management primitives.
//!
//! These types describe aperture bounds, 4 KiB GPU page-table entries, a
//! bounded GPUVM/GART mapper and a first-fit buffer heap. They validate every
//! address, alignment and range before a vendor driver turns a mapping into
//! hardware commands. The leaf PTE encoding here is FerNT's generic internal
//! layout (valid/write/system/snoop flags); a vendor backend must translate
//! it to the exact AMD GPUVM or NVIDIA MMU format once that format is
//! hardware-validated.

use alloc::vec::Vec;

/// GPU page and allocation granule in bytes.
pub const GPU_PAGE_SIZE: u64 = 4096;
/// log2 of [`GPU_PAGE_SIZE`].
pub const GPU_PAGE_SHIFT: u32 = 12;

/// Failures from aperture, page-table, GART or buffer-manager operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryError {
    /// Zero size, bad alignment, overflow or another malformed request.
    InvalidArgument,
    /// A virtual or physical address lies outside the managed aperture.
    OutOfBounds,
    /// The page-table slot is already mapped.
    AlreadyMapped,
    /// The page-table slot is not mapped.
    NotMapped,
    /// The heap has no free block large enough for the request.
    OutOfMemory,
    /// A fixed-size map or table has no free slot.
    TableFull,
}

/// A page-aligned, non-empty GPU physical or virtual aperture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRegion {
    base: u64,
    size: u64,
}

impl MemoryRegion {
    /// Builds a page-aligned region and rejects empty or overflowing spans.
    pub fn new(base: u64, size: u64) -> Result<Self, MemoryError> {
        if size == 0 || !base.is_multiple_of(GPU_PAGE_SIZE) || !size.is_multiple_of(GPU_PAGE_SIZE) {
            return Err(MemoryError::InvalidArgument);
        }
        base.checked_add(size).ok_or(MemoryError::InvalidArgument)?;
        Ok(Self { base, size })
    }

    /// First byte of the region.
    pub const fn base(self) -> u64 {
        self.base
    }

    /// Length of the region in bytes.
    pub const fn size(self) -> u64 {
        self.size
    }

    /// One past the last byte of the region.
    pub const fn end(self) -> u64 {
        self.base + self.size
    }

    /// Number of 4 KiB pages covered by the region.
    pub const fn pages(self) -> u64 {
        self.size / GPU_PAGE_SIZE
    }

    /// True when [`addr`, `addr + len`) is non-empty and lies inside the region.
    pub fn contains(&self, addr: u64, len: u64) -> bool {
        len != 0 && addr >= self.base && addr.checked_add(len).is_some_and(|end| end <= self.end())
    }

    /// True when two regions share at least one byte.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.base < other.end() && other.base < self.end()
    }
}

/// Where GPU-accessible memory lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuMemoryKind {
    /// Device local memory behind the VRAM aperture.
    Vram,
    /// System memory mapped through the GART/GPUVM window.
    Gart,
}

/// One encoded 64-bit leaf GPU page-table entry.
///
/// Layout: bit 0 valid, bit 1 writable, bit 2 system/GART, bit 3 snooped,
/// bits 4..11 reserved, bits 12..63 4 KiB physical page frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuPte(u64);

const PTE_VALID: u64 = 1 << 0;
const PTE_WRITE: u64 = 1 << 1;
const PTE_GART: u64 = 1 << 2;
const PTE_SNOOP: u64 = 1 << 3;
const PTE_RESERVED: u64 = 0xFF0;
const PTE_ADDRESS_MASK: u64 = !0xFFF;

impl GpuPte {
    /// Encodes a valid leaf PTE for a page-aligned physical address.
    pub fn leaf(phys: u64, kind: GpuMemoryKind, writable: bool, snoop: bool) -> Result<Self, MemoryError> {
        if phys == 0 || !phys.is_multiple_of(GPU_PAGE_SIZE) {
            return Err(MemoryError::InvalidArgument);
        }
        let mut raw = phys & PTE_ADDRESS_MASK | PTE_VALID;
        if writable {
            raw |= PTE_WRITE;
        }
        if kind == GpuMemoryKind::Gart {
            raw |= PTE_GART;
        }
        if snoop {
            raw |= PTE_SNOOP;
        }
        Ok(Self(raw))
    }

    /// Decodes a raw 64-bit entry, rejecting invalid or reserved-bit values.
    pub fn decode(raw: u64) -> Result<Self, MemoryError> {
        if raw & PTE_VALID == 0 || raw & PTE_RESERVED != 0 || raw & PTE_ADDRESS_MASK == 0 {
            return Err(MemoryError::InvalidArgument);
        }
        Ok(Self(raw))
    }

    /// Raw value a vendor backend would translate before programming hardware.
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Whether this is a valid leaf entry.
    pub const fn is_valid(self) -> bool {
        self.0 & PTE_VALID != 0
    }

    /// Whether the mapping permits GPU writes.
    pub const fn writable(self) -> bool {
        self.0 & PTE_WRITE != 0
    }

    /// Whether the entry points at GART/system memory rather than VRAM.
    pub const fn is_gart(self) -> bool {
        self.0 & PTE_GART != 0
    }

    /// Whether GPU accesses are coherent/snooped.
    pub const fn snooped(self) -> bool {
        self.0 & PTE_SNOOP != 0
    }

    /// Mapped 4 KiB-aligned physical page frame.
    pub const fn phys(self) -> u64 {
        self.0 & PTE_ADDRESS_MASK
    }
}

/// A flat leaf page table covering one bounded GPU virtual aperture.
///
/// Every virtual page in [`region`](Self::region) has one entry. A vendor
/// backend with multi-level hardware tables can fold this representation
/// into its hierarchy after mapping validation succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuPageTable {
    region: MemoryRegion,
    entries: Vec<GpuPte>,
    mapped: usize,
}

impl GpuPageTable {
    /// Allocates an empty leaf table for `region`.
    pub fn new(region: MemoryRegion) -> Result<Self, MemoryError> {
        let count = usize::try_from(region.pages()).map_err(|_| MemoryError::OutOfMemory)?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).map_err(|_| MemoryError::OutOfMemory)?;
        entries.resize(count, GpuPte(0));
        Ok(Self { region, entries, mapped: 0 })
    }

    /// Virtual aperture covered by this table.
    pub const fn region(&self) -> MemoryRegion {
        self.region
    }

    /// Raw entry array (zero for unmapped pages).
    pub fn entries(&self) -> &[GpuPte] {
        &self.entries
    }

    /// Number of mapped pages.
    pub const fn mapped_pages(&self) -> usize {
        self.mapped
    }

    fn page_index(&self, va: u64) -> Result<usize, MemoryError> {
        if !va.is_multiple_of(GPU_PAGE_SIZE) {
            return Err(MemoryError::InvalidArgument);
        }
        if !self.region.contains(va, GPU_PAGE_SIZE) {
            return Err(MemoryError::OutOfBounds);
        }
        let offset = va - self.region.base();
        usize::try_from(offset / GPU_PAGE_SIZE).map_err(|_| MemoryError::OutOfBounds)
    }

    fn validate_span(&self, va: u64, len: u64) -> Result<usize, MemoryError> {
        if len == 0 || !len.is_multiple_of(GPU_PAGE_SIZE) || !va.is_multiple_of(GPU_PAGE_SIZE) {
            return Err(MemoryError::InvalidArgument);
        }
        if !self.region.contains(va, len) {
            return Err(MemoryError::OutOfBounds);
        }
        let pages = len / GPU_PAGE_SIZE;
        let start = self.page_index(va)?;
        usize::try_from(pages)
            .ok()
            .and_then(|count| start.checked_add(count))
            .filter(|end| *end <= self.entries.len())
            .ok_or(MemoryError::OutOfBounds)?;
        Ok(start)
    }

    /// Maps one 4 KiB virtual page to `phys`.
    pub fn map(
        &mut self,
        va: u64,
        phys: u64,
        kind: GpuMemoryKind,
        writable: bool,
        snoop: bool,
    ) -> Result<(), MemoryError> {
        let index = self.page_index(va)?;
        if self.entries[index].is_valid() {
            return Err(MemoryError::AlreadyMapped);
        }
        self.entries[index] = GpuPte::leaf(phys, kind, writable, snoop)?;
        self.mapped += 1;
        Ok(())
    }

    /// Removes one page mapping and returns its former entry.
    pub fn unmap(&mut self, va: u64) -> Result<GpuPte, MemoryError> {
        let index = self.page_index(va)?;
        let entry = self.entries[index];
        if !entry.is_valid() {
            return Err(MemoryError::NotMapped);
        }
        self.entries[index] = GpuPte(0);
        self.mapped -= 1;
        Ok(entry)
    }

    /// Looks up one virtual page; `Ok(None)` means inside the aperture but
    /// currently unmapped.
    pub fn translate(&self, va: u64) -> Result<Option<GpuPte>, MemoryError> {
        let index = self.page_index(va)?;
        let entry = self.entries[index];
        if entry.is_valid() {
            Ok(Some(entry))
        } else {
            Ok(None)
        }
    }

    /// Maps a page-aligned contiguous span and validates the whole span before
    /// mutating any entry.
    pub fn map_span(
        &mut self,
        va: u64,
        phys: u64,
        len: u64,
        kind: GpuMemoryKind,
        writable: bool,
        snoop: bool,
    ) -> Result<(), MemoryError> {
        let start = self.validate_span(va, len)?;
        if !phys.is_multiple_of(GPU_PAGE_SIZE) {
            return Err(MemoryError::InvalidArgument);
        }
        phys.checked_add(len).ok_or(MemoryError::InvalidArgument)?;
        let pages = usize::try_from(len / GPU_PAGE_SIZE).map_err(|_| MemoryError::OutOfMemory)?;
        for entry in &self.entries[start..start + pages] {
            if entry.is_valid() {
                return Err(MemoryError::AlreadyMapped);
            }
        }
        for page in 0..pages {
            let entry = GpuPte::leaf(phys + page as u64 * GPU_PAGE_SIZE, kind, writable, snoop)?;
            self.entries[start + page] = entry;
        }
        self.mapped += pages;
        Ok(())
    }

    /// Removes a page-aligned contiguous span, validating all pages first.
    pub fn unmap_span(&mut self, va: u64, len: u64) -> Result<(), MemoryError> {
        let start = self.validate_span(va, len)?;
        let pages = usize::try_from(len / GPU_PAGE_SIZE).map_err(|_| MemoryError::OutOfMemory)?;
        for entry in &self.entries[start..start + pages] {
            if !entry.is_valid() {
                return Err(MemoryError::NotMapped);
            }
        }
        for entry in &mut self.entries[start..start + pages] {
            *entry = GpuPte(0);
        }
        self.mapped -= pages;
        Ok(())
    }
}

/// GPU virtual address space with first-fit mapping of contiguous spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuVm {
    table: GpuPageTable,
    next_page: usize,
}

impl GpuVm {
    /// Creates an empty GPUVM aperture.
    pub fn new(aperture: MemoryRegion) -> Result<Self, MemoryError> {
        Ok(Self { table: GpuPageTable::new(aperture)?, next_page: 0 })
    }

    /// Virtual aperture managed by this GPUVM.
    pub const fn aperture(&self) -> MemoryRegion {
        self.table.region()
    }

    /// Underlying leaf table.
    pub const fn table(&self) -> &GpuPageTable {
        &self.table
    }

    /// Maps a caller-chosen virtual span.
    pub fn map(
        &mut self,
        va: u64,
        phys: u64,
        len: u64,
        kind: GpuMemoryKind,
        writable: bool,
        snoop: bool,
    ) -> Result<(), MemoryError> {
        self.table.map_span(va, phys, len, kind, writable, snoop)
    }

    /// Finds the first contiguous free virtual run and maps `len` bytes from
    /// `phys` there. Returns the assigned virtual address.
    pub fn map_any(
        &mut self,
        phys: u64,
        len: u64,
        kind: GpuMemoryKind,
        writable: bool,
        snoop: bool,
    ) -> Result<u64, MemoryError> {
        if len == 0
            || !len.is_multiple_of(GPU_PAGE_SIZE)
            || !phys.is_multiple_of(GPU_PAGE_SIZE)
            || !self.aperture().contains(self.aperture().base(), len)
        {
            return Err(MemoryError::InvalidArgument);
        }
        phys.checked_add(len).ok_or(MemoryError::InvalidArgument)?;
        let pages = usize::try_from(len / GPU_PAGE_SIZE).map_err(|_| MemoryError::OutOfMemory)?;
        let total = self.table.entries().len();
        if pages > total {
            return Err(MemoryError::OutOfMemory);
        }
        let start = self.next_page.min(total);
        let mut found = None;
        for (segment_start, segment_end) in [(start, total), (0, start)] {
            let mut run_start = 0usize;
            let mut run = 0usize;
            for index in segment_start..segment_end {
                if self.table.entries()[index].is_valid() {
                    run = 0;
                } else {
                    if run == 0 {
                        run_start = index;
                    }
                    run += 1;
                    if run == pages {
                        found = Some(run_start);
                        break;
                    }
                }
            }
            if found.is_some() {
                break;
            }
        }
        let first_page = found.ok_or(MemoryError::OutOfMemory)?;
        let va = self.aperture().base() + first_page as u64 * GPU_PAGE_SIZE;
        self.table.map_span(va, phys, len, kind, writable, snoop)?;
        self.next_page = (first_page + pages) % total;
        Ok(va)
    }

    /// Removes a caller-chosen virtual span.
    pub fn unmap(&mut self, va: u64, len: u64) -> Result<(), MemoryError> {
        self.table.unmap_span(va, len)?;
        let page =
            usize::try_from((va - self.aperture().base()) / GPU_PAGE_SIZE).map_err(|_| MemoryError::OutOfBounds)?;
        if page < self.next_page {
            self.next_page = page;
        }
        Ok(())
    }

    /// Translates one virtual page.
    pub fn translate(&self, va: u64) -> Result<Option<GpuPte>, MemoryError> {
        self.table.translate(va)
    }
}

/// GART window that maps system RAM pages into GPU virtual addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuGart {
    vm: GpuVm,
}

impl GpuGart {
    /// Creates a GART mapper over a GPU virtual aperture.
    pub fn new(aperture: MemoryRegion) -> Result<Self, MemoryError> {
        Ok(Self { vm: GpuVm::new(aperture)? })
    }

    /// GPU virtual aperture of the GART window.
    pub const fn aperture(&self) -> MemoryRegion {
        self.vm.aperture()
    }

    /// Maps a page-aligned contiguous system-RAM buffer as snooped GART
    /// memory and returns its GPU virtual address.
    pub fn map_system(&mut self, phys: u64, len: u64, writable: bool) -> Result<u64, MemoryError> {
        if phys == 0 {
            return Err(MemoryError::InvalidArgument);
        }
        self.vm.map_any(phys, len, GpuMemoryKind::Gart, writable, true)
    }

    /// Removes a GART mapping.
    pub fn unmap(&mut self, va: u64, len: u64) -> Result<(), MemoryError> {
        self.vm.unmap(va, len)
    }

    /// Translates a GART virtual page.
    pub fn translate(&self, va: u64) -> Result<Option<GpuPte>, MemoryError> {
        self.vm.translate(va)
    }

    /// Access the backing GPUVM.
    pub const fn vm(&self) -> &GpuVm {
        &self.vm
    }
}

/// One allocation inside a [`GpuBufferManager`], as a byte offset from the
/// managed region's base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuAllocation {
    pub offset: u64,
    pub len: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeapBlock {
    offset: u64,
    len: u64,
    used: bool,
}

/// First-fit buffer manager over one page-aligned aperture.
///
/// Tracks free/used blocks, honours power-of-two alignment in absolute
/// physical addresses, splits allocations and coalesces neighbours on free.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GpuBufferManager {
    region: MemoryRegion,
    blocks: Vec<HeapBlock>,
    used_bytes: u64,
}

impl GpuBufferManager {
    /// Creates a manager with one free block spanning `region`.
    pub fn new(region: MemoryRegion) -> Result<Self, MemoryError> {
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(1).map_err(|_| MemoryError::OutOfMemory)?;
        blocks.push(HeapBlock { offset: 0, len: region.size(), used: false });
        Ok(Self { region, blocks, used_bytes: 0 })
    }

    /// Managed aperture.
    pub const fn region(&self) -> MemoryRegion {
        self.region
    }

    /// Allocated bytes.
    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Bytes not currently allocated.
    pub const fn available_bytes(&self) -> u64 {
        self.region.size() - self.used_bytes
    }

    /// Size of the largest free block, useful for diagnosing fragmentation.
    pub fn largest_free_block(&self) -> u64 {
        self.blocks.iter().filter(|block| !block.used).map(|block| block.len).max().unwrap_or(0)
    }

    /// Allocates `size` bytes aligned to `align` (an absolute base+offset
    /// power-of-two alignment).
    pub fn allocate(&mut self, size: u64, align: u64) -> Result<GpuAllocation, MemoryError> {
        if size == 0 || align == 0 || !align.is_power_of_two() {
            return Err(MemoryError::InvalidArgument);
        }
        for index in 0..self.blocks.len() {
            let block = self.blocks[index];
            if block.used {
                continue;
            }
            let block_start = self.region.base() + block.offset;
            let block_end = block_start + block.len;
            let aligned = block_start.checked_add(align - 1).ok_or(MemoryError::OutOfBounds)? & !(align - 1);
            let Some(alloc_end) = aligned.checked_add(size) else { continue };
            if aligned < block_start || alloc_end > block_end {
                continue;
            }
            let offset = aligned - self.region.base();
            let before_len = aligned - block_start;
            let after_offset = offset + size;
            let block_end_offset = block.offset + block.len;
            let after_len = block_end_offset - after_offset;
            self.blocks.remove(index);
            let mut insert_at = index;
            if before_len > 0 {
                self.blocks.insert(insert_at, HeapBlock { offset: block.offset, len: before_len, used: false });
                insert_at += 1;
            }
            self.blocks.insert(insert_at, HeapBlock { offset, len: size, used: true });
            insert_at += 1;
            if after_len > 0 {
                self.blocks.insert(insert_at, HeapBlock { offset: after_offset, len: after_len, used: false });
            }
            self.used_bytes += size;
            return Ok(GpuAllocation { offset, len: size });
        }
        Err(MemoryError::OutOfMemory)
    }

    /// Physical address of an allocation in this manager.
    pub const fn phys_of(&self, allocation: GpuAllocation) -> u64 {
        self.region.base() + allocation.offset
    }

    /// Frees the allocation starting at `offset` and coalesces free neighbours.
    pub fn free(&mut self, offset: u64) -> Result<(), MemoryError> {
        let Some(index) = self.blocks.iter().position(|block| block.used && block.offset == offset) else {
            return Err(MemoryError::NotMapped);
        };
        let len = self.blocks[index].len;
        self.blocks[index].used = false;
        self.used_bytes -= len;
        if index + 1 < self.blocks.len() && !self.blocks[index + 1].used {
            let next = self.blocks.remove(index + 1);
            self.blocks[index].len += next.len;
        }
        if index > 0 && !self.blocks[index - 1].used {
            let current = self.blocks.remove(index);
            self.blocks[index - 1].len += current.len;
        }
        Ok(())
    }
}

/// One registered DMA-accessible window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryWindow {
    pub region: MemoryRegion,
    pub kind: GpuMemoryKind,
}

/// Fixed-capacity set of DMA-accessible windows for bounds validation.
///
/// Multiple windows may overlap (for example a framebuffer inside the VRAM
/// aperture); exact duplicates are rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuMemoryMap {
    windows: [Option<MemoryWindow>; Self::MAX_WINDOWS],
    count: usize,
}

impl GpuMemoryMap {
    /// Maximum registered windows.
    pub const MAX_WINDOWS: usize = 16;

    /// Empty window set.
    pub const fn new() -> Self {
        Self { windows: [None; Self::MAX_WINDOWS], count: 0 }
    }

    /// Number of registered windows.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when no windows are registered.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Adds a window, rejecting exact duplicates and overflow past capacity.
    pub fn insert(&mut self, region: MemoryRegion, kind: GpuMemoryKind) -> Result<(), MemoryError> {
        for slot in &mut self.windows {
            if let Some(window) = slot {
                if window.region == region {
                    return Err(MemoryError::AlreadyMapped);
                }
            } else {
                *slot = Some(MemoryWindow { region, kind });
                self.count += 1;
                return Ok(());
            }
        }
        Err(MemoryError::TableFull)
    }

    /// Removes a window equal to `region`, if present.
    pub fn remove(&mut self, region: MemoryRegion) -> bool {
        for slot in &mut self.windows {
            if slot.is_some_and(|window| window.region == region) {
                *slot = None;
                self.count -= 1;
                return true;
            }
        }
        false
    }

    /// Finds the memory kind of a window containing [`addr`, `addr + len`).
    pub fn contains(&self, addr: u64, len: u64) -> Option<GpuMemoryKind> {
        self.windows.iter().flatten().find(|window| window.region.contains(addr, len)).map(|window| window.kind)
    }

    /// True when a window of `kind` contains the range.
    pub fn contains_kind(&self, kind: GpuMemoryKind, addr: u64, len: u64) -> bool {
        self.windows.iter().flatten().any(|window| window.kind == kind && window.region.contains(addr, len))
    }

    /// Returns one registered window by index.
    pub fn window(&self, index: usize) -> Option<MemoryWindow> {
        self.windows.get(index).copied().flatten()
    }
}

impl Default for GpuMemoryMap {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(base: u64, size: u64) -> MemoryRegion {
        MemoryRegion::new(base, size).unwrap()
    }

    #[test]
    fn regions_validate_alignment_and_bounds() {
        assert!(MemoryRegion::new(0x1001, 0x1000).is_err());
        assert!(MemoryRegion::new(0x1000, 0).is_err());
        assert!(MemoryRegion::new(0x1000, 0x800).is_err());
        assert!(MemoryRegion::new(u64::MAX - 0xFFF, 0x2000).is_err());
        let r = region(0x1000, 0x3000);
        assert_eq!(r.pages(), 3);
        assert_eq!(r.end(), 0x4000);
        assert!(r.contains(0x1000, 0x3000));
        assert!(r.contains(0x1000, 1));
        assert!(!r.contains(0x1000, 0));
        assert!(!r.contains(0xFFF, 2));
        assert!(!r.contains(0x3FFF, 2));
        assert!(r.overlaps(&region(0x2000, 0x1000)));
        assert!(!r.overlaps(&region(0x4000, 0x1000)));
    }

    #[test]
    fn pte_encoding_round_trips_and_rejects_reserved_bits() {
        let pte = GpuPte::leaf(0x2_0000_0000, GpuMemoryKind::Gart, true, true).unwrap();
        assert!(pte.is_valid());
        assert!(pte.writable());
        assert!(pte.is_gart());
        assert!(pte.snooped());
        assert_eq!(pte.phys(), 0x2_0000_0000);
        let decoded = GpuPte::decode(pte.raw()).unwrap();
        assert_eq!(decoded, pte);
        let vram = GpuPte::leaf(0x1000, GpuMemoryKind::Vram, false, false).unwrap();
        assert!(!vram.is_gart());
        assert!(!vram.writable());
        assert_eq!(GpuPte::decode(vram.raw()).unwrap(), vram);
        assert_eq!(GpuPte::leaf(0, GpuMemoryKind::Vram, true, false), Err(MemoryError::InvalidArgument));
        assert_eq!(GpuPte::leaf(0x1001, GpuMemoryKind::Vram, true, false), Err(MemoryError::InvalidArgument));
        assert_eq!(GpuPte::decode(0), Err(MemoryError::InvalidArgument));
        assert_eq!(GpuPte::decode(0x1), Err(MemoryError::InvalidArgument));
        assert_eq!(GpuPte::decode(vram.raw() | 0x10), Err(MemoryError::InvalidArgument));
    }

    #[test]
    fn page_table_maps_unmaps_and_rejects_overlaps() {
        let aperture = region(0x1_0000, 0x4000);
        let mut table = GpuPageTable::new(aperture).unwrap();
        assert_eq!(table.mapped_pages(), 0);
        assert_eq!(table.translate(0x1_0000), Ok(None));
        assert_eq!(table.translate(0x1_0001), Err(MemoryError::InvalidArgument));
        assert_eq!(table.translate(0x2_0000), Err(MemoryError::OutOfBounds));
        table.map(0x1_0000, 0x10_0000, GpuMemoryKind::Vram, true, false).unwrap();
        assert_eq!(table.translate(0x1_0000).unwrap().unwrap().phys(), 0x10_0000);
        assert_eq!(table.map(0x1_0000, 0x20_0000, GpuMemoryKind::Vram, true, false), Err(MemoryError::AlreadyMapped));
        assert_eq!(
            table.map(0x1_0000 + 0x4000, 0x1000, GpuMemoryKind::Vram, true, false),
            Err(MemoryError::OutOfBounds)
        );
        let old = table.unmap(0x1_0000).unwrap();
        assert_eq!(old.phys(), 0x10_0000);
        assert_eq!(table.unmap(0x1_0000), Err(MemoryError::NotMapped));
        assert_eq!(table.mapped_pages(), 0);
    }

    #[test]
    fn page_table_span_operations_are_atomic() {
        let aperture = region(0x1_0000, 0x5000);
        let mut table = GpuPageTable::new(aperture).unwrap();
        table.map(0x1_3000, 0x30_0000, GpuMemoryKind::Gart, true, true).unwrap();
        assert_eq!(
            table.map_span(0x1_0000, 0x20_0000, 0x4000, GpuMemoryKind::Gart, true, true),
            Err(MemoryError::AlreadyMapped)
        );
        assert_eq!(table.mapped_pages(), 1);
        assert_eq!(table.translate(0x1_0000), Ok(None));
        table.map_span(0x1_0000, 0x20_0000, 0x3000, GpuMemoryKind::Gart, true, true).unwrap();
        assert_eq!(table.mapped_pages(), 4);
        assert_eq!(table.translate(0x1_2000).unwrap().unwrap().phys(), 0x20_2000);
        assert_eq!(table.unmap_span(0x1_0000, 0x2000), Ok(()));
        assert_eq!(table.translate(0x1_1000), Ok(None));
        assert_eq!(table.unmap_span(0x1_0000, 0x2000), Err(MemoryError::NotMapped));
        assert_eq!(
            table.map_span(0x1_0001, 0x1000, 0x1000, GpuMemoryKind::Gart, true, true),
            Err(MemoryError::InvalidArgument)
        );
        assert_eq!(
            table.map_span(0x1_0000, 0x1001, 0x1000, GpuMemoryKind::Gart, true, true),
            Err(MemoryError::InvalidArgument)
        );
        assert_eq!(table.map_span(0x1_0000, 0x20_0000, 0x1000, GpuMemoryKind::Gart, true, true), Ok(()));
    }

    #[test]
    fn gpu_vm_and_gart_allocate_contiguous_va() {
        let mut gart = GpuGart::new(region(0x1000_0000, 0x4000)).unwrap();
        let va0 = gart.map_system(0x20_0000, 0x2000, true).unwrap();
        assert_eq!(va0, 0x1000_0000);
        let va1 = gart.map_system(0x21_0000, 0x1000, false).unwrap();
        assert_eq!(va1, 0x1000_2000);
        let pte = gart.translate(va0 + 0x1000).unwrap().unwrap();
        assert_eq!(pte.phys(), 0x20_1000);
        assert!(pte.is_gart());
        assert!(pte.snooped());
        assert!(pte.writable());
        gart.unmap(va0, 0x2000).unwrap();
        let va2 = gart.map_system(0x22_0000, 0x2000, true).unwrap();
        assert_eq!(va2, 0x1000_0000);
        assert!(gart.map_system(0, 0x1000, true).is_err());
        assert!(gart.map_system(0x23_0000, 0, true).is_err());
        assert!(gart.map_system(0x23_0000, 0x1001, true).is_err());
        assert!(gart.map_system(0x23_0001, 0x1000, true).is_err());
        assert_eq!(gart.map_system(0x30_0000, 0x3000, true), Err(MemoryError::OutOfMemory));
        assert_eq!(gart.translate(0x1000_0000).unwrap().unwrap().phys(), 0x22_0000);
    }

    #[test]
    fn gpu_vm_requires_contiguous_free_pages() {
        let mut vm = GpuVm::new(region(0x1000, 0x4000)).unwrap();
        vm.map(0x1000, 0x20_0000, 0x1000, GpuMemoryKind::Vram, true, false).unwrap();
        vm.map(0x3000, 0x20_1000, 0x1000, GpuMemoryKind::Vram, true, false).unwrap();
        assert_eq!(vm.map_any(0x30_0000, 0x2000, GpuMemoryKind::Gart, true, true), Err(MemoryError::OutOfMemory));
        assert_eq!(vm.map_any(0x30_0000, 0x1000, GpuMemoryKind::Gart, true, true), Ok(0x2000));
        vm.unmap(0x2000, 0x1000).unwrap();
        vm.unmap(0x1000, 0x1000).unwrap();
        assert_eq!(vm.map_any(0x31_0000, 0x2000, GpuMemoryKind::Gart, true, true), Ok(0x1000));
    }

    #[test]
    fn buffer_manager_aligns_splits_and_coalesces() {
        let mut heap = GpuBufferManager::new(region(0x1000, 0x5000)).unwrap();
        assert_eq!(heap.available_bytes(), 0x5000);
        let a = heap.allocate(0x1000, 0x1000).unwrap();
        assert_eq!(a, GpuAllocation { offset: 0, len: 0x1000 });
        assert_eq!(heap.phys_of(a), 0x1000);
        let b = heap.allocate(0x1000, 0x2000).unwrap();
        assert_eq!(b.offset, 0x1000);
        assert_eq!(heap.phys_of(b), 0x2000);
        assert_eq!(heap.used_bytes(), 0x2000);
        assert_eq!(heap.largest_free_block(), 0x3000);
        let c = heap.allocate(0x1000, 0x1000).unwrap();
        assert_eq!(c.offset, 0x2000);
        assert_eq!(heap.phys_of(c), 0x3000);
        assert_eq!(heap.largest_free_block(), 0x2000);
        assert_eq!(heap.allocate(0x3000, 0x1000), Err(MemoryError::OutOfMemory));
        assert_eq!(heap.allocate(0, 0x1000), Err(MemoryError::InvalidArgument));
        assert_eq!(heap.allocate(0x1000, 0x3000), Err(MemoryError::InvalidArgument));
        heap.free(c.offset).unwrap();
        heap.free(a.offset).unwrap();
        assert_eq!(heap.available_bytes(), 0x4000);
        assert_eq!(heap.largest_free_block(), 0x3000);
        heap.free(b.offset).unwrap();
        assert_eq!(heap.available_bytes(), 0x5000);
        assert_eq!(heap.largest_free_block(), 0x5000);
        assert_eq!(heap.free(0), Err(MemoryError::NotMapped));
        let d = heap.allocate(0x5000, 0x1000).unwrap();
        assert_eq!(d, GpuAllocation { offset: 0, len: 0x5000 });
        heap.free(d.offset).unwrap();
        let small = heap.allocate(0x100, 0x100).unwrap();
        let next = heap.allocate(0x100, 0x100).unwrap();
        assert_eq!(small.offset, 0);
        assert_eq!(next.offset, 0x100);
        heap.free(next.offset).unwrap();
        heap.free(small.offset).unwrap();
        assert_eq!(heap.largest_free_block(), 0x5000);
    }

    #[test]
    fn memory_map_tracks_windows_for_bounds_checks() {
        let mut map = GpuMemoryMap::new();
        assert!(map.is_empty());
        let vram = region(0x1000_0000, 0x1_0000);
        let staging = region(0x2000_0000, 0x2000);
        assert_eq!(map.insert(vram, GpuMemoryKind::Vram), Ok(()));
        assert_eq!(map.insert(staging, GpuMemoryKind::Gart), Ok(()));
        assert_eq!(map.insert(vram, GpuMemoryKind::Vram), Err(MemoryError::AlreadyMapped));
        assert_eq!(map.len(), 2);
        assert_eq!(map.contains(0x1000_1000, 0x1000), Some(GpuMemoryKind::Vram));
        assert_eq!(map.contains(0x2000_0000, 0x100), Some(GpuMemoryKind::Gart));
        assert_eq!(map.contains(0x3000_0000, 0x1000), None);
        assert_eq!(map.contains(0x1000_F000, 0x2000), None);
        assert!(map.contains_kind(GpuMemoryKind::Gart, 0x2000_1000, 0x1000));
        assert!(!map.contains_kind(GpuMemoryKind::Vram, 0x2000_1000, 0x1000));
        let inner = region(0x1000_2000, 0x1000);
        assert_eq!(map.insert(inner, GpuMemoryKind::Vram), Ok(()));
        assert_eq!(map.window(0), Some(MemoryWindow { region: vram, kind: GpuMemoryKind::Vram }));
        assert_eq!(map.window(99), None);
        assert!(map.remove(inner));
        assert!(!map.remove(inner));
        assert_eq!(map.len(), 2);
        for i in 0..14 {
            map.insert(region(0x4000_0000 + i * 0x10000, 0x1000), GpuMemoryKind::Gart).unwrap();
        }
        assert_eq!(map.insert(region(0x5000_0000, 0x1000), GpuMemoryKind::Gart), Err(MemoryError::TableFull));
    }
}
