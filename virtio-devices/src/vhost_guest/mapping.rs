// Copyright (c) 2020 Ant Financial
// Copyright (c) 2025 Demi Marie Obenour
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Mapping of frontend-provided memory into the guest.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::{io, process};

use hypervisor::MemoryVisibility;
use log::{error, warn};
use pci::UNASSIGNED_BAR_ADDRESS;
use vhost::vhost_user::Error;
use vhost::vhost_user::message::VhostUserMemoryRegion;
use vm_allocator::{AddressAllocator, GuestRegion, GuestRegionError, MemorySlotAllocator};
use vm_memory::bitmap::AtomicBitmap;
use vm_memory::{FileOffset, GuestAddress, MmapRegion};

use super::no_overlap_mapping;

#[derive(PartialEq, Eq, Hash, Copy, Clone)]
pub(super) struct MemRegionInfo {
    pub guest_phys_addr: u64,
    pub user_addr: u64,
    pub memory_size: u64,
}

pub type Region = Arc<MmapRegion<AtomicBitmap>>;

struct GuestRegionStatus {
    bar_offset: GuestAddress,
    guest_region: GuestRegion,
}

impl GuestRegionStatus {
    /// Puts the region at its offset in a BAR at `base`, or takes it out
    /// of the guest if the BAR is unassigned.
    fn place(&mut self, base: GuestAddress) -> Result<(), GuestRegionError> {
        let region = &mut self.guest_region;
        if base.0 == UNASSIGNED_BAR_ADDRESS {
            return if region.is_registered() {
                region.unregister()
            } else {
                Ok(())
            };
        }
        region.move_guest_address(GuestAddress(base.0 + self.bar_offset.0))?;
        if region.is_registered() {
            Ok(())
        } else {
            region.register()
        }
    }
}

pub struct Mapping {
    // Mapping used to ensure that lookups are unique.
    guest_phys_addr_map: no_overlap_mapping::RangeMap,
    user_addr_map: no_overlap_mapping::RangeMap,
    address_ranges: HashMap<MemRegionInfo, GuestRegionStatus>,
    slot_allocator: Arc<MemorySlotAllocator>,
    vm: Arc<dyn hypervisor::Vm>,
    /// Allocates offsets in the BAR.
    address_allocator: AddressAllocator,
    page_size_mask: u64,
    log_mapping: Option<(u64, GuestRegionStatus)>,
    /// The address of the BAR, which the memory is in.
    base: GuestAddress,
    size: u64,
}

/// The most regions the frontend can map.  Each takes a memory slot.
const MAX_REGIONS: usize = 512;

impl Mapping {
    /// Reset the device
    pub(super) fn reset(&mut self) -> Result<(), Error> {
        let ranges: Vec<_> = self
            .address_ranges
            .keys()
            .copied()
            .filter(|r| {
                // Log must survive reset.
                r.guest_phys_addr != u64::MAX || r.user_addr != u64::MAX
            })
            .collect();
        for region_info in ranges {
            let region = VhostUserMemoryRegion {
                guest_phys_addr: region_info.guest_phys_addr,
                memory_size: region_info.memory_size,
                user_addr: region_info.user_addr,
                mmap_offset: 0, // not used.
            };
            self.unmap_region(&region)?;
        }
        Ok(())
    }

    pub(super) fn map_region(
        &mut self,
        guest_region: VhostUserMemoryRegion,
        fd: OwnedFd,
        is_log: bool,
    ) -> Result<GuestAddress, Error> {
        let VhostUserMemoryRegion {
            guest_phys_addr,
            mut memory_size,
            mmap_offset,
            user_addr,
        } = guest_region;
        let region_info = MemRegionInfo {
            guest_phys_addr,
            user_addr,
            memory_size,
        };
        // vm_memory should do these checks, but it doesn't, so we must do them ourselves.
        // Failing to do so could lead to undefined behavior: either bad values to mmap(),
        // or allocations bigger than isize::MAX.
        if libc::off_t::try_from(mmap_offset).is_err() {
            return Err(Error::InvalidOperation("mmap offset must fit in off_t"));
        }
        if isize::try_from(memory_size).is_err() {
            return Err(Error::InvalidOperation("Memory size must fit in isize"));
        }
        if libc::size_t::try_from(memory_size).is_err() {
            return Err(Error::InvalidOperation("Memory size must fit in size_t"));
        }

        // Check alignment of memory size and map offset.
        if mmap_offset & self.page_size_mask != 0 {
            return Err(Error::InvalidOperation("mmap offset must be page-aligned"));
        }

        if is_log {
            // The log is a bitmap of any size.  Map the pages it is in.
            memory_size = memory_size.next_multiple_of(self.page_size_mask + 1);
        } else if memory_size & self.page_size_mask != 0 {
            return Err(Error::InvalidOperation("Memory size must be page-aligned"));
        }

        if self.address_ranges.len() >= MAX_REGIONS {
            return Err(Error::InvalidOperation("Too many regions"));
        }

        if is_log {
            assert_eq!(guest_phys_addr, u64::MAX);
            assert_eq!(user_addr, u64::MAX);
        } else {
            // We reserve u64::MAX, which is odd, for the log. The source guest might
            // have a different page size, but it won't be 1, so odd addresses won't be used.
            if user_addr & 1 != 0 {
                return Err(Error::InvalidOperation("User address must be even"));
            }

            if guest_phys_addr & 1 != 0 {
                return Err(Error::InvalidOperation(
                    "Guest physical address must be even",
                ));
            }
            self.guest_phys_addr_map
                .check_range_free(guest_phys_addr, memory_size)
                .map_err(|()| {
                    Error::InvalidOperation("Guest physical address range already in use")
                })?;
            self.user_addr_map
                .check_range_free(user_addr, memory_size)
                .map_err(|()| Error::InvalidOperation("User address range already in use"))?;
            assert!(
                !self.address_ranges.contains_key(&region_info),
                "address range didn't get registered in the address maps"
            );
        }

        // REVIEW: before, MmapRegion::from_file() came first, and the dirty
        // bitmap it allocates for a huge memory_size from the frontend failed
        // to allocate and aborted the VMM before the BAR check could reject the
        // size. The allocation fails for any size that does not fit in the BAR.
        // Allocate first, since this bounds the size, and mapping allocates
        // a dirty bitmap proportional to it.
        let Some(bar_offset) = self.address_allocator.allocate(None, memory_size, None) else {
            warn!(
                "Failed to allocate {memory_size} bytes of address space in the guest for an incoming vhost-user message"
            );
            return Err(Error::BackendInternalError);
        };
        let file_offset = FileOffset::new(fd.into(), mmap_offset);
        let mapping = MmapRegion::from_file(file_offset, memory_size as usize).map_err(|e| {
            // REVIEW: the room is allocated before mapping now, so a failed
            // mapping gives it back.
            self.address_allocator.free(bar_offset, memory_size);
            Error::ReqHandlerError(io::Error::other(e))
        })?;
        let guest_region = GuestRegion::from_mmap(
            mapping,
            GuestAddress(self.base.0 + bar_offset.0),
            Arc::clone(&self.vm),
            Arc::clone(&self.slot_allocator),
            false,
            false,
            false,
            MemoryVisibility::Shared,
        )
        .map_err(|e| {
            warn!("Cannot create guest region: {e}");
            self.address_allocator.free(bar_offset, memory_size);
            Error::BackendInternalError
        })?;

        if self.base.0 != UNASSIGNED_BAR_ADDRESS {
            guest_region.register().map_err(|e| {
                warn!("Cannot register guest region: {e}");
                self.address_allocator.free(bar_offset, memory_size);
                Error::BackendInternalError
            })?;
        }

        let region = GuestRegionStatus {
            bar_offset,
            guest_region,
        };

        if is_log {
            self.log_mapping = Some((memory_size, region));
        } else {
            self.guest_phys_addr_map
                .insert(guest_phys_addr, memory_size, bar_offset.0)
                .expect("checked earlier");
            self.user_addr_map
                .insert(user_addr, memory_size, bar_offset.0)
                .expect("checked earlier");
            assert!(self.address_ranges.insert(region_info, region).is_none());
        }

        Ok(bar_offset)
    }

    pub(super) fn translate_user(&self, base: u64, size: u64) -> Result<u64, ()> {
        self.user_addr_map.lookup(base, size)
    }

    pub(super) fn translate_guest(&self, base: u64, size: u64) -> Result<u64, ()> {
        self.guest_phys_addr_map.lookup(base, size)
    }

    pub(super) fn unmap_region(&mut self, region: &VhostUserMemoryRegion) -> Result<(), Error> {
        let region_lookup_key = MemRegionInfo {
            guest_phys_addr: region.guest_phys_addr,
            user_addr: region.user_addr,
            memory_size: region.memory_size,
        };
        if region.guest_phys_addr == u64::MAX && region.user_addr == u64::MAX {
            let Some((memory_size, log)) = self.log_mapping.take() else {
                return Err(Error::InvalidOperation("Key not found"));
            };
            self.address_allocator.free(log.bar_offset, memory_size);
            return Ok(());
        }
        let Some(GuestRegionStatus {
            bar_offset: mmap_offset,
            guest_region: _region,
        }) = self.address_ranges.remove(&region_lookup_key)
        else {
            return Err(Error::InvalidOperation("Key not found"));
        };
        self.address_ranges.remove(&region_lookup_key);
        self.guest_phys_addr_map
            .remove(region.guest_phys_addr, region.memory_size)
            .expect("maps are inconsistent");
        self.user_addr_map
            .remove(region.user_addr, region.memory_size)
            .expect("maps are inconsistent");

        self.address_allocator.free(mmap_offset, region.memory_size);
        Ok(())
    }

    /// Removes all memory, the log included.
    pub(super) fn clear(&mut self) -> Result<(), Error> {
        self.reset()?;
        if let Some((memory_size, log)) = self.log_mapping.take() {
            self.address_allocator.free(log.bar_offset, memory_size);
        }
        Ok(())
    }

    pub fn base(&self) -> GuestAddress {
        self.base
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Moves the BAR, and the memory in it, to `base`.  If some memory cannot
    /// move, the memory that moved goes back, and this fails.
    pub fn move_to(&mut self, base: GuestAddress) -> io::Result<()> {
        let old_base = self.base;
        let mut regions: Vec<&mut GuestRegionStatus> = self
            .address_ranges
            .values_mut()
            .chain(self.log_mapping.as_mut().map(|(_, log)| log))
            .collect();
        // The new range of a region must not overlap the old range of one
        // that has not moved yet, so move them from the end the BAR moves
        // towards.
        regions.sort_by_key(|region| region.bar_offset);
        if base > old_base {
            regions.reverse();
        }
        for moved in 0..regions.len() {
            if let Err(e) = regions[moved].place(base) {
                for region in regions[..=moved].iter_mut().rev() {
                    // Memory that is not registered is not in the guest, and
                    // the next move puts it back.
                    if region.place(old_base).is_err() && region.guest_region.is_registered() {
                        // The memory would be outside the BAR.
                        error!("Cannot put frontend memory back in the BAR");
                        process::abort();
                    }
                }
                return Err(io::Error::other(e));
            }
        }
        self.base = base;
        Ok(())
    }

    pub fn new(
        slot_allocator: Arc<MemorySlotAllocator>,
        vm: Arc<dyn hypervisor::Vm>,
        base: GuestAddress,
        size: u64,
    ) -> Self {
        // SAFETY: correct FFI call
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
        // The page size must be more than 1 byte!
        // This also asserts that the call succeeded (it returns -1 on error).
        // _SC_PAGE_SIZE is a valid input to it, so it won't fail.
        assert!(page_size > 1);
        // The page size must be power of 2.
        assert!(page_size.count_ones() == 1);
        Self {
            address_ranges: Default::default(),
            slot_allocator,
            address_allocator: AddressAllocator::new(GuestAddress(0), size).unwrap(),
            guest_phys_addr_map: Default::default(),
            user_addr_map: Default::default(),
            page_size_mask: u64::try_from(page_size).unwrap() - 1,
            vm,
            log_mapping: None,
            base,
            size,
        }
    }
}
