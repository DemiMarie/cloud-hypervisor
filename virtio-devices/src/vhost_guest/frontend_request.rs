// Copyright (c) 2020 Ant Financial
// Copyright (c) 2026 Demi Marie Obenour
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

use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::{io, slice};

use fd_utils::{eventfd_checker, socket_util};
use log::{error, warn};
use queue_pair::VhostUserMsgHeader;
use vhost::vhost_user::message::{
    FrontendReq, MAX_MSG_SIZE, VhostUserHeaderFlag, VhostUserLog, VhostUserMemory,
    VhostUserMemoryRegion, VhostUserProtocolFeatures, VhostUserSingleMemoryRegion,
    VhostUserVringAddr,
};
use vhost::vhost_user::{self, Error};
use vm_memory::ByteValued;
use vmm_sys_util::eventfd::EventFd;

use super::mapping::Mapping;
use super::queue_pair::{self, Fds, ProcessResult, Translate};
use super::{Direction, extract_fd, read_bytevalued};
use crate::vhost_guest::queue_pair::VirtioVhostGuestQueuePair;

const VIRTIO_F_ACCESS_PLATFORM: u64 = 1u64 << 33;

// TODO: GPA_ADDRESSES (affects address translation)
pub const SUPPORTED_PROTOCOL_FEATURES: VhostUserProtocolFeatures = VhostUserProtocolFeatures::MQ
    .union(VhostUserProtocolFeatures::BACKEND_REQ)
    .union(VhostUserProtocolFeatures::LOG_SHMFD)
    .union(VhostUserProtocolFeatures::RARP)
    .union(VhostUserProtocolFeatures::CONFIG)
    .union(VhostUserProtocolFeatures::RESET_DEVICE)
    .union(VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS)
    .union(VhostUserProtocolFeatures::MTU)
    .union(VhostUserProtocolFeatures::MQ)
    .union(VhostUserProtocolFeatures::STATUS)
    .union(VhostUserProtocolFeatures::GPA_ADDRESSES)
    .union(VhostUserProtocolFeatures::REPLY_ACK);

fn validate_reply(hdr: VhostUserMsgHeader, buf: &mut [u8]) -> Result<(), Error> {
    let flags = hdr.flags;
    if flags & 255 != 5 {
        error!("virtio-vhost-user: Wrong flags: 0x{flags:b}");
        return Err(Error::InvalidMessage);
    }
    if hdr.request == u32::from(FrontendReq::GET_PROTOCOL_FEATURES) {
        let Ok(features) = <[u8; 8]>::try_from(&buf[..]) else {
            error!("Bad reply to GET_PROTOCOL_FEATURES");
            return Err(Error::InvalidMessage);
        };
        let mut features = u64::from_ne_bytes(features) & SUPPORTED_PROTOCOL_FEATURES.bits();
        if features & VhostUserProtocolFeatures::REPLY_ACK.bits() == 0 {
            features &= !VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS.bits();
        }
        buf.copy_from_slice(features.as_slice());
    }
    if hdr.request == u32::from(FrontendReq::GET_FEATURES) {
        let Ok(features) = <[u8; 8]>::try_from(&buf[..]) else {
            error!("Bad reply to GET_FEATURES");
            return Err(Error::InvalidMessage);
        };
        let features = u64::from_ne_bytes(features) & !VIRTIO_F_ACCESS_PLATFORM;
        buf.copy_from_slice(features.as_slice());
    }
    Ok(())
}

pub struct FrontendRequestQueuePair {
    queue_pair: VirtioVhostGuestQueuePair,
    internals: FrontendRequestQueuePairInternals,
    failed: bool,
}

pub struct IoEventFds {
    pub offset: u64,
    pub fds: Vec<Option<EventFd>>,
}

pub trait VM {
    fn register_ioevent(&mut self, fd: &EventFd, base: u64, index: u16) -> io::Result<()>;
    fn unregister_ioevent(&mut self, fd: &EventFd, base: u64, index: u16) -> io::Result<()>;
    fn register_vring_kick(&mut self, fd: Option<EventFd>, queue: u8) -> io::Result<()>;
    fn backend_request_socket(&mut self, socket: UnixStream);
}

pub enum MigrationFd {
    Read(OwnedFd),
    Write(OwnedFd),
    NotReceived,
    Complete,
}

struct FrontendRequestQueuePairInternals {
    mapping: Arc<Mutex<Mapping>>,
    ioeventfds: Arc<Mutex<IoEventFds>>,
    queues: u8,
    seen_log_mapping: Option<(u64, u64)>,
    seen_backend_req_socket: bool,
    checker: eventfd_checker::EventfdChecker,
    gpa_addresses: bool,
    protocol_features: VhostUserProtocolFeatures,
    vm: super::InternalVM,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct SingleMemoryRegion {
    padding: u64,
    region: VhostUserMemoryRegion,
}

// SAFETY: is POD
unsafe impl ByteValued for SingleMemoryRegion {}

impl FrontendRequestQueuePairInternals {
    fn set_protocol_features(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let Some(protocol_features) = read_bytevalued::<u64>(buf) else {
            error!("Bad parameter length for SET_PROTOCOL_FEATURES!");
            return Err(Error::InvalidMessage);
        };
        let unsupported_features = protocol_features & !SUPPORTED_PROTOCOL_FEATURES.bits();
        if unsupported_features != 0 {
            error!(
                "Unsupported vhost-user protocol feature 0b{unsupported_features:b} negotiated!"
            );
            return Err(Error::InvalidMessage);
        }
        self.gpa_addresses =
            protocol_features & VhostUserProtocolFeatures::GPA_ADDRESSES.bits() != 0;
        self.protocol_features = VhostUserProtocolFeatures::from_bits_retain(protocol_features);
        Ok(())
    }

    fn set_mem_table(&mut self, buf: &mut [u8], fd: &mut [Option<OwnedFd>]) -> Result<(), Error> {
        const _: () = assert!(
            u64::MAX as usize as u64 == u64::MAX && usize::MAX as u64 as usize == usize::MAX,
            "32-bit platforms not supported"
        );
        const _: () = assert!(
            u64::MAX as libc::size_t as u64 == u64::MAX,
            "32-bit platforms not supported"
        );
        const _: () = assert!(align_of::<VhostUserMemory>() == 1);
        const _: () = assert!(align_of::<VhostUserMemoryRegion>() == 1);
        if buf.len() > MAX_MSG_SIZE || buf.len() < size_of::<VhostUserMemory>() {
            error!("Bad buffer length {}", buf.len());
            return Err(Error::InvalidMessage);
        }
        // SAFETY: Bounds checked above, VhostUserMemory has alignment 1,
        // and VhostUserMemory is POD.
        let memory: VhostUserMemory = unsafe { *buf.as_ptr().cast() };
        // Compiler-checked documentation that the
        // number of regions is bounded by u32::MAX.
        let num_regions: u32 = memory.num_regions;
        let num_regions = num_regions as usize;
        let padding1 = memory.padding1;
        if num_regions != fd.len() {
            error!(
                "Number of regions {num_regions} does not match number of FDs {}",
                fd.len()
            );
            return Err(Error::InvalidMessage);
        }
        if padding1 != 0 || !(1..9).contains(&num_regions) {
            error!("Bad padding {padding1} or number of regions {num_regions}");
            return Err(Error::InvalidMessage);
        }
        // Above check ensures that overflow is not possible.
        // Since usize::MAX is checked to equal u64::MAX it isn't
        // possible anyway.
        let expected_len =
            size_of::<VhostUserMemory>() + num_regions * size_of::<VhostUserMemoryRegion>();
        let buf_len = buf.len();
        if buf_len != expected_len {
            error!("Wrong buffer length: got {buf_len}, expected {expected_len}");
            return Err(Error::InvalidMessage);
        }

        // SAFETY: Bounds checked above, alignment of VhostUserMemoryRegion is 1,
        // and VhostUserMemoryRegion is POD
        let ctx: &mut [VhostUserMemoryRegion] = unsafe {
            slice::from_raw_parts_mut(
                buf.as_mut_ptr().add(size_of::<VhostUserMemory>()).cast(),
                num_regions,
            )
        };
        // Reset the mapping
        self.mapping.lock().unwrap().reset()?;
        for (region, file) in ctx.iter_mut().zip(fd.iter_mut()) {
            region.user_addr = self
                .mapping
                .lock()
                .unwrap()
                .map_region(*region, file.take().unwrap(), false)?
                .0;
        }
        Ok(())
    }

    fn handle_vring_fd_request(&mut self, buf: &[u8], has_fd: bool) -> Result<u8, Error> {
        let Ok(msg) = <[u8; 8]>::try_from(buf) else {
            error!("Wrong buffer length (expected 8): {}", buf.len());
            return Err(Error::InvalidMessage);
        };

        let msg = u64::from_ne_bytes(msg);
        if msg >= 512 {
            return Err(Error::InvalidMessage);
        }
        let queue = msg as u8;
        if queue >= self.queues {
            return Err(Error::InvalidMessage);
        }
        // Bits (0-7) of the payload contain the vring index. Bit 8 is the
        // invalid FD flag. This bit is set when there is no file descriptor
        // in the ancillary data. This signals that polling will be used
        // instead of waiting for the call.
        // If Bit 8 is unset, the data must contain a file descriptor.
        if ((msg & 0x100u64) == 0) != has_fd {
            return Err(Error::InvalidMessage);
        }
        Ok(queue)
    }

    fn handle_ioeventfd_req(
        &mut self,
        req: FrontendReq,
        buf: &[u8],
        files: &mut [Option<OwnedFd>],
    ) -> Result<(), Error> {
        let eventfd = self.check_eventfd(req, files)?;
        let (queue, queue_offset) = match req {
            FrontendReq::SET_VRING_CALL => {
                (self.handle_vring_fd_request(buf, eventfd.is_some())?, 0)
            }
            FrontendReq::SET_VRING_ERR => {
                (self.handle_vring_fd_request(buf, eventfd.is_some())?, 1)
            }
            FrontendReq::SET_LOG_FD => {
                if !buf.is_empty() {
                    error!("SET_LOG_FD has nonempty buffer (length {})", buf.len());
                    return Err(Error::InvalidMessage);
                }
                if eventfd.is_none() {
                    error!("SET_LOG_FD has no eventfd");
                    return Err(Error::IncorrectFds);
                }
                (0, 2)
            }
            _ => unreachable!(),
        };
        let fd_offset = u16::try_from(queue as u64 + self.queues as u64 * queue_offset).unwrap();
        let mut ioeventfds = self.ioeventfds.lock().unwrap();
        if let Some(fd) = ioeventfds.fds[usize::from(fd_offset)].take()
            && ioeventfds.offset != 0
        {
            self.vm
                .unregister_ioevent(&fd, ioeventfds.offset, fd_offset)
                .map_err(Error::ReqHandlerError)?;
        }
        if let Some(fd) = eventfd {
            if ioeventfds.offset != 0 {
                self.vm
                    .register_ioevent(&fd, ioeventfds.offset, fd_offset)
                    .map_err(Error::ReqHandlerError)?;
            }
            ioeventfds.fds[usize::from(fd_offset)] = Some(fd);
        }
        Ok(())
    }

    fn check_eventfd(
        &mut self,
        req: FrontendReq,
        files: &mut [Option<OwnedFd>],
    ) -> Result<Option<EventFd>, Error> {
        match *files {
            [] => Ok(None),
            [ref mut fd] => match self.checker.convert_to_eventfd(fd.take().unwrap()) {
                Ok(eventfd) => Ok(Some(eventfd)),
                Err((_, eventfd_checker::Error::NotEventFd)) => {
                    error!("{req:?}: got a file descriptor that is not an eventfd");
                    Err(Error::InvalidMessage)
                }
                Err((_, eventfd_checker::Error::IO(e))) => {
                    error!("{req:?}: I/O error {e} checking if FD is eventfd");
                    Err(Error::ReqHandlerError(e))
                }
            },
            _ => {
                error!(
                    "{req:?}: wrong number of files (got {}, expected 0 or 1)",
                    files.len()
                );
                Err(Error::IncorrectFds)
            }
        }
    }

    fn process_f2b_requests(
        &mut self,
        msg: VhostUserMsgHeader,
        buf: &mut [u8],
        fd: &mut [Option<OwnedFd>],
    ) -> Result<(), Error> {
        // Check that this is a version 1 request.
        if msg.flags & !VhostUserHeaderFlag::NEED_REPLY.bits() != 1 {
            warn!("Flags are wrong: first 8 bits are {:b}", { msg.flags });
            return Err(Error::InvalidMessage);
        }
        let req = FrontendReq::try_from(msg.request).or(Err(Error::InvalidMessage))?;
        match req {
            FrontendReq::SET_MEM_TABLE
            | FrontendReq::SET_VRING_CALL
            | FrontendReq::SET_VRING_KICK
            | FrontendReq::SET_VRING_ERR
            | FrontendReq::SET_LOG_BASE
            | FrontendReq::SET_LOG_FD
            | FrontendReq::SET_BACKEND_REQ_FD
            | FrontendReq::SET_INFLIGHT_FD
            | FrontendReq::ADD_MEM_REG
            | FrontendReq::REM_MEM_REG
            | FrontendReq::SET_DEVICE_STATE_FD
            | FrontendReq::GPU_SET_SOCKET => Ok(()),
            _ if !fd.is_empty() => Err(Error::IncorrectFds),
            _ => Ok(()),
        }?;

        // Requests that need a protocol feature are only valid once it has
        // been negotiated.
        type F = VhostUserProtocolFeatures;
        let feature = match req {
            FrontendReq::GET_QUEUE_NUM => F::MQ,
            FrontendReq::SET_LOG_BASE => F::LOG_SHMFD,
            FrontendReq::SET_BACKEND_REQ_FD => F::BACKEND_REQ,
            FrontendReq::SEND_RARP => F::RARP,
            FrontendReq::NET_SET_MTU => F::MTU,
            FrontendReq::GET_CONFIG | FrontendReq::SET_CONFIG => F::CONFIG,
            FrontendReq::RESET_DEVICE => F::RESET_DEVICE,
            FrontendReq::GET_MAX_MEM_SLOTS
            | FrontendReq::ADD_MEM_REG
            | FrontendReq::REM_MEM_REG => F::CONFIGURE_MEM_SLOTS,
            FrontendReq::GET_STATUS | FrontendReq::SET_STATUS => F::STATUS,
            _ => F::empty(),
        };
        if !self.protocol_features.contains(feature) {
            error!("{req:?} needs protocol feature {feature:?}, which was not negotiated");
            return Err(Error::InvalidMessage);
        }

        match req {
            FrontendReq::RESET_OWNER => Ok(()),
            FrontendReq::SET_OWNER
            | FrontendReq::RESET_DEVICE
            | FrontendReq::GET_FEATURES
            | FrontendReq::GET_PROTOCOL_FEATURES
            | FrontendReq::GET_QUEUE_NUM => {
                if !buf.is_empty() {
                    error!(
                        "Payload for {req:?} should be empty but has {} bytes",
                        buf.len()
                    );
                    return Err(Error::InvalidMessage);
                }
                Ok(())
            }
            FrontendReq::SET_VRING_ADDR => self.set_vring_addr(buf, fd),

            FrontendReq::SET_PROTOCOL_FEATURES => self.set_protocol_features(buf),
            FrontendReq::SET_MEM_TABLE => self.set_mem_table(buf, fd),
            FrontendReq::SET_VRING_CALL | FrontendReq::SET_VRING_ERR | FrontendReq::SET_LOG_FD => {
                self.handle_ioeventfd_req(req, buf, fd)
            }

            FrontendReq::SET_VRING_KICK => self.vring_kick(buf, fd, req),

            FrontendReq::ADD_MEM_REG => self.add_mem_reg(buf, fd),

            FrontendReq::REM_MEM_REG => {
                if fd.len() > 1 {
                    return Err(Error::IncorrectFds);
                }
                let mut region: SingleMemoryRegion =
                    read_bytevalued(buf).ok_or(Error::InvalidMessage)?;
                region.padding = 0;
                let new_user_addr = self
                    .mapping
                    .lock()
                    .unwrap()
                    .translate_user(region.region.user_addr, region.region.memory_size)
                    .map_err(|()| Error::InvalidParam)?;
                if new_user_addr
                    != self
                        .mapping
                        .lock()
                        .unwrap()
                        .translate_guest(region.region.guest_phys_addr, region.region.memory_size)
                        .map_err(|()| Error::InvalidParam)?
                {
                    return Err(Error::InvalidParam);
                }
                self.mapping.lock().unwrap().unmap_region(&region.region)?;
                region.region.user_addr = new_user_addr;
                buf.copy_from_slice(region.as_slice());
                Ok(())
            }

            FrontendReq::SET_LOG_BASE => self.set_log_base(buf, fd),

            FrontendReq::SET_BACKEND_REQ_FD => self.set_backend_req_fd(fd),

            FrontendReq::SET_DEVICE_STATE_FD | FrontendReq::CHECK_DEVICE_STATE => {
                Err(Error::FeatureMismatch)
            }

            // These are features that are not implemented yet.
            // Migration messages

            // These are features that aren't implemented,
            // and aren't planned to be.

            // Need backend to frontend FD transfer
            FrontendReq::SET_INFLIGHT_FD
            | FrontendReq::GET_INFLIGHT_FD
            | FrontendReq::POSTCOPY_ADVISE
            | FrontendReq::POSTCOPY_LISTEN
            | FrontendReq::POSTCOPY_END => Err(Error::FeatureMismatch),
            // Old-style virtio-GPU
            FrontendReq::GPU_SET_SOCKET => Err(Error::FeatureMismatch),
            // In-band notifications, for simulation only.
            FrontendReq::VRING_KICK => Err(Error::FeatureMismatch),
            // Legacy devices
            FrontendReq::SET_VRING_ENDIAN => Err(Error::FeatureMismatch),
            // This could be implemented, but the IOMMU ought to
            // be enforced by the frontend, not the backend.
            FrontendReq::IOTLB_MSG => Err(Error::FeatureMismatch),
            // Only needed for "exotic" devices like GPUs.
            FrontendReq::GET_SHMEM_CONFIG => Err(Error::FeatureMismatch),
            // Shared objects.  TODO: this can be made to work,
            // but only with integration into the rest of Cloud Hypervisor.
            FrontendReq::GET_SHARED_OBJECT => Err(Error::FeatureMismatch),
            // Crypto sessions not supported
            FrontendReq::CREATE_CRYPTO_SESSION | FrontendReq::CLOSE_CRYPTO_SESSION => {
                Err(Error::FeatureMismatch)
            }

            FrontendReq::SET_FEATURES => self.set_features(buf, fd),
            /* Messages needing no interaction */
            // Network device MTU (only useful with migration)
            FrontendReq::NET_SET_MTU
            | FrontendReq::SEND_RARP
            | FrontendReq::SET_VRING_NUM
            | FrontendReq::SET_VRING_BASE
            | FrontendReq::GET_VRING_BASE
            | FrontendReq::SET_VRING_ENABLE
            | FrontendReq::GET_CONFIG
            | FrontendReq::SET_CONFIG
            | FrontendReq::GET_MAX_MEM_SLOTS
            | FrontendReq::SET_STATUS
            | FrontendReq::GET_STATUS => Ok(()),
        }
    }

    fn set_backend_req_fd(&mut self, fd: &mut [Option<OwnedFd>]) -> Result<(), Error> {
        if self.seen_backend_req_socket {
            return Err(Error::InvalidOperation("Backend request FD already sent"));
        }
        let file = Self::get_single_file(fd)?;
        let socket = socket_util::fd_to_unixstream(file).map_err(Error::ReqHandlerError)?;
        self.vm.backend_request_socket(socket);
        self.seen_backend_req_socket = true;
        Ok(())
    }

    fn set_log_base(&mut self, buf: &mut [u8], fd: &mut [Option<OwnedFd>]) -> Result<(), Error> {
        let file = Self::get_single_file(fd)?;
        let mut raw_region: VhostUserLog = read_bytevalued(buf).ok_or(Error::InvalidMessage)?;
        let region = VhostUserMemoryRegion {
            guest_phys_addr: u64::MAX,
            memory_size: raw_region.mmap_size,
            user_addr: u64::MAX,
            mmap_offset: raw_region.mmap_offset,
        };
        if let Some((memory_size, mmap_offset)) = self.seen_log_mapping.take() {
            let region = VhostUserMemoryRegion {
                guest_phys_addr: u64::MAX,
                memory_size,
                user_addr: u64::MAX,
                mmap_offset,
            };
            self.mapping.lock().unwrap().unmap_region(&region)?;
        }
        raw_region.mmap_offset = self
            .mapping
            .lock()
            .unwrap()
            .map_region(region, file, true)?
            .0;
        self.seen_log_mapping = Some((raw_region.mmap_size, raw_region.mmap_offset));
        buf.copy_from_slice(raw_region.as_slice());
        Ok(())
    }

    fn add_mem_reg(&mut self, buf: &mut [u8], fd: &mut [Option<OwnedFd>]) -> Result<(), Error> {
        if fd.len() != 1 {
            return Err(Error::IncorrectFds);
        }
        let file = fd[0].take().unwrap();
        let region: VhostUserSingleMemoryRegion =
            read_bytevalued(buf).ok_or(Error::InvalidMessage)?;
        let offset: u64 = self
            .mapping
            .lock()
            .unwrap()
            .map_region(*region, file, false)?
            .0;
        const _: () = assert!(size_of::<VhostUserSingleMemoryRegion>() > 4 * size_of::<u64>());
        // SAFETY: buffer is checked to be 40 bytes above.
        // FIXME: use safe code
        unsafe {
            #[allow(clippy::cast_ptr_alignment)] // write_unaligned is used
            let ptr = buf.as_mut_ptr().cast::<u64>();
            // Clear the padding so the guest doesn't get it
            ptr.write_unaligned(0u64);
            ptr.offset(3).write_unaligned(offset);
        }
        Ok(())
    }

    fn vring_kick(
        &mut self,
        buf: &mut [u8],
        fd: &mut [Option<OwnedFd>],
        req: FrontendReq,
    ) -> Result<(), Error> {
        let eventfd = self.check_eventfd(req, fd)?;
        let index = self.handle_vring_fd_request(buf, eventfd.is_some())?;
        self.vm.register_vring_kick(eventfd, index).map_err(|e| {
            error!("Vring kick register error: {e}");
            Error::BackendInternalError
        })
    }

    fn get_single_file(files: &mut [Option<OwnedFd>]) -> Result<OwnedFd, Error> {
        if files.len() == 1 {
            Ok(files[0].take().unwrap())
        } else {
            error!(
                "Wrong number of files in get_single_file: expected 1, got {}",
                files.len()
            );
            Err(Error::InvalidMessage)
        }
    }

    fn set_vring_addr(&self, buf: &mut [u8], fd: &mut [Option<OwnedFd>]) -> Result<(), Error> {
        if !fd.is_empty() {
            return Err(Error::IncorrectFds);
        }
        let msg = match VhostUserVringAddr::from_mut_slice(buf) {
            None => return Err(Error::InvalidMessage),
            Some(msg) => msg,
        };
        let cb = |p: u64| -> Result<u64, Error> {
            let p = if self.gpa_addresses {
                self.mapping.lock().unwrap().translate_guest(p, 1)
            } else {
                self.mapping.lock().unwrap().translate_user(p, 1)
            }
            .map_err(|()| Error::InvalidMessage)?;
            Ok(p)
        };
        msg.descriptor = cb(msg.descriptor)?;
        msg.used = cb(msg.used)?;
        msg.available = cb(msg.available)?;
        Ok(())
    }

    fn set_features(&mut self, buf: &mut [u8], fd: &mut [Option<OwnedFd>]) -> Result<(), Error> {
        if !fd.is_empty() {
            return Err(Error::IncorrectFds);
        }
        let Ok(buf) = buf.try_into() else {
            return Err(Error::InvalidMessage);
        };
        let features = u64::from_ne_bytes(buf);
        if features & VIRTIO_F_ACCESS_PLATFORM != 0 {
            error!("Frontend IOMMU not supported yet");
            return Err(Error::FeatureMismatch);
        }
        Ok(())
    }
}

impl super::QueuePair for FrontendRequestQueuePair {
    fn process(
        &mut self,
        translate: Option<Translate>,
        direction: Direction,
        max_iterations: usize,
    ) -> io::Result<(Option<(BorrowedFd<'_>, Direction)>, bool)> {
        let mut go = || match direction {
            Direction::Inbound => self.process_f2b_requests(translate, max_iterations),
            Direction::Outbound => self.process_b2f_replies(translate, max_iterations),
        };
        let ProcessResult {
            rearm,
            messages_consumed,
        } = go().inspect_err(|_| self.failed = true)?;
        let fd = extract_fd(direction, &rearm, self.fds());
        Ok((fd, messages_consumed))
    }
}

impl FrontendRequestQueuePair {
    pub(super) fn new(
        queue_pair: VirtioVhostGuestQueuePair,
        mapping: Arc<Mutex<Mapping>>,
        ioeventfds: Arc<Mutex<IoEventFds>>,
        queues: u8,
        vm: super::InternalVM,
    ) -> Self {
        Self {
            queue_pair,
            internals: FrontendRequestQueuePairInternals {
                checker: eventfd_checker::EventfdChecker::new()
                    .expect("cannot create eventfd checker, you're out of resources"),
                mapping,
                ioeventfds,
                queues,
                seen_log_mapping: None,
                seen_backend_req_socket: false,
                gpa_addresses: false,
                protocol_features: VhostUserProtocolFeatures::empty(),
                vm,
            },
            failed: false,
        }
    }

    /// Return a mutable reference to the VM.
    ///
    /// This will never panic, and unless the queue pair is moved,
    /// it will always return the same address.
    pub(super) fn vm_mut(&mut self) -> &mut super::InternalVM {
        &mut self.internals.vm
    }

    pub fn set_fd(&mut self, fd: UnixStream) -> bool {
        self.queue_pair.set_socket(fd).is_ok()
    }

    fn process_b2f_replies(
        &mut self,
        access_platform: Option<Translate>,
        max_iterations: usize,
    ) -> Result<ProcessResult, vhost_user::Error> {
        if self.failed {
            return Err(vhost_user::Error::BackendInternalError);
        }
        self.queue_pair
            .process_outgoing(access_platform, max_iterations, &mut |hdr, buf| {
                validate_reply(hdr, buf)
            })
    }

    fn process_f2b_requests(
        &mut self,
        access_platform: Option<Translate>,
        max_iterations: usize,
    ) -> Result<ProcessResult, vhost_user::Error> {
        if self.failed {
            return Err(vhost_user::Error::BackendInternalError);
        }
        self.queue_pair
            .process_incoming(access_platform, max_iterations, &mut |hdr, buf, files| {
                self.internals.process_f2b_requests(hdr, buf, files)
            })
    }
    pub fn fds(&self) -> Fds<'_> {
        self.queue_pair.fds()
    }
}
