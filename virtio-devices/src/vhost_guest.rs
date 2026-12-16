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

// This implements a vhost-user device backend.  Documentation can be found at:
// https://stefanha.github.io/virtio/vhost-user-slave.html

//! Implementation of the vhost-guest protocol
//! This implements a vhost-guest device.  Documentation can be found at:
//! https://github.com/DemiMarie/virtio-spec.git, branch virtio-vhost-user.
mod backend_request;
mod frontend_request;
mod mapping;
mod no_overlap_mapping;
mod queue_pair;

use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::{io, ptr};

pub use backend_request::BackendRequestQueuePair;
pub use frontend_request::{
    FrontendRequestQueuePair, IoEventFds, MigrationFd, SUPPORTED_PROTOCOL_FEATURES, VM,
};
pub use mapping::{Mapping, Region};
pub use queue_pair::{FdRearm, Fds, Translate, VirtioVhostGuestQueuePair};
use vm_memory::ByteValued;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Extract the file descriptor that needs to be polled from an [`Fds`].
/// There might be none, and the direction depends on which one it is
/// and on the direction of data flow.
fn extract_fd<'a>(
    direction: Direction,
    rearm: &'_ FdRearm,
    fds: Fds<'a>,
) -> Option<(BorrowedFd<'a>, Direction)> {
    match rearm {
        FdRearm::Neither | FdRearm::Queue => {
            let fd = match direction {
                Direction::Inbound => fds.queue_in,
                Direction::Outbound => fds.queue_out,
            };
            if matches!(rearm, FdRearm::Neither) {
                // There is more to do.  Have epoll report the queue again,
                // so that the worker handles kill and pause events first.
                fd.write(1).expect("eventfd write never fails");
            }
            // SAFETY: as_raw_fd returns valid FD
            let borrowed_fd = unsafe { BorrowedFd::borrow_raw(fd.as_raw_fd()) };
            // EventFds always need to be read.
            Some((borrowed_fd, Direction::Inbound))
        }
        FdRearm::Socket => Some((
            fds.socket.expect("always have a socket at this point"),
            direction,
        )),
    }
}

pub trait QueuePair {
    fn process(
        &mut self,
        translate: Option<Translate>,
        direction: Direction,
        max_iterations: usize,
    ) -> io::Result<(Option<(BorrowedFd<'_>, Direction)>, bool)>;
}

fn read_bytevalued<T: ByteValued>(buf: &[u8]) -> Option<T> {
    if buf.len() == size_of::<T>() {
        // SAFETY: T is ByteValued and as_ptr().cast() returns valid pointer
        // for size_of::<T>().  The pointer may be unaligned, but that is what
        // read_unaligned is for.
        unsafe { Some(ptr::read_unaligned(buf.as_ptr().cast::<T>())) }
    } else {
        None
    }
}

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::mem::{MaybeUninit, offset_of};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::result;
use std::sync::{Arc, Mutex};

use epoll::ControlOptions;
use event_monitor::event;
use fd_utils::eventfd_checker::EventfdChecker;
use fd_utils::socket_util;
use hypervisor::IoEventAddress;
use log::{error, trace, warn};
use seccompiler::SeccompAction;
use vhost::vhost_user::Error;
use vm_memory::GuestAddress;
use vm_migration::protocol::MemoryRangeTable;
use vm_migration::{Migratable, Pausable, Snapshottable, Transportable};
use vm_virtio::AccessPlatform;
use vmm_sys_util::eventfd::EventFd;

use crate::seccomp_filters::Thread;
use crate::transport::device_auxiliary_notification_addr;
use crate::{
    ActivateError, ActivateResult, ActivationContext, EPOLL_HELPER_EVENT_LAST, EpollHelper,
    EpollHelperError, EpollHelperHandler, FeatureError, FeatureResult, PauseCommon,
    VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VirtioCommon, VirtioDevice, VirtioDeviceType,
    VirtioInterrupt, VirtioInterruptType, VirtioSharedMemory, VirtioSharedMemoryList,
};

/// Backend is ready.
const VHOST_GUEST_BACKEND_STATUS_UP: u16 = 1;
const VHOST_GUEST_FRONTEND_STATUS_UP: u16 = 2;

#[cfg(not(target_endian = "little"))]
compile_error!("Only little-endian platforms supported");

#[derive(Copy, Clone)]
#[repr(C, packed)]
pub struct VirtioVhostGuestConfig {
    /// The maximum number of vhost-user queues that are supported.
    pub max_queues: u32,
    /// The maximum vhost-user message size supported.
    pub max_message_size: u32,
    /// The maximum size of a message on a migration queue, or 0 if
    /// migration queues are not supported.
    pub max_migration_message_size: u32,
    /// The maximum number of chained Rx descriptors.
    pub max_chained_rx_descriptors: u16,
    /// The maximum number of changed Tx descriptors.
    pub max_chained_tx_descriptors: u16,
    /// The device ID.
    pub uuid: [u8; 16],
    /// The type of the implemented device.
    pub device_type: u16,
    /// Status
    pub status: u16,
}

const _: () = assert!(
    size_of::<VirtioVhostGuestConfig>() == size_of::<u32>() * 3 + size_of::<u16>() * 4 + 16
);
const _: () = assert!(offset_of!(VirtioVhostGuestConfig, max_queues) == 0);
const _: () = assert!(offset_of!(VirtioVhostGuestConfig, max_message_size) == 4);
const _: () = assert!(offset_of!(VirtioVhostGuestConfig, max_migration_message_size) == 8);
const _: () = assert!(offset_of!(VirtioVhostGuestConfig, max_chained_rx_descriptors) == 12);
const _: () = assert!(offset_of!(VirtioVhostGuestConfig, max_chained_tx_descriptors) == 14);
const _: () = assert!(offset_of!(VirtioVhostGuestConfig, max_chained_tx_descriptors) == 14);

// SAFETY: The above static assertions check that the size
// is exactly the minimum needed to hold all possible values.
// Therefore, there cannot be any padding or invalid values.
unsafe impl ByteValued for VirtioVhostGuestConfig {}

const QUEUE_SIZE: u16 = 128;
const NUM_QUEUES: usize = 4;

const F2B_REQUEST_QUEUE_SPACE_AVAIL: u16 = EPOLL_HELPER_EVENT_LAST + 1 + Events::QueueIn as u16;
const B2F_REPLY_AVAILABLE: u16 = EPOLL_HELPER_EVENT_LAST + 1 + Events::QueueOut as u16;
const F2B_REQUEST_READABLE: u16 = EPOLL_HELPER_EVENT_LAST + 1 + Events::SocketIn as u16;
const B2F_REPLY_SENDABLE: u16 = EPOLL_HELPER_EVENT_LAST + 1 + Events::SocketOut as u16;

const F2B_REPLY_QUEUE_SPACE_AVAIL: u16 = F2B_REQUEST_QUEUE_SPACE_AVAIL + Events::Total as u16;
const B2F_REQUEST_AVAILABLE: u16 = B2F_REPLY_AVAILABLE + Events::Total as u16;
const F2B_REPLY_READABLE: u16 = F2B_REQUEST_READABLE + Events::Total as u16;
const B2F_REQUEST_SENDABLE: u16 = B2F_REPLY_SENDABLE + Events::Total as u16;

const INCOMING_CONNECTION_FROM_FRONTEND: u16 = 30;
const BACKEND_UP: u16 = 31;
const MIN_KICK_EVENT: u16 = 32;

struct InternalVM {
    vm: Arc<dyn hypervisor::Vm + Send + 'static>,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    backend_socket: Option<UnixStream>,
    epoll_fd: Option<OwnedFd>,
    drv_aux_notification_eventfds: [Option<EventFd>; 256],
}

impl Drop for InternalVM {
    fn drop(&mut self) {
        // Without an epoll FD, no kick eventfd can have been registered.
        let Some(borrowed_fd) = self.epoll_fd.as_ref().map(AsFd::as_fd) else {
            return;
        };
        for fd in self
            .drv_aux_notification_eventfds
            .iter()
            .filter_map(Option::as_ref)
        {
            epoll_del(borrowed_fd, fd);
        }
    }
}

impl VM for InternalVM {
    fn register_ioevent(&mut self, fd: &EventFd, base: u64, index: u16) -> io::Result<()> {
        self.vm
            .register_ioevent(
                fd,
                &IoEventAddress::Mmio(device_auxiliary_notification_addr(base, index)),
                None,
            )
            .map_err(io::Error::other)
    }

    fn unregister_ioevent(&mut self, fd: &EventFd, base: u64, index: u16) -> io::Result<()> {
        self.vm
            .unregister_ioevent(
                fd,
                &IoEventAddress::Mmio(device_auxiliary_notification_addr(base, index)),
            )
            .map_err(io::Error::other)
    }

    fn register_vring_kick(&mut self, fd: Option<EventFd>, queue: u8) -> io::Result<()> {
        let borrowed_fd = self.epoll_fd.as_ref().map(AsFd::as_fd).unwrap();
        if let Some(old_kick_fd) = self.drv_aux_notification_eventfds[usize::from(queue)].take() {
            // The API is unsound.
            #[allow(unused_unsafe)]
            // SAFETY: FDs are valid.
            epoll_del(borrowed_fd, &old_kick_fd);
        }
        if let Some(new_kick_fd) = fd.as_ref() {
            // Most errors can't happen, as the FD must be an eventfd.
            // This is checked by the wrapper code.
            epoll_add(
                borrowed_fd,
                new_kick_fd,
                u64::from(queue) + u64::from(MIN_KICK_EVENT),
            )?;
            self.drv_aux_notification_eventfds[usize::from(queue)] = fd;
        }
        Ok(())
    }

    fn backend_request_socket(&mut self, socket: UnixStream) {
        self.backend_socket = Some(socket);
    }
}

fn epoll_del(epoll_fd: BorrowedFd<'_>, fd_to_del: &EventFd) {
    // The API is unsound.
    #[allow(unused_unsafe)]
    // SAFETY: FDs are valid.
    unsafe {
        epoll::ctl(
            epoll_fd.as_raw_fd(),
            ControlOptions::EPOLL_CTL_DEL,
            fd_to_del.as_raw_fd(),
            epoll::Event::new(epoll::Events::empty(), 0),
        )
    }
    .expect("caller passes valid and registered FD");
}

fn epoll_add(epoll_fd: BorrowedFd<'_>, fd_to_add: &EventFd, event: u64) -> Result<(), io::Error> {
    epoll::ctl(
        epoll_fd.as_raw_fd(),
        ControlOptions::EPOLL_CTL_ADD,
        fd_to_add.as_raw_fd(),
        epoll::Event::new(epoll::Events::EPOLLIN | epoll::Events::EPOLLRDHUP, event),
    )
}

#[derive(Clone, Copy)]
enum RequestSender {
    Frontend,
    Backend,
}

fn register_socket(
    helper: &mut EpollHelper,
    socket: &UnixStream,
    direction: RequestSender,
    needs_reset: &mut bool,
) -> Result<(), io::Error> {
    let event_num = match direction {
        RequestSender::Backend => F2B_REPLY_READABLE,
        RequestSender::Frontend => F2B_REQUEST_READABLE,
    };
    let mut conv = move |e| {
        *needs_reset = true;
        match e {
            EpollHelperError::Ctl(e) => Error::ReqHandlerError(e),
            _ => unreachable!(),
        }
    };
    helper
        .add_event_custom(
            socket.as_raw_fd(),
            event_num,
            epoll::Events::EPOLLOUT | epoll::Events::EPOLLIN | epoll::Events::EPOLLET,
        )
        .map_err(&mut conv)?;
    Ok(())
}

struct VhostGuestEpollHandler {
    frontend_requests: FrontendRequestQueuePair,
    backend_requests: BackendRequestQueuePair,
    kill_evt: EventFd,
    pause_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
    needs_reset: bool,
    seen_listener: bool,
    seen_backend_up: bool,
    accept_evt: Arc<(EventFd, UnixListener)>,
    config: Arc<Mutex<VirtioVhostGuestConfig>>,
}

#[repr(u16)]
enum Events {
    QueueIn = 0,
    QueueOut = 1,
    SocketIn = 2,
    SocketOut = 3,
    Total = 4,
}

fn register_epoll_events(
    helper: &mut EpollHelper,
    fds: &Fds,
    base: u16,
) -> Result<(), EpollHelperError> {
    helper.add_event(fds.queue_in.as_raw_fd(), base + Events::QueueIn as u16)?;
    helper.add_event(fds.queue_out.as_raw_fd(), base + Events::QueueOut as u16)?;
    if let Some(socket) = &fds.socket {
        helper.add_event_custom(
            socket.as_raw_fd(),
            base + Events::SocketIn as u16,
            epoll::Events::EPOLLOUT | epoll::Events::EPOLLIN | epoll::Events::EPOLLET,
        )?;
    }
    Ok(())
}

impl VhostGuestEpollHandler {
    fn run(&mut self, pause_common: &PauseCommon) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event_custom(
            self.accept_evt.0.as_raw_fd(),
            BACKEND_UP,
            epoll::Events::EPOLLIN | epoll::Events::EPOLLONESHOT,
        )?;
        helper.add_event_custom(
            self.accept_evt.1.as_raw_fd(),
            INCOMING_CONNECTION_FROM_FRONTEND,
            epoll::Events::EPOLLIN | epoll::Events::EPOLLET,
        )?;
        register_epoll_events(
            &mut helper,
            &self.frontend_requests.fds(),
            F2B_REQUEST_QUEUE_SPACE_AVAIL,
        )?;
        register_epoll_events(
            &mut helper,
            &self.backend_requests.fds(),
            F2B_REPLY_QUEUE_SPACE_AVAIL,
        )?;
        self.frontend_requests.vm_mut().epoll_fd = Some(
            // SAFETY: returned FD is valid
            unsafe { BorrowedFd::borrow_raw(helper.as_raw_fd()) }
                .try_clone_to_owned()
                .map_err(EpollHelperError::IoError)?,
        );
        helper.run(pause_common, self)
    }
    fn accept_frontend_connection(
        &mut self,
        helper: &mut EpollHelper,
    ) -> Result<(), EpollHelperError> {
        match self.accept_evt.1.accept() {
            Ok((sock, _)) => {
                self.seen_listener = true;
                register_socket(
                    helper,
                    &sock,
                    RequestSender::Frontend,
                    &mut self.needs_reset,
                )
                .map_err(|e| {
                    self.needs_reset = true;
                    EpollHelperError::IoError(e)
                })?;
                let mut config = self.config.lock().unwrap();
                config.status |= VHOST_GUEST_FRONTEND_STATUS_UP;
                self.frontend_requests
                    .vm_mut()
                    .interrupt_cb
                    .trigger(VirtioInterruptType::Config)
                    .map_err(EpollHelperError::IoError)?;
                drop(config);
                assert!(self.frontend_requests.set_fd(sock));
                Ok(())
            }
            // REVIEW: before, this set DEVICE_NEEDS_RESET, so a frontend that
            // connected and gave up could stop the device. The recursion ends:
            // each call takes a connection off the non-blocking listener, and
            // WouldBlock ends it.
            // The frontend gave up before it was accepted.  Another one
            // may be waiting.
            Err(e) if e.kind() == ErrorKind::ConnectionAborted => {
                self.accept_frontend_connection(helper)
            }
            Err(e) => {
                if !matches!(e.kind(), ErrorKind::WouldBlock) {
                    error!("Failed to accept socket, setting DEVICE_NEEDS_RESET.  Error {e}.");
                    // REVIEW: before, needs_reset took effect only at the next
                    // event, which may never come, as the driver just waits for
                    // FRONTEND_UP. The error stops the worker at once, and the
                    // transport sets DEVICE_NEEDS_RESET.
                    return Err(EpollHelperError::IoError(e));
                }
                Ok(())
            }
        }
    }

    fn process_event(
        &mut self,
        ev_type: epoll::Event,
        helper: &mut EpollHelper,
    ) -> Result<(), EpollHelperError> {
        // Avoid Option::map here.  The compiler can't figure out the types
        // and produces confusing errors.

        // TODO: inline work queue
        let mut queue = VecDeque::with_capacity(6);

        // We use the same event for both readable and writable FDs.
        match u16::try_from(ev_type.data).unwrap() {
            F2B_REPLY_READABLE => {
                if ev_type.events & !epoll::Events::EPOLLIN.bits() != 0 {
                    queue.push_back(B2F_REQUEST_SENDABLE);
                }
                if ev_type.events & !epoll::Events::EPOLLOUT.bits() != 0 {
                    queue.push_back(F2B_REPLY_READABLE);
                }
            }

            F2B_REQUEST_READABLE => {
                if ev_type.events & !epoll::Events::EPOLLIN.bits() != 0 {
                    queue.push_back(B2F_REPLY_SENDABLE);
                }
                if ev_type.events & !epoll::Events::EPOLLOUT.bits() != 0 {
                    queue.push_back(F2B_REQUEST_READABLE);
                }
            }
            something_else => {
                match something_else {
                    F2B_REQUEST_QUEUE_SPACE_AVAIL => {
                        eventfd_read(self.frontend_requests.fds().queue_in);
                    }
                    B2F_REPLY_AVAILABLE => eventfd_read(self.frontend_requests.fds().queue_out),
                    F2B_REPLY_QUEUE_SPACE_AVAIL => {
                        eventfd_read(self.backend_requests.fds().queue_in);
                    }
                    B2F_REQUEST_AVAILABLE => eventfd_read(self.backend_requests.fds().queue_out),
                    _ => {}
                }
                queue.push_back(u16::try_from(ev_type.data).unwrap());
            }
        }

        while let Some(ev_type) = queue.pop_front() {
            let process = |direction, queue_pair: &mut dyn QueuePair, offset| {
                let translate: Option<Translate> = match self.access_platform.as_deref() {
                    None => None,
                    Some(a) => Some(&move |base, size| {
                        a.translate_gva(
                            base.0,
                            size.try_into().unwrap(),
                            match direction {
                                Direction::Inbound => vm_virtio::AccessType::Write,
                                Direction::Outbound => vm_virtio::AccessType::Read,
                            },
                        )
                        .map(GuestAddress)
                    }),
                };
                let (_, produced_something) = queue_pair
                    .process(translate, direction, 50)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                Ok(if produced_something {
                    Some(offset)
                } else {
                    None
                })
            };
            let res = match ev_type {
                INCOMING_CONNECTION_FROM_FRONTEND => {
                    if self.seen_backend_up && !self.seen_listener {
                        self.accept_frontend_connection(helper)?;
                    }
                    continue;
                }
                BACKEND_UP => {
                    eventfd_read(&self.accept_evt.0);
                    let seen_backend_up = self.seen_backend_up;
                    self.seen_backend_up = true;
                    if !seen_backend_up {
                        self.accept_frontend_connection(helper)?;
                    }
                    continue;
                }
                // Frontend has sent requests, or backend has read them.
                F2B_REQUEST_QUEUE_SPACE_AVAIL | F2B_REQUEST_READABLE => {
                    process(Direction::Inbound, &mut self.frontend_requests, 0)?
                }
                // Backend has sent replies, or frontend has read them.
                B2F_REPLY_AVAILABLE | B2F_REPLY_SENDABLE => {
                    process(Direction::Outbound, &mut self.frontend_requests, 1)?
                }
                // Frontend has sent replies, or backend has read them.
                F2B_REPLY_QUEUE_SPACE_AVAIL | F2B_REPLY_READABLE => {
                    process(Direction::Inbound, &mut self.backend_requests, 2)?
                }
                // Backend has sent requests, or frontend has read them.
                B2F_REQUEST_AVAILABLE | B2F_REQUEST_SENDABLE => {
                    process(Direction::Outbound, &mut self.backend_requests, 3)?
                }
                evt if (MIN_KICK_EVENT..MIN_KICK_EVENT + 256).contains(&evt) => {
                    let vm = self.frontend_requests.vm_mut();
                    let event_fd_index = usize::from(evt - MIN_KICK_EVENT);
                    let Some(event_fd) = vm.drv_aux_notification_eventfds[event_fd_index].as_ref()
                    else {
                        continue;
                    };
                    eventfd_read(event_fd);
                    vm.interrupt_cb
                        .trigger(VirtioInterruptType::DrvAuxNotification(
                            evt - MIN_KICK_EVENT,
                        ))
                        .map_err(|e| {
                            error!("Error triggering interrupt: {e}");
                            EpollHelperError::HandleEvent(e.into())
                        })?;
                    None
                }
                _ => {
                    return Err(EpollHelperError::HandleEvent(
                        "Unknown event for virtio-vhost-guest".into(),
                    ));
                }
            };
            if let Some(queue) = res {
                self.frontend_requests
                    .vm_mut()
                    .interrupt_cb
                    .trigger(VirtioInterruptType::Queue(queue))
                    .map_err(|e| {
                        error!("Error triggering interrupt: {e}");
                        EpollHelperError::HandleEvent(e.into())
                    })?;
            }
            if let Some(socket) = self.frontend_requests.vm_mut().backend_socket.take() {
                register_socket(
                    helper,
                    &socket,
                    RequestSender::Backend,
                    &mut self.needs_reset,
                )
                .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                self.backend_requests
                    .set_socket(socket)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
            }
        }
        Ok(())
    }
}

fn eventfd_read(event_fd: &EventFd) {
    const EVENTFD_BYTES: usize = 8;
    // SAFETY: passing uninitialized memory to correctly-used kernel API
    // that doesn't read from it.
    match unsafe {
        let mut buf = [MaybeUninit::<u8>::uninit(); EVENTFD_BYTES];
        let ptr: *mut libc::c_void = (&raw mut buf).cast();
        let junk = libc::iovec {
            iov_base: ptr,
            iov_len: EVENTFD_BYTES,
        };
        libc::preadv2(
            event_fd.as_raw_fd(),
            &raw const junk,
            1,
            -1,
            libc::RWF_NOWAIT,
        )
    } {
        -1 => {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EAGAIN) {
                warn!("Error reading from peer FD: {e}");
            }
        }
        e => assert!(e >= 0),
    }
}

impl EpollHelperHandler for VhostGuestEpollHandler {
    fn handle_event(
        &mut self,
        helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        if self.needs_reset {
            return Err(EpollHelperError::HandleEvent(
                "Needs reset, cannot handle events".into(),
            ));
        }
        self.process_event(*event, helper)
            .inspect_err(|_| self.needs_reset = true)
    }
}

#[derive(Copy, Clone)]
#[repr(packed, C)]
pub struct VirtioVhostGuestState {
    pub avail_features: u64,
    pub acked_features: u64,
    pub config: VirtioVhostGuestConfig,
}

const _: () = assert!(
    size_of::<VirtioVhostGuestState>()
        == size_of::<u64>() * 2 + size_of::<VirtioVhostGuestConfig>()
);

// SAFETY: VirtioVhostGuestState has no padding and all values are valid.
unsafe impl ByteValued for VirtioVhostGuestState {}

/// Virtio vhost-guest device
pub struct VhostGuest {
    common: VirtioCommon,
    id: String,
    /// Configuration space.
    config: Arc<Mutex<VirtioVhostGuestConfig>>,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    max_queues: u8,
    /// The frontend memory, in the shared memory BAR.
    mapping: Arc<Mutex<Mapping>>,
    #[expect(dead_code)]
    msix_fds: [Option<OwnedFd>; MSIX_ARRAY_SIZE],
    #[expect(dead_code)]
    statuses: [bool; MSIX_ARRAY_SIZE],
    ioeventfds: Arc<Mutex<IoEventFds>>,
    vm: Arc<dyn hypervisor::Vm + Send>,
    accept_evt: Arc<(EventFd, UnixListener)>,
    original_device_type_set: bool,
    eventfd_checker: &'static EventfdChecker,
}

impl VhostGuest {
    /// Create a new virtio-vhost-guest.
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        max_queues: u32,
        uuid: [u8; 16],
        device_type: u16,
        listener: OwnedFd,
        vm: Arc<dyn hypervisor::Vm>,
        access_platform_enabled: bool,
        bar_size: u64,
        slot_allocator: Arc<vm_allocator::MemorySlotAllocator>,
    ) -> io::Result<Self> {
        if max_queues > 255 {
            warn!("Cannot support {max_queues} queues, limit is 255");
            return Err(io::Error::other(format!(
                "Too many queues: {max_queues} > 255"
            )));
        }
        let eventfd_checker = EventfdChecker::global()?;
        let listener = socket_util::fd_to_unixlistener(listener)?;
        listener.set_nonblocking(true)?;
        let accept_evt = Arc::new((
            EventFd::new(libc::EFD_CLOEXEC | libc::EFD_NONBLOCK)?,
            listener,
        ));
        let queue_sizes = vec![QUEUE_SIZE; NUM_QUEUES];
        let num_fds = (max_queues * 2 + 1) as usize;
        let mut ioeventfds = Vec::with_capacity(num_fds);
        for _ in 0..num_fds {
            ioeventfds.push(None);
        }
        let ioeventfds = Arc::new(Mutex::new(IoEventFds {
            offset: 0,
            fds: ioeventfds,
        }));

        let (avail_features, acked_features, config, paused) = {
            let v = VirtioVhostGuestConfig {
                max_queues,
                max_message_size: 1024,
                max_migration_message_size: 0,
                max_chained_rx_descriptors: 1,
                max_chained_tx_descriptors: 1,
                uuid,
                device_type,
                status: 0,
            };
            let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;

            if access_platform_enabled {
                avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }

            (avail_features, 0, v, false)
        };
        let common = VirtioCommon {
            device_type: VirtioDeviceType::VhostGuest as u32,
            avail_features,
            acked_features,
            queue_sizes,
            min_queues: NUM_QUEUES as u16,
            ..VirtioCommon::new(paused)?
        };
        Ok(VhostGuest {
            common,
            id,
            config: Arc::new(Mutex::new(config)),
            seccomp_action,
            exit_evt,
            max_queues: max_queues as _,
            statuses: [false; MSIX_ARRAY_SIZE],
            msix_fds: [const { None }; MSIX_ARRAY_SIZE],
            mapping: Arc::new(Mutex::new(Mapping::new(
                slot_allocator,
                Arc::clone(&vm),
                GuestAddress(0),
                bar_size,
            ))),
            vm,
            ioeventfds,
            accept_evt,
            original_device_type_set: device_type != 0,
            eventfd_checker,
        })
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }

    fn set_device_type(config: &mut VirtioVhostGuestConfig, device_type: u16) {
        let old_device_type = config.device_type;
        if old_device_type == 0 {
            config.device_type = device_type;
        } else {
            warn!(
                "Guest tried to write device type of {device_type} but it's already {old_device_type}"
            );
            // TODO: set NEEDS_RESET
        }
    }

    /// The driver can only set BACKEND_UP.  The device owns the other bits.
    fn set_status(&self, config: &mut VirtioVhostGuestConfig, status: u16) {
        if status & VHOST_GUEST_BACKEND_STATUS_UP != 0 {
            config.status |= VHOST_GUEST_BACKEND_STATUS_UP;
            self.accept_evt
                .0
                .write(1)
                .expect("eventfd write never fails");
        }
    }
}

impl Drop for VhostGuest {
    fn drop(&mut self) {
        self.common.wait_for_epoll_threads();
    }
}

#[expect(dead_code)]
const MSIX_ARRAY_OFFSET: usize = 512;
const MSIX_ARRAY_SIZE: usize = 256;

impl VirtioDevice for VhostGuest {
    fn device_type(&self) -> u32 {
        self.common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }

    /// The vring call and vring err of each vhost-user queue, and the log.
    fn max_device_auxiliary_notifications(&self) -> u16 {
        2 * u16::from(self.max_queues) + 1
    }

    /// The vring kick of each vhost-user queue.
    fn max_driver_auxiliary_notifications(&self) -> u16 {
        u16::from(self.max_queues)
    }

    fn features(&self) -> u64 {
        self.common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.common.check_features()?;
        if self.common.feature_acked(VIRTIO_F_VERSION_1.into()) {
            Ok(())
        } else {
            Err(FeatureError::Version1NotAcknowledged)
        }
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.read_config_from_slice(self.config.lock().unwrap().as_slice(), offset, data);
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        let mut bad = false;
        // Held for the whole write, as a 32-bit write must be atomic.
        let mut config = self.config.lock().unwrap();
        let le16 = |data: &[u8]| u16::from_le_bytes(data.try_into().unwrap());
        if offset == offset_of!(VirtioVhostGuestConfig, device_type) as u64 {
            if data.len() == 4 {
                Self::set_device_type(&mut config, le16(&data[..2]));
                self.set_status(&mut config, le16(&data[2..]));
            } else if data.len() == 2 {
                Self::set_device_type(&mut config, le16(data));
            } else {
                bad = true;
            }
        } else if offset == offset_of!(VirtioVhostGuestConfig, status) as u64 && data.len() == 2 {
            self.set_status(&mut config, le16(data));
        } else {
            bad = true;
        }
        if bad {
            trace!(
                "driver bug: write of {} bytes to offset {offset}",
                data.len()
            );
        }
    }

    fn activate(
        &mut self,
        ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            restoring,
        }: crate::ActivationContext,
    ) -> ActivateResult {
        if restoring {
            warn!("Cannot restore vhost-guest device");
            return Err(ActivateError::BadActivate);
        }
        // A driver need not set FEATURES_OK.  The transport sets
        // DEVICE_NEEDS_RESET when activation fails.
        if let Err(e) = self.check_features() {
            warn!("Cannot activate vhost-guest device: {e}");
            return Err(ActivateError::BadActivate);
        }
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;
        let (_, front2back_requests, front2back_requests_event) = queues.remove(0);
        let (_, back2front_replies, back2front_replies_event) = queues.remove(0);
        let (_, front2back_replies, front2back_replies_event) = queues.remove(0);
        let (_, back2front_requests, back2front_requests_event) = queues.remove(0);
        let mut queue_pair = VirtioVhostGuestQueuePair::new(
            (front2back_requests, front2back_requests_event),
            (back2front_replies, back2front_replies_event),
            None,
            mem.clone(),
        );
        let mut backend_request_queue_pair = VirtioVhostGuestQueuePair::new(
            (front2back_replies, front2back_replies_event),
            (back2front_requests, back2front_requests_event),
            None,
            mem.clone(),
        );
        let max_message_size = self.config.lock().unwrap().max_message_size as usize;
        queue_pair.set_max_message_size(max_message_size);
        backend_request_queue_pair.set_max_message_size(max_message_size);
        let vm = InternalVM {
            vm: Arc::clone(&self.vm),
            interrupt_cb: Arc::clone(&interrupt_cb),
            backend_socket: None,
            epoll_fd: None,
            drv_aux_notification_eventfds: [const { None }; 256],
        };
        let mut handler = VhostGuestEpollHandler {
            kill_evt,
            pause_evt,
            frontend_requests: FrontendRequestQueuePair::new(
                queue_pair,
                Arc::clone(&self.mapping),
                Arc::clone(&self.ioeventfds),
                self.max_queues,
                vm,
                self.eventfd_checker,
            ),
            backend_requests: BackendRequestQueuePair::new(backend_request_queue_pair),
            needs_reset: false,
            access_platform: self.common.access_platform(),
            accept_evt: Arc::clone(&self.accept_evt),
            seen_listener: false,
            seen_backend_up: false,
            config: Arc::clone(&self.config),
        };

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioVhostGuest,
            &self.exit_evt,
            Arc::clone(&device_status),
            interrupt_cb,
            move |paused_common| handler.run(paused_common),
        )?;

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn shutdown(&mut self) {
        // Must unmap the memory from the guest now,
        // as it might be given to another device.
        self.reset();
    }

    fn reset(&mut self) {
        // Stop the worker, so that no further changes can happen.
        self.common.reset();
        if let Err(e) = self.mapping.lock().unwrap().clear() {
            error!("Cannot remove the frontend memory: {e}");
        }

        // The worker might not have gotten around to reading from
        // the eventfd.  vCPU threads may not call preadv2().
        if let Err(e) = self.accept_evt.0.read()
            && e.kind() != io::ErrorKind::WouldBlock
        {
            warn!("Error reading from the backend status eventfd: {e}");
        }

        {
            // Clear BACKEND_STATUS_UP and FRONTEND_STATUS_UP.
            let mut config = self.config.lock().unwrap();
            config.status &= !(VHOST_GUEST_BACKEND_STATUS_UP | VHOST_GUEST_FRONTEND_STATUS_UP);
            if !self.original_device_type_set {
                config.device_type = 0;
            }
        }

        {
            // Deregister all of the ioeventfds.
            let mut ioeventfds = self.ioeventfds.lock().unwrap();
            let offset = ioeventfds.offset;
            for (num, fd) in ioeventfds.fds.iter_mut().enumerate() {
                if let Some(fd) = fd.take()
                    && offset != 0
                    && let Err(e) = hypervisor::Vm::unregister_ioevent(
                        &*self.vm,
                        &fd,
                        &IoEventAddress::Mmio(device_auxiliary_notification_addr(
                            offset,
                            num.try_into().unwrap(),
                        )),
                    )
                {
                    error!("Cannot unregister ioeventfd {num}: {e}");
                }
            }
        }
    }

    fn reset_inactive(&mut self) {
        // The driver can write the configuration space before activation.
        self.reset();
    }

    fn set_config_address_base(&mut self, base: u64) {
        let mut ioeventfds = self.ioeventfds.lock().unwrap();

        if base == ioeventfds.offset {
            return;
        }

        for (num, fd) in ioeventfds.fds.iter().enumerate() {
            let Some(fd) = fd else { continue };
            let addr = |base| {
                IoEventAddress::Mmio(device_auxiliary_notification_addr(
                    base,
                    num.try_into().unwrap(),
                ))
            };
            // Nothing is registered while the BAR is unassigned.
            if ioeventfds.offset != 0
                && let Err(e) = self.vm.unregister_ioevent(fd, &addr(ioeventfds.offset))
            {
                error!("Cannot unregister ioeventfd {num}: {e}");
            }
            // Without the ioeventfd, write_bar() signals the eventfd.
            if base != 0
                && let Err(e) = self.vm.register_ioevent(fd, &addr(base), None)
            {
                error!("Cannot register ioeventfd {num}: {e}");
            }
        }

        ioeventfds.offset = base;
    }

    // REVIEW: was #[cfg(any())], because VirtioDevice did not declare it.
    fn device_auxiliary_notification(&self, index: u16) {
        // The frontend can leave the counter at its maximum, and then the
        // write fails with EAGAIN.  The frontend has a notification
        // pending anyway.
        if let Some(Some(fd)) = self.ioeventfds.lock().unwrap().fds.get(usize::from(index))
            && let Err(e) = fd.write(1)
            && e.kind() != ErrorKind::WouldBlock
        {
            warn!("Cannot signal eventfd {index}: {e}");
        }
    }

    fn set_access_platform(&mut self, access_platform: Arc<dyn AccessPlatform>) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }

    // REVIEW: was compiled out, so the device had no shared memory BAR to
    // map frontend memory into, and set_shm_regions() was gone.  Both are
    // back as they were before.
    fn get_shm_regions(&self) -> Option<VirtioSharedMemoryList> {
        let mapping = self.mapping.lock().unwrap();
        Some(VirtioSharedMemoryList {
            addr: mapping.base(),
            len: mapping.size(),
            region_list: vec![VirtioSharedMemory {
                offset: 0,
                len: mapping.size(),
            }],
            mapping: None,
        })
    }

    fn set_shm_regions(
        &mut self,
        shm_regions: VirtioSharedMemoryList,
    ) -> result::Result<(), crate::Error> {
        self.mapping
            .lock()
            .unwrap()
            .move_to(shm_regions.addr)
            .map_err(crate::Error::IoError)
    }

    fn is_removable(&self) -> bool {
        true
    }
}

impl Pausable for VhostGuest {
    fn pause(&mut self) -> result::Result<(), vm_migration::MigratableError> {
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), vm_migration::MigratableError> {
        self.common.resume()
    }
}

impl Snapshottable for VhostGuest {
    fn snapshot(&mut self) -> Result<vm_migration::Snapshot, vm_migration::MigratableError> {
        Err(vm_migration::MigratableError::Snapshot(
            "Cannot snapshot vhost-guest".into(),
        ))
    }
}

impl Transportable for VhostGuest {
    fn send(
        &self,
        _snapshot: &vm_migration::Snapshot,
        _destination_url: &str,
    ) -> Result<(), vm_migration::MigratableError> {
        Err(vm_migration::MigratableError::MigrateSend(
            "Cannot send vhost-guest".into(),
        ))
    }

    fn recv(
        &self,
        _source_url: &str,
    ) -> Result<vm_migration::Snapshot, vm_migration::MigratableError> {
        Err(vm_migration::MigratableError::MigrateReceive(
            "Cannot receive vhost-guest".into(),
        ))
    }
}

impl Migratable for VhostGuest {
    fn start_dirty_log(&mut self) -> Result<(), vm_migration::MigratableError> {
        Err(vm_migration::MigratableError::StartDirtyLog(
            "Cannot start vhost-guest dirty log".into(),
        ))
    }

    fn notify_started_migration(&mut self) -> Result<(), vm_migration::MigratableError> {
        Err(vm_migration::MigratableError::StartMigration(
            "Cannot migrate vhost-guest".into(),
        ))
    }

    fn dirty_log(&mut self) -> Result<MemoryRangeTable, vm_migration::MigratableError> {
        Err(vm_migration::MigratableError::DirtyLog(
            "Cannot get vhost-guest dirty log".into(),
        ))
    }
}
