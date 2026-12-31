//! Address discovery (draft-ietf-quic-address-discovery-01): telling the peer
//! the address we see it at, and learning ours.

use super::*;
use core::net::{IpAddr, SocketAddr};

/// Smaller than a `SocketAddr`, whose other fields are always 0 here.
type Address = (IpAddr, u16);

/// What the endpoints told each other about the addresses of a network path.
#[derive(Clone, Copy)]
struct PathAddresses {
    path: PathId,
    /// Where the peer's packets on this path come from.
    remote: Option<Address>,
    /// Delivery of the OBSERVED_ADDRESS with `remote`.
    report: Delivery,
    /// Sequence number and address of the peer's latest report.
    observed: Option<(u64, Address)>,
    event: bool,
}

/// There is a row for the active and one for the candidate network path of
/// each multipath slot, so every path in use finds room.
pub(super) struct Observer<const M: usize> {
    /// We provide reports, and the peer asked for them.
    pub(super) send: bool,
    /// Our reports are numbered across all paths. The first is 1: the draft
    /// does not say, and a peer might start out with 0 as the last one seen.
    next_seq: u64,
    /// Source address of the datagram being processed, if the caller gave it.
    pub(super) rx_remote: Option<SocketAddr>,
    first: [Option<PathAddresses>; 2],
    more: [[Option<PathAddresses>; 2]; M],
}

impl<const M: usize> Observer<M> {
    pub(super) const NEW: Self = Self {
        send: false,
        next_seq: 1,
        rx_remote: None,
        first: [None; 2],
        more: [[None; 2]; M],
    };

    fn rows(&self) -> impl Iterator<Item = &PathAddresses> {
        self.first
            .iter()
            .chain(self.more.iter().flatten())
            .flatten()
    }

    fn slots_mut(&mut self) -> impl Iterator<Item = &mut Option<PathAddresses>> {
        self.first.iter_mut().chain(self.more.iter_mut().flatten())
    }

    fn row_mut(&mut self, i: usize) -> Option<&mut PathAddresses> {
        self.slots_mut().nth(i)?.as_mut()
    }
}

impl<
    'a,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Connection<'a, S, B, P, D, M, H>
{
    /// Our own address on a network path as the peer last reported it; see
    /// [`Event::ObservedAddress`].
    pub fn observed_address(&self, path: PathId) -> Option<SocketAddr> {
        let row = self.observe.rows().find(|r| r.path == path)?;
        row.observed.map(|(_, address)| address.into())
    }

    /// The row of `path`. If it has none, take a free one or that of a path no
    /// longer in use.
    fn claim_row(&mut self, path: PathId) -> Option<usize> {
        if let Some(i) = self
            .observe
            .slots_mut()
            .position(|r| r.is_some_and(|r| r.path == path))
        {
            return Some(i);
        }
        let free = (0..2 * (M + 1)).find(|&i| {
            let path = self.observe.row_mut(i).map(|r| r.path);
            path.is_none_or(|p| !self.is_transport_path(p))
        })?;
        *self.observe.slots_mut().nth(free)? = Some(PathAddresses {
            path,
            remote: None,
            report: Delivery::Acked,
            observed: None,
            event: false,
        });
        self.forget_reports(free);
        Some(free)
    }

    /// What becomes of packets that carried a report from this row no longer
    /// matters.
    fn forget_reports(&mut self, row: usize) {
        for p in self.recovery.sent.iter_mut() {
            if p.observed_row as usize == row {
                p.ctrl &= !ctrl::OBSERVED_ADDRESS;
            }
        }
    }

    /// A new authenticated packet came from `rx_remote`. `newest` means that
    /// none sent later has arrived, so that a reordered packet cannot bring
    /// back an address from before a NAT rebinding.
    pub(super) fn note_remote(&mut self, newest: bool) {
        let Some(remote) = self.observe.rx_remote.map(|a| (a.ip(), a.port())) else {
            return;
        };
        let Some(i) = self.claim_row(self.path.rx_path) else {
            return;
        };
        if let Some(row) = self.observe.row_mut(i)
            && (row.remote.is_none() || newest && row.remote != Some(remote))
        {
            row.remote = Some(remote);
            row.report = Delivery::Pending;
            self.forget_reports(i);
        }
    }

    pub(super) fn on_observed_address(
        &mut self,
        seq: u64,
        address: SocketAddr,
    ) -> Result<(), TransportError> {
        if !self.cfg().address_discovery.receives() {
            return Err(TransportError::proto("unrequested OBSERVED_ADDRESS"));
        }
        if let Some(i) = self.claim_row(self.path.rx_path)
            && let Some(row) = self.observe.row_mut(i)
            && row.observed.is_none_or(|(last, _)| seq > last)
        {
            let address = (address.ip(), address.port());
            row.event |= row.observed.is_none_or(|(_, old)| old != address);
            row.observed = Some((seq, address));
        }
        Ok(())
    }

    /// Whether an OBSERVED_ADDRESS is waiting for a packet on `path`.
    pub(super) fn report_pending(&self, path: PathId) -> bool {
        self.observe.send
            && self
                .observe
                .rows()
                .any(|r| r.path == path && r.report == Delivery::Pending)
    }

    /// Write the report for `path`, for the caller to record as sent. One
    /// that has to be repeated gets a new sequence number.
    pub(super) fn write_report(&mut self, w: &mut Writer, path: PathId) -> Option<usize> {
        if !self.report_pending(path) || w.remaining() < frame::OBSERVED_ADDRESS_LEN {
            return None;
        }
        let i = self.claim_row(path)?;
        let remote = self.observe.row_mut(i)?.remote?;
        frame::write_observed_address(w, self.observe.next_seq, remote.into()).ok()?;
        self.observe.next_seq += 1;
        Some(i)
    }

    /// Track a report written into an ordinary packet. It is repeated until
    /// acknowledged, but only on the same path. Those in path probes are not
    /// tracked: another follows once the path is in use.
    pub(super) fn track_report(&mut self, i: usize, rec: &mut SentPacket) {
        if let Some(row) = self.observe.row_mut(i) {
            row.report = Delivery::Sent;
            rec.ctrl |= ctrl::OBSERVED_ADDRESS;
            rec.observed_row = i as u8;
        }
    }

    pub(super) fn settle_report(&mut self, p: &SentPacket, acked: bool) {
        if p.ctrl & ctrl::OBSERVED_ADDRESS != 0
            && let Some(row) = self.observe.row_mut(p.observed_row as usize)
        {
            if acked {
                row.report = Delivery::Acked;
            } else if row.report == Delivery::Sent {
                row.report = Delivery::Pending;
            }
        }
    }

    pub(super) fn take_observed_event(&mut self) -> Option<Event> {
        self.observe.slots_mut().flatten().find_map(|r| {
            let (_, address) = r.observed?;
            core::mem::take(&mut r.event).then_some(Event::ObservedAddress {
                path: r.path,
                address: address.into(),
            })
        })
    }

    pub(super) fn has_observed_event(&self) -> bool {
        self.observe.rows().any(|r| r.event)
    }
}
