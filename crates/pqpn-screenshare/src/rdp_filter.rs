//! Host-side `IronRDP` PDU policy & DLP enforcement filter.
//!
//! Uses Fedora's pure-protocol `IronRDP` crates (`ironrdp-core`, `ironrdp-pdu`,
//! `ironrdp-svc`, `ironrdp-cliprdr` — zero `aws-lc-rs` / `sspi`) to parse
//! complete RDP PDUs in both directions and enforce [`ScreenshareCaps`] on the
//! host side, independent of whether the viewer honors `E2eHandoff` hints:
//!
//! - **`view_only = true`**: drops all Client→Host Fast-Path input PDUs and
//!   Slow-Path `ShareDataPdu::Input` PDUs.
//! - **`clipboard`** (`disabled` / `to-host` / `from-host` / `bidirectional`):
//!   tracks the MCS `cliprdr` channel ID during GCC `ConnectInitial` /
//!   `ConnectResponse` and filters `ClipboardPdu` (`FormatList`,
//!   `FormatDataResponse`) by direction.
//! - **`file_transfer = false`**: drops all `rdpdr` drive-redirection traffic
//!   and drops `CLIPRDR` `FileContentsRequest` / `FileContentsResponse` PDUs
//!   even when text clipboard is enabled.
//! - **`audio = false`**: drops all `rdpsnd` channel PDUs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ironrdp_core::decode;
use ironrdp_pdu::mcs::{self, ConnectInitial, ConnectResponse};
use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu, ShareDataPdu};
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use ironrdp_pdu::x224::{X224, X224Data};
use ironrdp_pdu::{Action, find_size};
use pqpn_transport::{ClipboardPolicy, FileTransferPolicy, ScreenshareCaps};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result};

/// Maximum single RDP PDU buffered by [`pump_rdp_with_policy`] (4 MiB).
pub const MAX_RDP_PDU_BYTES: usize = 4 * 1024 * 1024;

/// Decision produced by [`RdpPolicyFilter`] for one complete RDP PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    /// Forward the PDU unmodified.
    Allow,
    /// Drop the PDU without closing the session.
    Drop {
        /// Short machine/log-readable policy reason.
        reason: &'static str,
    },
}

/// Counts of PDUs dropped by [`RdpPolicyFilter`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FilterStats {
    /// Dropped Fast-Path or Slow-Path input PDUs (`view_only = true`).
    pub dropped_input: u64,
    /// Dropped `cliprdr` PDUs (`clipboard` policy).
    pub dropped_clipboard: u64,
    /// Dropped `rdpdr` or clipboard file-transfer PDUs (`file_transfer = false`).
    pub dropped_file_transfer: u64,
    /// Dropped `rdpsnd` audio PDUs (`audio = false`).
    pub dropped_audio: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    ClientToHost,
    HostToClient,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum FragmentDecision {
    #[default]
    Idle,
    AllowContinuation,
    DropContinuation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockedDvcReason {
    Audio,
    Input,
    FileTransfer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliprdrMsgType {
    FormatList,
    FormatDataRequest,
    FormatDataResponse,
    TemporaryDirectory,
    FileContentsRequest,
    FileContentsResponse,
    Other,
}

impl CliprdrMsgType {
    const fn from_wire(raw: u16) -> Self {
        match raw {
            0x0002 => Self::FormatList,
            0x0004 => Self::FormatDataRequest,
            0x0005 => Self::FormatDataResponse,
            0x0006 => Self::TemporaryDirectory,
            0x0008 => Self::FileContentsRequest,
            0x0009 => Self::FileContentsResponse,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrdynvcCmd {
    Create,
    DataFirst,
    Data,
    Close,
    DataFirstCompressed,
    DataCompressed,
    Other,
}

impl DrdynvcCmd {
    const fn from_wire(raw: u8) -> Self {
        match raw {
            0x01 => Self::Create,
            0x02 => Self::DataFirst,
            0x03 => Self::Data,
            0x04 => Self::Close,
            0x06 => Self::DataFirstCompressed,
            0x07 => Self::DataCompressed,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BoundMcsChannels {
    io_channel: u16,
    cliprdr: Vec<u16>,
    rdpdr: Vec<u16>,
    rdpsnd: Vec<u16>,
    drdynvc: Vec<u16>,
}

/// Phase of GCC MCS channel binding (`ConnectInitial` -> `ConnectResponse` -> `Bound`).
///
/// Enforces that `ConnectResponse` can only bind channels after
/// `ConnectInitial` has been observed, preventing premature latching with empty
/// channel names.
#[derive(Debug, Default)]
enum McsBindingState {
    #[default]
    AwaitingConnectInitial,
    AwaitingConnectResponse {
        requested_channels: Vec<Option<String>>,
    },
    Bound(BoundMcsChannels),
}

/// Stateful, memory-safe `IronRDP` PDU filter enforcing [`ScreenshareCaps`].
#[derive(Debug)]
pub struct RdpPolicyFilter {
    caps: ScreenshareCaps,
    binding: McsBindingState,
    clip_c2h: FragmentDecision,
    clip_h2c: FragmentDecision,
    dvc_c2h: FragmentDecision,
    dvc_h2c: FragmentDecision,
    blocked_dvcs: HashMap<u32, BlockedDvcReason>,
    stats: FilterStats,
}

impl RdpPolicyFilter {
    /// Create a new filter enforcing `caps`.
    #[must_use]
    pub fn new(caps: ScreenshareCaps) -> Self {
        Self {
            caps,
            binding: McsBindingState::AwaitingConnectInitial,
            clip_c2h: FragmentDecision::Idle,
            clip_h2c: FragmentDecision::Idle,
            dvc_c2h: FragmentDecision::Idle,
            dvc_h2c: FragmentDecision::Idle,
            blocked_dvcs: HashMap::new(),
            stats: FilterStats::default(),
        }
    }

    /// Current drop statistics.
    #[must_use]
    pub const fn stats(&self) -> FilterStats {
        self.stats
    }

    /// MCS channel IDs learned from GCC `ConnectInitial` / `ConnectResponse`.
    #[must_use]
    pub fn learned_channels(&self) -> (Option<u16>, Option<u16>, Option<u16>, Option<u16>) {
        match &self.binding {
            McsBindingState::Bound(b) => (
                Some(b.io_channel),
                b.cliprdr.first().copied(),
                b.rdpdr.first().copied(),
                b.rdpsnd.first().copied(),
            ),
            McsBindingState::AwaitingConnectInitial
            | McsBindingState::AwaitingConnectResponse { .. } => (None, None, None, None),
        }
    }

    /// Learned `drdynvc` static virtual channel ID, if requested by the client.
    #[must_use]
    pub fn drdynvc_channel(&self) -> Option<u16> {
        match &self.binding {
            McsBindingState::Bound(b) => b.drdynvc.first().copied(),
            McsBindingState::AwaitingConnectInitial
            | McsBindingState::AwaitingConnectResponse { .. } => None,
        }
    }

    /// Inspect one complete Client→Host RDP PDU.
    pub fn filter_client_pdu(&mut self, pdu: &[u8]) -> FilterDecision {
        let Ok(Some(info)) = find_size(pdu) else {
            return FilterDecision::Allow;
        };
        if info.action == Action::FastPath {
            if self.caps.view_only {
                self.stats.dropped_input += 1;
                return FilterDecision::Drop {
                    reason: "fast-path input blocked by view_only",
                };
            }
            return FilterDecision::Allow;
        }

        if let Ok(X224(req)) = decode::<X224<mcs::SendDataRequest<'_>>>(pdu) {
            return self.filter_channel_data(
                req.channel_id,
                &req.user_data,
                Direction::ClientToHost,
            );
        }

        // Learn requested static virtual channel order from GCC ConnectInitial once.
        if matches!(self.binding, McsBindingState::AwaitingConnectInitial)
            && let Ok(X224(data)) = decode::<X224<X224Data<'_>>>(pdu)
            && let Ok(ci) = decode::<ConnectInitial>(&data.data)
        {
            let requested_channels = ci
                .channel_names()
                .map(|defs| {
                    defs.into_iter()
                        .map(|d| d.name.as_str().map(str::to_ascii_lowercase))
                        .collect()
                })
                .unwrap_or_default();
            self.binding = McsBindingState::AwaitingConnectResponse { requested_channels };
        }
        FilterDecision::Allow
    }

    /// Inspect one complete Host→Client RDP PDU.
    pub fn filter_server_pdu(&mut self, pdu: &[u8]) -> FilterDecision {
        let Ok(Some(info)) = find_size(pdu) else {
            return FilterDecision::Allow;
        };
        if info.action == Action::FastPath {
            return FilterDecision::Allow;
        }

        if let Ok(X224(ind)) = decode::<X224<mcs::SendDataIndication<'_>>>(pdu) {
            return self.filter_channel_data(
                ind.channel_id,
                &ind.user_data,
                Direction::HostToClient,
            );
        }

        // Bind assigned MCS channel IDs from GCC ConnectResponse strictly after ConnectInitial.
        if matches!(
            self.binding,
            McsBindingState::AwaitingConnectResponse { .. }
        ) && let Ok(X224(data)) = decode::<X224<X224Data<'_>>>(pdu)
            && let Ok(cr) = decode::<ConnectResponse>(&data.data)
        {
            let McsBindingState::AwaitingConnectResponse { requested_channels } =
                std::mem::take(&mut self.binding)
            else {
                unreachable!("matched AwaitingConnectResponse above");
            };
            let mut bound = BoundMcsChannels {
                io_channel: cr.global_channel_id(),
                cliprdr: Vec::new(),
                rdpdr: Vec::new(),
                rdpsnd: Vec::new(),
                drdynvc: Vec::new(),
            };
            for (name, id) in requested_channels.iter().zip(cr.channel_ids()) {
                match name.as_deref() {
                    Some("cliprdr") => bound.cliprdr.push(id),
                    Some("rdpdr") => bound.rdpdr.push(id),
                    Some("rdpsnd") => bound.rdpsnd.push(id),
                    Some("drdynvc") => bound.drdynvc.push(id),
                    _ => {}
                }
            }
            self.binding = McsBindingState::Bound(bound);
        }
        FilterDecision::Allow
    }

    fn filter_channel_data(
        &mut self,
        channel_id: u16,
        user_data: &[u8],
        dir: Direction,
    ) -> FilterDecision {
        let McsBindingState::Bound(bound) = &self.binding else {
            return FilterDecision::Drop {
                reason: "MCS channel data before GCC channel binding",
            };
        };

        let is_io = bound.io_channel == channel_id;
        let is_rdpdr = bound.rdpdr.contains(&channel_id);
        let is_rdpsnd = bound.rdpsnd.contains(&channel_id);
        let is_cliprdr = bound.cliprdr.contains(&channel_id);
        let is_drdynvc = bound.drdynvc.contains(&channel_id);

        if dir == Direction::ClientToHost
            && self.caps.view_only
            && is_io
            && let Ok(hdr) = decode::<ShareControlHeader>(user_data)
            && let ShareControlPdu::Data(data) = hdr.share_control_pdu
            && matches!(data.share_data_pdu, ShareDataPdu::Input(_))
        {
            self.stats.dropped_input += 1;
            return FilterDecision::Drop {
                reason: "slow-path input blocked by view_only",
            };
        }

        // MS-RDPDR drive redirection is never permitted in PQPN; file transfer
        // uses PQPN's scoped DVC protocol instead.
        if is_rdpdr {
            self.stats.dropped_file_transfer += 1;
            return FilterDecision::Drop {
                reason: "rdpdr drive redirection is disabled in PQPN",
            };
        }

        if is_rdpsnd && !self.caps.audio {
            self.stats.dropped_audio += 1;
            return FilterDecision::Drop {
                reason: "rdpsnd audio channel blocked by audio=false",
            };
        }

        if is_cliprdr {
            return self.filter_cliprdr(user_data, dir);
        }

        if is_drdynvc {
            return self.filter_drdynvc(user_data, dir);
        }

        FilterDecision::Allow
    }

    fn filter_cliprdr(&mut self, svc_payload: &[u8], dir: Direction) -> FilterDecision {
        if self.caps.clipboard == ClipboardPolicy::Disabled {
            self.stats.dropped_clipboard += 1;
            return FilterDecision::Drop {
                reason: "cliprdr blocked by clipboard=disabled",
            };
        }
        let mut cursor = ironrdp_core::ReadCursor::new(svc_payload);
        let Ok(hdr) = <ChannelPduHeader as ironrdp_core::Decode<'_>>::decode(&mut cursor) else {
            self.stats.dropped_clipboard += 1;
            return FilterDecision::Drop {
                reason: "malformed cliprdr SVC header",
            };
        };
        if hdr.flags.contains(ChannelControlFlags::PACKET_COMPRESSED) {
            self.stats.dropped_clipboard += 1;
            return FilterDecision::Drop {
                reason: "compressed cliprdr SVC payload blocked",
            };
        }
        let is_first = hdr.flags.contains(ChannelControlFlags::FLAG_FIRST);
        let is_last = hdr.flags.contains(ChannelControlFlags::FLAG_LAST);

        let decision = if is_first {
            let rem = cursor.remaining();
            let d = if rem.len() < 8 {
                self.stats.dropped_clipboard += 1;
                FilterDecision::Drop {
                    reason: "truncated cliprdr header",
                }
            } else {
                let msg_type = CliprdrMsgType::from_wire(u16::from_le_bytes([rem[0], rem[1]]));
                self.decide_cliprdr_msg_type(msg_type, dir)
            };
            let next_frag = if matches!(d, FilterDecision::Allow) {
                FragmentDecision::AllowContinuation
            } else {
                FragmentDecision::DropContinuation
            };
            match dir {
                Direction::ClientToHost => self.clip_c2h = next_frag,
                Direction::HostToClient => self.clip_h2c = next_frag,
            }
            d
        } else {
            let prev = match dir {
                Direction::ClientToHost => self.clip_c2h,
                Direction::HostToClient => self.clip_h2c,
            };
            if prev == FragmentDecision::AllowContinuation {
                FilterDecision::Allow
            } else {
                self.stats.dropped_clipboard += 1;
                FilterDecision::Drop {
                    reason: "cliprdr continuation chunk blocked",
                }
            }
        };
        if is_last {
            match dir {
                Direction::ClientToHost => self.clip_c2h = FragmentDecision::Idle,
                Direction::HostToClient => self.clip_h2c = FragmentDecision::Idle,
            }
        }
        decision
    }

    fn decide_cliprdr_msg_type(
        &mut self,
        msg_type: CliprdrMsgType,
        dir: Direction,
    ) -> FilterDecision {
        // PQPN routes file transfers exclusively over PQPN_FILE_TRANSFER DVC;
        // CLIPRDR file transfer PDUs are always blocked to preserve text-only
        // clipboard DLP and directional/size/SHA-256 invariants.
        if matches!(
            msg_type,
            CliprdrMsgType::TemporaryDirectory
                | CliprdrMsgType::FileContentsRequest
                | CliprdrMsgType::FileContentsResponse
        ) {
            self.stats.dropped_file_transfer += 1;
            return FilterDecision::Drop {
                reason: "clipboard file transfer PDUs are disabled in PQPN",
            };
        }
        let is_paste_payload = matches!(
            msg_type,
            CliprdrMsgType::FormatList | CliprdrMsgType::FormatDataResponse
        );
        let is_data_req = msg_type == CliprdrMsgType::FormatDataRequest;
        match (self.caps.clipboard, dir) {
            (ClipboardPolicy::FromHost, Direction::ClientToHost) if is_paste_payload => {
                self.stats.dropped_clipboard += 1;
                FilterDecision::Drop {
                    reason: "client-to-host clipboard blocked by clipboard=from-host",
                }
            }
            (ClipboardPolicy::FromHost, Direction::HostToClient) if is_data_req => {
                self.stats.dropped_clipboard += 1;
                FilterDecision::Drop {
                    reason: "host clipboard request blocked by clipboard=from-host",
                }
            }
            (ClipboardPolicy::ToHost, Direction::HostToClient) if is_paste_payload => {
                self.stats.dropped_clipboard += 1;
                FilterDecision::Drop {
                    reason: "host-to-client clipboard blocked by clipboard=to-host",
                }
            }
            (ClipboardPolicy::ToHost, Direction::ClientToHost) if is_data_req => {
                self.stats.dropped_clipboard += 1;
                FilterDecision::Drop {
                    reason: "viewer clipboard request blocked by clipboard=to-host",
                }
            }
            _ => FilterDecision::Allow,
        }
    }

    fn filter_drdynvc(&mut self, svc_payload: &[u8], dir: Direction) -> FilterDecision {
        if self.caps.audio
            && !self.caps.view_only
            && self.caps.file_transfer != FileTransferPolicy::Disabled
        {
            return FilterDecision::Allow;
        }
        let mut cursor = ironrdp_core::ReadCursor::new(svc_payload);
        let Ok(hdr) = <ChannelPduHeader as ironrdp_core::Decode<'_>>::decode(&mut cursor) else {
            return FilterDecision::Drop {
                reason: "malformed drdynvc SVC header",
            };
        };
        if hdr.flags.contains(ChannelControlFlags::PACKET_COMPRESSED) {
            return FilterDecision::Drop {
                reason: "compressed drdynvc SVC payload blocked",
            };
        }
        let is_first = hdr.flags.contains(ChannelControlFlags::FLAG_FIRST);
        let is_last = hdr.flags.contains(ChannelControlFlags::FLAG_LAST);
        let decision = if is_first {
            let d = self.inspect_drdynvc_first(cursor.remaining(), dir, is_last);
            let next_frag = if matches!(d, FilterDecision::Allow) {
                FragmentDecision::AllowContinuation
            } else {
                FragmentDecision::DropContinuation
            };
            match dir {
                Direction::ClientToHost => self.dvc_c2h = next_frag,
                Direction::HostToClient => self.dvc_h2c = next_frag,
            }
            d
        } else {
            let prev = match dir {
                Direction::ClientToHost => self.dvc_c2h,
                Direction::HostToClient => self.dvc_h2c,
            };
            if prev == FragmentDecision::AllowContinuation {
                FilterDecision::Allow
            } else {
                FilterDecision::Drop {
                    reason: "drdynvc continuation chunk blocked",
                }
            }
        };
        if is_last {
            match dir {
                Direction::ClientToHost => self.dvc_c2h = FragmentDecision::Idle,
                Direction::HostToClient => self.dvc_h2c = FragmentDecision::Idle,
            }
        }
        decision
    }

    fn inspect_drdynvc_first(
        &mut self,
        body: &[u8],
        dir: Direction,
        is_last: bool,
    ) -> FilterDecision {
        let Some(&first) = body.first() else {
            return FilterDecision::Drop {
                reason: "empty drdynvc PDU",
            };
        };
        let cmd = DrdynvcCmd::from_wire((first >> 4) & 0x0f);
        let cb_id = first & 0x03;
        if cmd == DrdynvcCmd::Other {
            return FilterDecision::Allow;
        }
        let Some((dvc_id, id_len)) = read_dvc_channel_id(&body[1..], cb_id) else {
            return FilterDecision::Drop {
                reason: "truncated drdynvc channel ID",
            };
        };
        if cmd == DrdynvcCmd::Create && dir == Direction::HostToClient {
            if !is_last {
                self.blocked_dvcs
                    .insert(dvc_id, BlockedDvcReason::FileTransfer);
                self.stats.dropped_file_transfer += 1;
                return FilterDecision::Drop {
                    reason: "fragmented drdynvc CreateRequest blocked fail-closed",
                };
            }
            let name_bytes = &body[1 + id_len..];
            let end = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let name = String::from_utf8_lossy(&name_bytes[..end]).to_ascii_uppercase();
            if !self.caps.audio && (name.contains("AUDIO_PLAYBACK") || name.contains("AUDIO_INPUT"))
            {
                self.blocked_dvcs.insert(dvc_id, BlockedDvcReason::Audio);
                self.stats.dropped_audio += 1;
                return FilterDecision::Drop {
                    reason: "drdynvc audio channel blocked by audio=false",
                };
            }
            if self.caps.view_only
                && (name.contains("DISPLAYCONTROL") || name.contains("RDS::INPUT"))
            {
                self.blocked_dvcs.insert(dvc_id, BlockedDvcReason::Input);
                self.stats.dropped_input += 1;
                return FilterDecision::Drop {
                    reason: "drdynvc control/input channel blocked by view_only",
                };
            }
            if self.caps.file_transfer == FileTransferPolicy::Disabled
                && name.contains("PQPN_FILE_TRANSFER")
            {
                self.blocked_dvcs
                    .insert(dvc_id, BlockedDvcReason::FileTransfer);
                self.stats.dropped_file_transfer += 1;
                return FilterDecision::Drop {
                    reason: "drdynvc file transfer channel blocked by file_transfer=disabled",
                };
            }
        }
        // Only the Host may close and recycle a blocked DVC ID; a client-sent
        // Close must never clear `blocked_dvcs` (prevents Close + CreateRsp bypass).
        let reason = if cmd == DrdynvcCmd::Close && dir == Direction::HostToClient {
            self.blocked_dvcs.remove(&dvc_id)
        } else {
            self.blocked_dvcs.get(&dvc_id).copied()
        };
        match reason {
            Some(BlockedDvcReason::Audio) => {
                self.stats.dropped_audio += 1;
                FilterDecision::Drop {
                    reason: "drdynvc audio traffic blocked by audio=false",
                }
            }
            Some(BlockedDvcReason::Input) => {
                self.stats.dropped_input += 1;
                FilterDecision::Drop {
                    reason: "drdynvc control/input traffic blocked by view_only",
                }
            }
            Some(BlockedDvcReason::FileTransfer) => {
                self.stats.dropped_file_transfer += 1;
                FilterDecision::Drop {
                    reason: "drdynvc file transfer traffic blocked by file_transfer=disabled",
                }
            }
            None => FilterDecision::Allow,
        }
    }
}

fn read_dvc_channel_id(slice: &[u8], cb_id: u8) -> Option<(u32, usize)> {
    match cb_id {
        0 => slice.first().map(|&b| (u32::from(b), 1)),
        1 if slice.len() >= 2 => Some((u32::from(u16::from_le_bytes([slice[0], slice[1]])), 2)),
        2 if slice.len() >= 4 => Some((
            u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
            4,
        )),
        _ => None,
    }
}

/// Whether `caps` restricts any RDP capability that [`RdpPolicyFilter`] enforces.
///
/// Always `true` because `rdpdr` drive redirection is unconditionally blocked.
#[must_use]
pub const fn needs_rdp_policy_filter(_caps: ScreenshareCaps) -> bool {
    true
}

/// Pump two plaintext RDP async streams through [`RdpPolicyFilter`] until
/// either side closes, returning the resulting [`FilterStats`].
///
/// # Errors
///
/// Returns [`Error::Protocol`] if a malformed frame exceeds [`MAX_RDP_PDU_BYTES`],
/// or [`Error::Io`] on underlying stream error.
pub async fn pump_rdp_with_policy<C, S>(
    client_io: C,
    server_io: S,
    caps: ScreenshareCaps,
) -> Result<FilterStats>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let filter = Arc::new(Mutex::new(RdpPolicyFilter::new(caps)));
    let (mut c_rd, mut c_wr) = tokio::io::split(client_io);
    let (mut s_rd, mut s_wr) = tokio::io::split(server_io);

    let f_c2s = Arc::clone(&filter);
    let c2s = async move {
        pump_one_direction(&mut c_rd, &mut s_wr, &f_c2s, Direction::ClientToHost).await
    };
    let f_s2c = Arc::clone(&filter);
    let s2c = async move {
        pump_one_direction(&mut s_rd, &mut c_wr, &f_s2c, Direction::HostToClient).await
    };

    tokio::try_join!(c2s, s2c)?;
    let stats = filter
        .lock()
        .map_or_else(|e| e.into_inner().stats(), |g| g.stats());
    Ok(stats)
}

async fn pump_one_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    filter: &Mutex<RdpPolicyFilter>,
    dir: Direction,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        loop {
            let size_info = match find_size(&buf) {
                Ok(Some(info)) => info,
                Ok(None) => break,
                Err(e) => {
                    return Err(Error::Protocol(format!(
                        "malformed RDP framing in policy filter: {e}"
                    )));
                }
            };
            if size_info.length == 0 || size_info.length > MAX_RDP_PDU_BYTES {
                return Err(Error::Protocol(format!(
                    "RDP PDU size {} exceeds limit",
                    size_info.length
                )));
            }
            if buf.len() < size_info.length {
                break;
            }
            let pdu: Vec<u8> = buf.drain(..size_info.length).collect();
            let decision = {
                let mut guard = filter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match dir {
                    Direction::ClientToHost => guard.filter_client_pdu(&pdu),
                    Direction::HostToClient => guard.filter_server_pdu(&pdu),
                }
            };
            match decision {
                FilterDecision::Allow => {
                    writer.write_all(&pdu).await?;
                }
                FilterDecision::Drop { reason } => {
                    tracing::debug!(?dir, reason, bytes = pdu.len(), "dropped RDP PDU by policy");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId, ClipboardPdu, FormatList};
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::gcc::{
        ChannelDef, ChannelName, ChannelOptions, ClientCoreData, ClientCoreOptionalData,
        ClientGccBlocks, ClientNetworkData, ClientSecurityData, ColorDepth, EncryptionLevel,
        EncryptionMethod, HighColorDepth, KeyboardType, RdpVersion, SecureAccessSequence,
        ServerCoreData, ServerGccBlocks, ServerNetworkData, ServerSecurityData,
        SupportedColorDepths,
    };
    use ironrdp_pdu::input::InputEventPdu;
    use ironrdp_pdu::rdp::headers::{
        BasicSecurityHeader, BasicSecurityHeaderFlags, CompressionFlags, ShareControlHeader,
        ShareControlPdu, ShareDataHeader, ShareDataPdu, StreamPriority,
    };
    use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
    use ironrdp_pdu::x224::{X224, X224Data};
    use ironrdp_pdu::{mcs, rdp};

    use super::*;

    fn encode_connect_initial(channels: &[&str]) -> Vec<u8> {
        let channel_defs = channels
            .iter()
            .map(|name| ChannelDef {
                name: ChannelName::from_utf8(name).expect("valid channel name"),
                options: ChannelOptions::empty(),
            })
            .collect();
        let blocks = ClientGccBlocks {
            core: ClientCoreData {
                version: RdpVersion::V5_PLUS,
                desktop_width: 1280,
                desktop_height: 720,
                color_depth: ColorDepth::Bpp8,
                sec_access_sequence: SecureAccessSequence::Del,
                keyboard_layout: 0x0409,
                client_build: 1,
                client_name: "pqpn-test".to_owned(),
                keyboard_type: KeyboardType::IbmEnhanced,
                keyboard_subtype: 0,
                keyboard_functional_keys_count: 12,
                ime_file_name: String::new(),
                optional_data: ClientCoreOptionalData {
                    post_beta2_color_depth: Some(ColorDepth::Bpp8),
                    client_product_id: Some(1),
                    serial_number: Some(0),
                    high_color_depth: Some(HighColorDepth::Bpp24),
                    supported_color_depths: Some(SupportedColorDepths::BPP24),
                    early_capability_flags: None,
                    dig_product_id: None,
                    connection_type: None,
                    server_selected_protocol: None,
                    desktop_physical_width: None,
                    desktop_physical_height: None,
                    desktop_orientation: None,
                    desktop_scale_factor: None,
                    device_scale_factor: None,
                },
            },
            security: ClientSecurityData {
                encryption_methods: EncryptionMethod::empty(),
                ext_encryption_methods: 0,
            },
            network: Some(ClientNetworkData {
                channels: channel_defs,
            }),
            cluster: None,
            monitor: None,
            message_channel: None,
            multi_transport_channel: None,
            monitor_extended: None,
        };
        let ci = ConnectInitial::with_gcc_blocks(blocks);
        let ci_bytes = encode_vec(&ci).expect("encode ConnectInitial");
        encode_vec(&X224(X224Data {
            data: Cow::Owned(ci_bytes),
        }))
        .expect("encode X224 ConnectInitial")
    }

    fn encode_connect_response(io_channel: u16, channel_ids: Vec<u16>) -> Vec<u8> {
        let blocks = ServerGccBlocks {
            core: ServerCoreData {
                version: RdpVersion::V5_PLUS,
                optional_data: ironrdp_pdu::gcc::ServerCoreOptionalData::default(),
            },
            network: ServerNetworkData {
                io_channel,
                channel_ids,
            },
            security: ServerSecurityData {
                encryption_method: EncryptionMethod::empty(),
                encryption_level: EncryptionLevel::None,
                server_random: None,
                server_cert: Vec::new(),
            },
            message_channel: None,
            multi_transport_channel: None,
        };
        let cr = ConnectResponse {
            conference_create_response: ironrdp_pdu::gcc::ConferenceCreateResponse {
                user_id: 1001,
                gcc_blocks: blocks,
            },
            called_connect_id: 0,
            domain_parameters: mcs::DomainParameters::target(),
        };
        let cr_bytes = encode_vec(&cr).expect("encode ConnectResponse");
        encode_vec(&X224(X224Data {
            data: Cow::Owned(cr_bytes),
        }))
        .expect("encode X224 ConnectResponse")
    }

    fn encode_send_data_req(channel_id: u16, payload: Vec<u8>) -> Vec<u8> {
        encode_vec(&X224(mcs::SendDataRequest {
            initiator_id: 1002,
            channel_id,
            user_data: Cow::Owned(payload),
        }))
        .expect("encode SendDataRequest")
    }

    fn encode_send_data_ind(channel_id: u16, payload: Vec<u8>) -> Vec<u8> {
        encode_vec(&X224(mcs::SendDataIndication {
            initiator_id: 1001,
            channel_id,
            user_data: Cow::Owned(payload),
        }))
        .expect("encode SendDataIndication")
    }

    fn encode_cliprdr_format_list() -> Vec<u8> {
        let pdu = ClipboardPdu::FormatList(
            FormatList::new_unicode(&[ClipboardFormat::new(ClipboardFormatId(13))], false)
                .expect("format list"),
        );
        let body = encode_vec(&pdu).expect("encode cliprdr");
        let hdr = ChannelPduHeader {
            length: u32::try_from(body.len()).expect("len"),
            flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
        };
        let mut out = encode_vec(&hdr).expect("encode vc hdr");
        out.extend_from_slice(&body);
        out
    }

    fn encode_cliprdr_file_request() -> Vec<u8> {
        let pdu = ClipboardPdu::FileContentsRequest(ironrdp_cliprdr::pdu::FileContentsRequest {
            stream_id: 1,
            index: 0,
            flags: ironrdp_cliprdr::pdu::FileContentsFlags::SIZE,
            position: 0,
            requested_size: 8,
            data_id: None,
        });
        let body = encode_vec(&pdu).expect("encode cliprdr file req");
        let hdr = ChannelPduHeader {
            length: u32::try_from(body.len()).expect("len"),
            flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
        };
        let mut out = encode_vec(&hdr).expect("encode vc hdr");
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn premature_connect_response_before_connect_initial_does_not_latch_empty_channels() {
        let mut filter = RdpPolicyFilter::new(ScreenshareCaps {
            clipboard: ClipboardPolicy::Disabled,
            ..ScreenshareCaps::default()
        });
        let cr = encode_connect_response(1003, vec![1004]);
        // Premature server ConnectResponse before ConnectInitial must NOT latch.
        assert_eq!(filter.filter_server_pdu(&cr), FilterDecision::Allow);
        assert_eq!(filter.learned_channels(), (None, None, None, None));

        // Once ConnectInitial arrives followed by ConnectResponse, cliprdr binds properly.
        let ci = encode_connect_initial(&["cliprdr"]);
        assert_eq!(filter.filter_client_pdu(&ci), FilterDecision::Allow);
        assert_eq!(filter.filter_server_pdu(&cr), FilterDecision::Allow);
        assert_eq!(
            filter.learned_channels(),
            (Some(1003), Some(1004), None, None)
        );
    }

    #[test]
    fn view_only_drops_fast_path_and_slow_path_input_but_allows_sync() {
        let mut filter = RdpPolicyFilter::new(ScreenshareCaps {
            view_only: true,
            clipboard: ClipboardPolicy::Bidirectional,
            audio: true,
            file_transfer: FileTransferPolicy::Bidirectional,
            ..ScreenshareCaps::default()
        });
        // Prime io_channel = 1003 via GCC handshake.
        assert_eq!(
            filter.filter_client_pdu(&encode_connect_initial(&["cliprdr"])),
            FilterDecision::Allow
        );
        assert_eq!(
            filter.filter_server_pdu(&encode_connect_response(1003, vec![1004])),
            FilterDecision::Allow
        );

        // Minimal valid Fast-Path input PDU (action=0x00, num_events=1, len=4, event=0x00, 0x00).
        let fast_path_input = [0x04u8, 0x04, 0x00, 0x00];
        assert!(matches!(
            filter.filter_client_pdu(&fast_path_input),
            FilterDecision::Drop { .. }
        ));

        // Slow-Path ShareDataPdu::Input on io_channel 1003 is also dropped.
        let slow_input = ShareControlHeader {
            share_id: 1,
            pdu_source: 1002,
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::Input(InputEventPdu(Vec::new())),
                stream_priority: StreamPriority::Medium,
                compression_flags: CompressionFlags::empty(),
                compression_type: rdp::client_info::CompressionType::K8,
            }),
        };
        let slow_bytes = encode_send_data_req(1003, encode_vec(&slow_input).expect("slow input"));
        assert!(matches!(
            filter.filter_client_pdu(&slow_bytes),
            FilterDecision::Drop { .. }
        ));

        // Non-input control PDU (Synchronize) on io_channel 1003 is allowed.
        let sync_pdu = ShareControlHeader {
            share_id: 1,
            pdu_source: 1002,
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::Synchronize(
                    rdp::finalization_messages::SynchronizePdu {
                        target_user_id: 1001,
                    },
                ),
                stream_priority: StreamPriority::Medium,
                compression_flags: CompressionFlags::empty(),
                compression_type: rdp::client_info::CompressionType::K8,
            }),
        };
        let _ = BasicSecurityHeader {
            flags: BasicSecurityHeaderFlags::empty(),
        };
        let sync_bytes = encode_send_data_req(1003, encode_vec(&sync_pdu).expect("sync"));
        assert_eq!(filter.filter_client_pdu(&sync_bytes), FilterDecision::Allow);
        assert_eq!(filter.stats().dropped_input, 2);
    }

    #[test]
    fn gcc_channel_tracking_enforces_directional_clipboard_audio_and_file_transfer() {
        let mut filter = RdpPolicyFilter::new(ScreenshareCaps {
            view_only: false,
            clipboard: ClipboardPolicy::ToHost,
            audio: false,
            file_transfer: FileTransferPolicy::Disabled,
            ..ScreenshareCaps::default()
        });
        let ci = encode_connect_initial(&["cliprdr", "rdpdr", "rdpsnd"]);
        let cr = encode_connect_response(1003, vec![1004, 1005, 1006]);
        assert_eq!(filter.filter_client_pdu(&ci), FilterDecision::Allow);
        assert_eq!(filter.filter_server_pdu(&cr), FilterDecision::Allow);
        assert_eq!(
            filter.learned_channels(),
            (Some(1003), Some(1004), Some(1005), Some(1006))
        );

        // ToHost allows client -> host FormatList, drops host -> client FormatList.
        let clip_c2s = encode_send_data_req(1004, encode_cliprdr_format_list());
        let clip_s2c = encode_send_data_ind(1004, encode_cliprdr_format_list());
        assert_eq!(filter.filter_client_pdu(&clip_c2s), FilterDecision::Allow);
        assert!(matches!(
            filter.filter_server_pdu(&clip_s2c),
            FilterDecision::Drop { .. }
        ));

        // Clipboard file transfer is dropped when file_transfer=false.
        let clip_file = encode_send_data_req(1004, encode_cliprdr_file_request());
        assert!(matches!(
            filter.filter_client_pdu(&clip_file),
            FilterDecision::Drop { .. }
        ));

        // rdpdr (1005) and rdpsnd (1006) are dropped in both directions.
        assert!(matches!(
            filter.filter_client_pdu(&encode_send_data_req(1005, vec![1, 2, 3, 4])),
            FilterDecision::Drop { .. }
        ));
        assert!(matches!(
            filter.filter_server_pdu(&encode_send_data_ind(1006, vec![5, 6, 7, 8])),
            FilterDecision::Drop { .. }
        ));
        assert_eq!(filter.stats().dropped_clipboard, 1);
        assert_eq!(filter.stats().dropped_file_transfer, 2);
        assert_eq!(filter.stats().dropped_audio, 1);
    }

    #[tokio::test]
    async fn async_stream_filter_pumps_and_drops_disallowed_pdus() {
        let (mut client_end, proxy_client) = tokio::io::duplex(65_536);
        let (proxy_server, mut server_end) = tokio::io::duplex(65_536);

        let caps = ScreenshareCaps {
            view_only: true,
            clipboard: ClipboardPolicy::Disabled,
            audio: false,
            file_transfer: FileTransferPolicy::Disabled,
            ..ScreenshareCaps::default()
        };
        let proxy = tokio::spawn(pump_rdp_with_policy(proxy_client, proxy_server, caps));

        // Client sends ConnectInitial + disallowed Fast-Path input.
        let ci = encode_connect_initial(&["cliprdr"]);
        let fast_input = [0x04u8, 0x04, 0x00, 0x00];
        client_end.write_all(&ci).await.expect("write ci");
        client_end
            .write_all(&fast_input)
            .await
            .expect("write fast input");
        client_end.shutdown().await.expect("shutdown client");

        // Server receives ONLY ConnectInitial (Fast-Path input was dropped!).
        let mut received = Vec::new();
        server_end.read_to_end(&mut received).await.expect("read");
        assert_eq!(received, ci);
        server_end.shutdown().await.expect("shutdown server");

        let stats = proxy.await.expect("join").expect("proxy ok");
        assert_eq!(stats.dropped_input, 1);
    }

    fn encode_svc_pdu(flags: ChannelControlFlags, body: &[u8]) -> Vec<u8> {
        let hdr = ChannelPduHeader {
            length: u32::try_from(body.len()).expect("len"),
            flags,
        };
        let mut out = encode_vec(&hdr).expect("vc hdr");
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn duplicate_rdpdr_prebinding_and_dvc_evasions_are_blocked_fail_closed() {
        let mut filter = RdpPolicyFilter::new(ScreenshareCaps {
            view_only: false,
            clipboard: ClipboardPolicy::Bidirectional,
            audio: true,
            file_transfer: FileTransferPolicy::Disabled,
            ..ScreenshareCaps::default()
        });

        // 1. Pre-binding MCS channel data is dropped fail-closed (H6).
        assert!(matches!(
            filter.filter_client_pdu(&encode_send_data_req(1004, vec![1, 2, 3, 4])),
            FilterDecision::Drop { .. }
        ));

        // 2. Duplicate rdpdr channels are BOTH blocked (H6).
        let ci = encode_connect_initial(&["rdpdr", "rdpdr", "drdynvc", "cliprdr"]);
        let cr = encode_connect_response(1003, vec![1004, 1005, 1006, 1007]);
        assert_eq!(filter.filter_client_pdu(&ci), FilterDecision::Allow);
        assert_eq!(filter.filter_server_pdu(&cr), FilterDecision::Allow);
        assert!(matches!(
            filter.filter_client_pdu(&encode_send_data_req(1004, vec![9, 9])),
            FilterDecision::Drop { .. }
        ));
        assert!(matches!(
            filter.filter_client_pdu(&encode_send_data_req(1005, vec![9, 9])),
            FilterDecision::Drop { .. }
        ));

        // 3. Host creates blocked PQPN_FILE_TRANSFER DVC (id=42); client Close spoof must NOT unblock it (H5).
        let mut create_req = vec![0x10u8, 42]; // cmd=1 (Create), cb_id=0 (u8), id=42
        create_req.extend_from_slice(b"PQPN_FILE_TRANSFER\0");
        let create_pdu = encode_send_data_ind(
            1006,
            encode_svc_pdu(
                ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
                &create_req,
            ),
        );
        assert!(matches!(
            filter.filter_server_pdu(&create_pdu),
            FilterDecision::Drop { .. }
        ));

        // Client sends forged DYNVC_CLOSE(42) -> dropped AND must not clear blocked_dvcs!
        let client_close = encode_send_data_req(
            1006,
            encode_svc_pdu(
                ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
                &[0x40, 42],
            ),
        );
        assert!(matches!(
            filter.filter_client_pdu(&client_close),
            FilterDecision::Drop { .. }
        ));
        // Subsequent client CreateRsp / Data / CompressedData (0x06) on id=42 stays blocked!
        let client_data_compressed = encode_send_data_req(
            1006,
            encode_svc_pdu(
                ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
                &[0x60, 42, 0xaa, 0xbb],
            ),
        );
        assert!(matches!(
            filter.filter_client_pdu(&client_data_compressed),
            FilterDecision::Drop { .. }
        ));

        // 4. Fragmented DYNVC_CREATE_REQ (!FLAG_LAST) is dropped fail-closed (H5).
        let frag_create = encode_send_data_ind(
            1006,
            encode_svc_pdu(ChannelControlFlags::FLAG_FIRST, &[0x10, 99, b'P', b'Q']),
        );
        assert!(matches!(
            filter.filter_server_pdu(&frag_create),
            FilterDecision::Drop { .. }
        ));

        // 5. SVC PACKET_COMPRESSED on cliprdr/drdynvc is dropped fail-closed (H5).
        let compressed_svc = encode_send_data_req(
            1006,
            encode_svc_pdu(
                ChannelControlFlags::FLAG_FIRST
                    | ChannelControlFlags::FLAG_LAST
                    | ChannelControlFlags::PACKET_COMPRESSED,
                &[0x50, 0x00, 0x02, 0x00],
            ),
        );
        assert!(matches!(
            filter.filter_client_pdu(&compressed_svc),
            FilterDecision::Drop { .. }
        ));

        // 6. CLIPRDR file transfer is dropped unconditionally even when file_transfer = ToHost (H7).
        let mut filter_to_host = RdpPolicyFilter::new(ScreenshareCaps {
            view_only: false,
            clipboard: ClipboardPolicy::Bidirectional,
            audio: true,
            file_transfer: FileTransferPolicy::ToHost,
            ..ScreenshareCaps::default()
        });
        assert_eq!(
            filter_to_host.filter_client_pdu(&encode_connect_initial(&["cliprdr"])),
            FilterDecision::Allow
        );
        assert_eq!(
            filter_to_host.filter_server_pdu(&encode_connect_response(1003, vec![1004])),
            FilterDecision::Allow
        );
        assert!(matches!(
            filter_to_host
                .filter_client_pdu(&encode_send_data_req(1004, encode_cliprdr_file_request())),
            FilterDecision::Drop { .. }
        ));
    }
}
