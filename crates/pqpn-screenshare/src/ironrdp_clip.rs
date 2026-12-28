//! Pure-Rust `MS-RDPECLIP` (`cliprdr`) UTF-8 text clipboard channel with
//! directional DLP enforcement (`to-host` / `from-host` / `bidirectional`)
//! and strict `file_transfer = false` isolation.
//!
//! [`ClipboardChannel`] can only be constructed with an [`ActiveClipboardPolicy`]
//! (never `ClipboardPolicy::Disabled`), making disabled-channel leakage
//! unrepresentable at compile time.

use ironrdp_cliprdr::pdu::{
    Capabilities, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
    ClipboardPdu, ClipboardProtocolVersion, FormatDataRequest, FormatDataResponse, FormatList,
    FormatListResponse,
};
use ironrdp_core::decode;
use ironrdp_svc::SvcMessage;
use pqpn_transport::ClipboardPolicy;

use crate::error::{Error, Result};
use crate::ironrdp_audio::SvcDefragmenter;

/// Maximum UTF-8 clipboard text size accepted or sent over `cliprdr` (256 KiB).
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 256 * 1024;

/// Non-disabled directional clipboard policy.
///
/// Converting from [`ClipboardPolicy`] returns `None` for
/// [`ClipboardPolicy::Disabled`], so callers never construct a
/// [`ClipboardChannel`] when clipboard synchronization is disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveClipboardPolicy {
    /// Viewer may paste into the remote host, but host cannot copy to viewer.
    ToHost,
    /// Host may copy to viewer, but viewer cannot paste into the remote host.
    FromHost,
    /// Full bidirectional UTF-8 text clipboard synchronization.
    Bidirectional,
}

impl ActiveClipboardPolicy {
    /// Convert a [`ClipboardPolicy`] into an active policy (`None` if disabled).
    #[must_use]
    pub const fn try_from_policy(policy: ClipboardPolicy) -> Option<Self> {
        match policy {
            ClipboardPolicy::Disabled => None,
            ClipboardPolicy::ToHost => Some(Self::ToHost),
            ClipboardPolicy::FromHost => Some(Self::FromHost),
            ClipboardPolicy::Bidirectional => Some(Self::Bidirectional),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClipRole {
    Server,
    Client,
}

#[derive(Debug)]
enum ClipHandshakeState {
    AwaitingMonitorReady { queued_text: Option<String> },
    Ready { local_text: Option<String> },
}

/// Stateful `CLIPRDR` UTF-8 text channel shared by `IronRDP` host and viewer.
pub struct ClipboardChannel {
    channel_id: u16,
    role: ClipRole,
    policy: ActiveClipboardPolicy,
    use_long_format: bool,
    state: ClipHandshakeState,
    defrag: SvcDefragmenter,
}

impl ClipboardChannel {
    /// Create a server-side `cliprdr` channel along with its mandatory initial
    /// `Capabilities` + `MonitorReady` handshake messages.
    #[must_use]
    pub fn server(channel_id: u16, policy: ActiveClipboardPolicy) -> (Self, Vec<SvcMessage>) {
        let caps = Capabilities::new(
            ClipboardProtocolVersion::V2,
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
        );
        let start_msgs = vec![
            SvcMessage::from(ClipboardPdu::Capabilities(caps)),
            SvcMessage::from(ClipboardPdu::MonitorReady),
        ];
        let ch = Self {
            channel_id,
            role: ClipRole::Server,
            policy,
            use_long_format: true,
            state: ClipHandshakeState::Ready { local_text: None },
            defrag: SvcDefragmenter::default(),
        };
        (ch, start_msgs)
    }

    /// Create a client-side `cliprdr` channel awaiting server `MonitorReady`.
    #[must_use]
    pub fn client(channel_id: u16, policy: ActiveClipboardPolicy) -> Self {
        Self {
            channel_id,
            role: ClipRole::Client,
            policy,
            use_long_format: true,
            state: ClipHandshakeState::AwaitingMonitorReady { queued_text: None },
            defrag: SvcDefragmenter::default(),
        }
    }

    /// Assigned MCS static virtual channel ID.
    #[must_use]
    pub const fn channel_id(&self) -> u16 {
        self.channel_id
    }

    /// Whether this side is permitted by [`ActiveClipboardPolicy`] to send
    /// local clipboard text to the remote peer.
    #[must_use]
    pub const fn can_send(&self) -> bool {
        match self.role {
            ClipRole::Server => matches!(
                self.policy,
                ActiveClipboardPolicy::FromHost | ActiveClipboardPolicy::Bidirectional
            ),
            ClipRole::Client => matches!(
                self.policy,
                ActiveClipboardPolicy::ToHost | ActiveClipboardPolicy::Bidirectional
            ),
        }
    }

    /// Whether this side is permitted by [`ActiveClipboardPolicy`] to accept
    /// remote clipboard text from the peer.
    #[must_use]
    pub const fn can_receive(&self) -> bool {
        match self.role {
            ClipRole::Server => matches!(
                self.policy,
                ActiveClipboardPolicy::ToHost | ActiveClipboardPolicy::Bidirectional
            ),
            ClipRole::Client => matches!(
                self.policy,
                ActiveClipboardPolicy::FromHost | ActiveClipboardPolicy::Bidirectional
            ),
        }
    }

    /// Announce new local UTF-8 clipboard text to the remote peer if allowed
    /// by [`ActiveClipboardPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if `FormatList` encoding fails.
    pub fn announce_local_text(&mut self, text: String) -> Result<Vec<SvcMessage>> {
        if !self.can_send() || text.is_empty() || text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return Ok(Vec::new());
        }
        match &mut self.state {
            ClipHandshakeState::AwaitingMonitorReady { queued_text } => {
                *queued_text = Some(text);
                Ok(Vec::new())
            }
            ClipHandshakeState::Ready { local_text } => {
                *local_text = Some(text);
                self.encode_unicode_format_list()
            }
        }
    }

    fn encode_unicode_format_list(&self) -> Result<Vec<SvcMessage>> {
        let formats = [ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
        let list = FormatList::new_unicode(&formats, self.use_long_format)
            .map_err(|e| Error::Protocol(format!("encode CLIPRDR FormatList: {e}")))?;
        Ok(vec![SvcMessage::from(ClipboardPdu::FormatList(list))])
    }

    /// Process one incoming MCS `cliprdr` chunk, returning `(outbound_replies,
    /// received_utf8_text)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] on malformed SVC framing or encoding failure.
    pub fn process_chunk(&mut self, chunk: &[u8]) -> Result<(Vec<SvcMessage>, Option<String>)> {
        let Some(complete) = self.defrag.push(chunk)? else {
            return Ok((Vec::new(), None));
        };
        let Ok(pdu) = decode::<ClipboardPdu<'_>>(&complete) else {
            return Ok((Vec::new(), None));
        };
        let mut replies = Vec::new();
        let mut received = None;
        match pdu {
            ClipboardPdu::Capabilities(caps) => {
                self.use_long_format = caps
                    .flags()
                    .contains(ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES);
            }
            ClipboardPdu::MonitorReady if self.role == ClipRole::Client => {
                let queued = match &mut self.state {
                    ClipHandshakeState::AwaitingMonitorReady { queued_text } => queued_text.take(),
                    ClipHandshakeState::Ready { local_text } => local_text.clone(),
                };
                let should_announce = queued.is_some() && self.can_send();
                self.state = ClipHandshakeState::Ready { local_text: queued };
                let caps = Capabilities::new(
                    ClipboardProtocolVersion::V2,
                    ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES,
                );
                replies.push(SvcMessage::from(ClipboardPdu::Capabilities(caps)));
                if should_announce {
                    replies.extend(self.encode_unicode_format_list()?);
                }
            }
            ClipboardPdu::FormatList(list) => {
                replies.push(SvcMessage::from(ClipboardPdu::FormatListResponse(
                    FormatListResponse::Ok,
                )));
                if self.can_receive() {
                    let has_unicode = list
                        .get_formats(self.use_long_format)
                        .or_else(|_| list.get_formats(!self.use_long_format))
                        .is_ok_and(|fmts| {
                            fmts.iter()
                                .any(|f| f.id() == ClipboardFormatId::CF_UNICODETEXT)
                        });
                    if has_unicode {
                        replies.push(SvcMessage::from(ClipboardPdu::FormatDataRequest(
                            FormatDataRequest {
                                format: ClipboardFormatId::CF_UNICODETEXT,
                            },
                        )));
                    }
                }
            }
            ClipboardPdu::FormatDataRequest(req) => {
                if self.can_send()
                    && req.format == ClipboardFormatId::CF_UNICODETEXT
                    && let ClipHandshakeState::Ready {
                        local_text: Some(text),
                    } = &self.state
                {
                    replies.push(SvcMessage::from(ClipboardPdu::FormatDataResponse(
                        FormatDataResponse::new_unicode_string(text),
                    )));
                } else {
                    replies.push(SvcMessage::from(ClipboardPdu::FormatDataResponse(
                        FormatDataResponse::new_error(),
                    )));
                }
            }
            ClipboardPdu::FormatDataResponse(resp) => {
                if self.can_receive() && !resp.is_error() {
                    let decoded = resp
                        .to_unicode_string()
                        .or_else(|_| resp.to_string())
                        .ok()
                        .map(|s| s.replace("\r\n", "\n"));
                    if let Some(text) = decoded
                        && !text.is_empty()
                        && text.len() <= MAX_CLIPBOARD_TEXT_BYTES
                    {
                        received = Some(text);
                    }
                }
            }
            // Drop file-transfer PDUs and ignore acknowledgements/locks.
            ClipboardPdu::FileContentsRequest(_)
            | ClipboardPdu::FileContentsResponse(_)
            | ClipboardPdu::FormatListResponse(_)
            | ClipboardPdu::TemporaryDirectory(_)
            | ClipboardPdu::LockData(_)
            | ClipboardPdu::UnlockData(_)
            | ClipboardPdu::MonitorReady => {}
        }
        Ok((replies, received))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ironrdp_audio::{SvcSender, send_svc_messages};

    async fn encode_chunks(msgs: Vec<SvcMessage>, sender: SvcSender) -> Vec<Vec<u8>> {
        use ironrdp_core::decode;
        use ironrdp_pdu::mcs::{SendDataIndication, SendDataRequest};
        use ironrdp_pdu::x224::X224;

        let mut wire = Vec::new();
        send_svc_messages(&mut wire, sender, 1007, msgs)
            .await
            .expect("encode svc");
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < wire.len() {
            let info = ironrdp_pdu::find_size(&wire[off..])
                .expect("find_size")
                .expect("complete pdu");
            let pdu = &wire[off..off + info.length];
            off += info.length;
            match sender {
                SvcSender::Server { .. } => {
                    let X224(ind) = decode::<X224<SendDataIndication<'_>>>(pdu).expect("ind");
                    out.push(ind.user_data.into_owned());
                }
                SvcSender::Client { .. } => {
                    let X224(req) = decode::<X224<SendDataRequest<'_>>>(pdu).expect("req");
                    out.push(req.user_data.into_owned());
                }
            }
        }
        out
    }

    async fn pump_clip(
        host: &mut ClipboardChannel,
        viewer: &mut ClipboardChannel,
        mut from_host: Vec<SvcMessage>,
        mut from_viewer: Vec<SvcMessage>,
    ) -> (Option<String>, Option<String>) {
        let mut host_got = None;
        let mut viewer_got = None;
        for _ in 0..8 {
            if from_host.is_empty() && from_viewer.is_empty() {
                break;
            }
            let h_chunks = encode_chunks(
                std::mem::take(&mut from_host),
                SvcSender::Server { io_channel: 1003 },
            )
            .await;
            for ch in h_chunks {
                let (rep, txt) = viewer.process_chunk(&ch).expect("viewer proc");
                if txt.is_some() {
                    viewer_got = txt;
                }
                from_viewer.extend(rep);
            }
            let v_chunks = encode_chunks(
                std::mem::take(&mut from_viewer),
                SvcSender::Client { user_id: 1004 },
            )
            .await;
            for ch in v_chunks {
                let (rep, txt) = host.process_chunk(&ch).expect("host proc");
                if txt.is_some() {
                    host_got = txt;
                }
                from_host.extend(rep);
            }
        }
        (host_got, viewer_got)
    }

    #[tokio::test]
    async fn clipboard_enforces_directional_dlp_policies() {
        assert_eq!(
            ActiveClipboardPolicy::try_from_policy(ClipboardPolicy::Disabled),
            None
        );

        // Bidirectional: both directions succeed.
        let (mut host, start) =
            ClipboardChannel::server(1007, ActiveClipboardPolicy::Bidirectional);
        let mut viewer = ClipboardChannel::client(1007, ActiveClipboardPolicy::Bidirectional);
        pump_clip(&mut host, &mut viewer, start, Vec::new()).await;

        let h2v = host
            .announce_local_text("hello from host".to_owned())
            .expect("h2v");
        let (_, v_got) = pump_clip(&mut host, &mut viewer, h2v, Vec::new()).await;
        assert_eq!(v_got.as_deref(), Some("hello from host"));

        let v2h = viewer
            .announce_local_text("hello from viewer".to_owned())
            .expect("v2h");
        let (h_got, _) = pump_clip(&mut host, &mut viewer, Vec::new(), v2h).await;
        assert_eq!(h_got.as_deref(), Some("hello from viewer"));

        // ToHost: viewer -> host allowed, host -> viewer blocked.
        let (mut host, start) = ClipboardChannel::server(1007, ActiveClipboardPolicy::ToHost);
        let mut viewer = ClipboardChannel::client(1007, ActiveClipboardPolicy::ToHost);
        pump_clip(&mut host, &mut viewer, start, Vec::new()).await;
        assert!(
            host.announce_local_text("blocked".to_owned())
                .expect("ann")
                .is_empty()
        );
        let v2h = viewer
            .announce_local_text("allowed to host".to_owned())
            .expect("v2h");
        let (h_got, _) = pump_clip(&mut host, &mut viewer, Vec::new(), v2h).await;
        assert_eq!(h_got.as_deref(), Some("allowed to host"));

        // FromHost: host -> viewer allowed, viewer -> host blocked.
        let (mut host, start) = ClipboardChannel::server(1007, ActiveClipboardPolicy::FromHost);
        let mut viewer = ClipboardChannel::client(1007, ActiveClipboardPolicy::FromHost);
        pump_clip(&mut host, &mut viewer, start, Vec::new()).await;
        assert!(
            viewer
                .announce_local_text("blocked".to_owned())
                .expect("ann")
                .is_empty()
        );
        let h2v = host
            .announce_local_text("allowed from host".to_owned())
            .expect("h2v");
        let (_, v_got) = pump_clip(&mut host, &mut viewer, h2v, Vec::new()).await;
        assert_eq!(v_got.as_deref(), Some("allowed from host"));
    }
}
