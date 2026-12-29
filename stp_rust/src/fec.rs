pub mod fec {
    //! Safe wrapper over the in-crate Rust Wirehair fountain code. Equations and repair symbols match the previously
    //! vendored classic C++ codec.
    //!
    //! A message of `len` bytes is split into K = ceil(len / block_bytes) source blocks. The encoder can produce any block
    //! id: ids 0..K-1 are the message itself ("systematic": block i is `message[i*block_bytes..]`, the last one short), ids
    //! >= K are repair blocks of exactly `block_bytes`. A decoder recovers the message from any ~K distinct ids (K + 0.02
    //! > on average). Wirehair accepts 2 <= K <= 64000.
    //!
    use std::sync::Arc;
    pub const MIN_BLOCKS: usize = 2;
    pub const MAX_BLOCKS: usize = 64000;
    /// Hard codec-arena cap, including input, workspace, dedup and GE matrix. Per-symbol charge matters even when a
    /// malicious peer chooses one-byte blocks. Wirehair refuses a solve/regrow exceeding this cap rather than
    /// overallocating.
    pub fn decoder_memory_limit(len: usize, block_bytes: usize) -> Option<usize> {
        let k = block_count(len, block_bytes)?;
        len.checked_mul(2)?
            .checked_add(k.checked_mul(256)?)?
            .checked_add(1 << 20)
    }
    pub fn ingress_slots(bytes: usize, block_bytes: usize) -> usize {
        (bytes / (block_bytes + std::mem::size_of::<(u32, Vec<u8>)>() + 128)).max(1)
    }
    pub fn receive_memory_charge(
        layout: MessageLayout,
        worker: bool,
        ingress_bytes: usize,
    ) -> Option<usize> {
        let mut bytes = layout.len;
        if layout.pq {
            bytes = bytes.checked_add(crate::fec_pq::decoder_charge(layout.len, layout.block_bytes)?)?;
            if worker {
                bytes = bytes.checked_add(ingress_bytes.checked_mul(2)?)?.checked_add(256 << 10)?;
            }
            return Some(bytes);
        }
        for group in 0..layout.groups {
            let (_, len) = layout.group_bytes(group);
            bytes = bytes
                .checked_add(decoder_memory_limit(len, layout.block_bytes)?)?
                .checked_add(4096)?;
        }
        if worker {
            bytes = bytes
                .checked_add(ingress_bytes.checked_mul(2)?)?
                .checked_add(256 << 10)?;
        }
        Some(bytes)
    }
    use crate::wirehair::{self, WirehairResult};
    pub fn init() -> bool {
        wirehair::init() == WirehairResult::Success
    }
    pub fn block_count(message_len: usize, block_bytes: usize) -> Option<usize> {
        if block_bytes == 0 || block_bytes > u32::MAX as usize {
            return None;
        }
        let k = message_len.div_ceil(block_bytes);
        (MIN_BLOCKS..=MAX_BLOCKS).contains(&k).then_some(k)
    }
    pub fn block_len(message_len: usize, block_bytes: usize, id: u32) -> usize {
        let start = id as usize * block_bytes;
        if start >= message_len {
            block_bytes
        } else {
            (message_len - start).min(block_bytes)
        }
    }
    pub struct Encoder {
        codec: Box<wirehair::Codec>,
        message: Arc<Vec<u8>>,
        block_bytes: usize,
    }
    pub fn encode(message: Arc<Vec<u8>>, block_bytes: usize) -> Option<Encoder> {
        let len = message.len();
        encode_range(message, 0, len, block_bytes)
    }
    fn encode_range(
        message: Arc<Vec<u8>>,
        start: usize,
        len: usize,
        block_bytes: usize,
    ) -> Option<Encoder> {
        block_count(len, block_bytes)?;
        if start.checked_add(len)? > message.len() || !init() {
            return None;
        }
        let codec =
            Box::new(wirehair::encoder_create(message.clone(), start, len, block_bytes as u32).ok()?);
        Some(Encoder {
            codec,
            message,
            block_bytes,
        })
    }
    impl Encoder {
        pub fn block_bytes(&self) -> usize {
            self.block_bytes
        }
        pub fn message(&self) -> &Arc<Vec<u8>> {
            &self.message
        }
        pub fn block_into(&mut self, id: u32, out: &mut [u8]) -> Option<usize> {
            if out.len() < self.block_bytes {
                return None;
            }
            let cap = out.len().min(u32::MAX as usize);
            let written = self.codec.wirehair_encode(id, &mut out[..cap]).ok()? as usize;
            (written <= self.block_bytes).then_some(written)
        }
        pub fn block(&mut self, id: u32) -> Option<Vec<u8>> {
            let mut v = vec![0u8; self.block_bytes];
            let n = self.block_into(id, &mut v)?;
            v.truncate(n);
            Some(v)
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DecodeStatus {
        NeedMore,
        Done,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DecodeError {
        BadBlock,
        Failed(i32),
    }
    pub struct Decoder {
        codec: Box<wirehair::Codec>,
        message_len: usize,
        block_bytes: usize,
        done: bool,
    }
    impl Decoder {
        pub fn new(message_len: usize, block_bytes: usize) -> Option<Decoder> {
            block_count(message_len, block_bytes)?;
            if !init() {
                return None;
            }
            let codec = Box::new(
                wirehair::decoder_create_limited(
                    message_len as u64,
                    block_bytes as u32,
                    decoder_memory_limit(message_len, block_bytes)? as u64,
                )
                .ok()?,
            );
            Some(Decoder {
                codec,
                message_len,
                block_bytes,
                done: false,
            })
        }
        pub fn message_len(&self) -> usize {
            self.message_len
        }
        pub fn block_bytes(&self) -> usize {
            self.block_bytes
        }
        pub fn is_done(&self) -> bool {
            self.done
        }
        pub fn add(&mut self, id: u32, data: &[u8]) -> Result<DecodeStatus, DecodeError> {
            if self.done {
                return Ok(DecodeStatus::Done);
            }
            if data.is_empty() || data.len() > self.block_bytes {
                return Err(DecodeError::BadBlock);
            }
            match self.codec.wirehair_decode(id, data) {
                WirehairResult::Success => {
                    self.done = true;
                    Ok(DecodeStatus::Done)
                }
                WirehairResult::NeedMore => Ok(DecodeStatus::NeedMore),
                WirehairResult::InvalidInput => Err(DecodeError::BadBlock),
                e => Err(DecodeError::Failed(e.code())),
            }
        }
        pub fn recover(&mut self) -> Option<Vec<u8>> {
            let mut out = vec![0u8; self.message_len];
            self.recover_into(&mut out).then_some(out)
        }
        pub fn recover_into(&mut self, out: &mut [u8]) -> bool {
            if !self.done || out.len() != self.message_len {
                return false;
            }
            self.codec.wirehair_recover(out) == WirehairResult::Success
        }
    }
    /// Giant-message wire kind 2 partitions source blocks into balanced contiguous groups. This is a wire-format constant:
    /// changing it requires a new extended-fragment kind.
    pub const GROUP_MAX_BLOCKS: usize = 32000;
    #[derive(Debug, Clone, Copy)]
    pub struct MessageLayout {
        pub len: usize,
        pub block_bytes: usize,
        pub k: usize,
        pub groups: usize,
        /// PQ profile (Wirehair V3 `WHV3K001`, seed fixed per K, `crate::fec_pq`); false for the Noise IK Wirehair V1 layout.
        pub pq: bool,
    }
    impl MessageLayout {
        /// A PQ-profile unit (`crate::fec_pq` rules; K = 1 allowed here, callers restrict where it may appear).
        pub fn new_pq(len: usize, block_bytes: usize) -> Option<Self> {
            let k = crate::fec_pq::block_count(len, block_bytes)?;
            Some(Self { len, block_bytes, k, groups: 1, pq: true })
        }
        pub fn new(len: usize, block_bytes: usize) -> Option<Self> {
            Self::with_group_limit(len, block_bytes, GROUP_MAX_BLOCKS)
        }
        pub fn with_group_limit(len: usize, block_bytes: usize, limit: usize) -> Option<Self> {
            if block_bytes == 0
                || block_bytes > u16::MAX as usize
                || len > u32::MAX as usize
                || !(MIN_BLOCKS..=MAX_BLOCKS).contains(&limit)
            {
                return None;
            }
            let k = len.div_ceil(block_bytes);
            if k < MIN_BLOCKS {
                return None;
            }
            let groups = if k <= MAX_BLOCKS {
                1
            } else {
                k.div_ceil(limit)
            };
            Some(Self {
                len,
                block_bytes,
                k,
                groups,
                pq: false,
            })
        }
        pub fn group(&self, group: usize) -> (usize, usize) {
            let base = self.k / self.groups;
            let extra = self.k % self.groups;
            (
                group * base + group.min(extra),
                base + usize::from(group < extra),
            )
        }
        pub fn group_bytes(&self, group: usize) -> (usize, usize) {
            let (start, k) = self.group(group);
            let start = start * self.block_bytes;
            (start, (k * self.block_bytes).min(self.len - start))
        }
        pub fn wire_id(&self, sent: u32) -> u32 {
            let sent = sent as usize;
            if sent >= self.k || self.groups == 1 {
                return sent as u32;
            }
            let base = self.k / self.groups;
            let full_rows = base * self.groups;
            let (group, row) = if sent < full_rows {
                (sent % self.groups, sent / self.groups)
            } else {
                (sent - full_rows, base)
            };
            (self.group(group).0 + row) as u32
        }
        pub fn local_id(&self, id: u32) -> (usize, u32) {
            let id = id as usize;
            if id >= self.k {
                let repair = id - self.k;
                let group = repair % self.groups;
                return (group, (self.group(group).1 + repair / self.groups) as u32);
            }
            let base = self.k / self.groups;
            let extra = self.k % self.groups;
            let wide = (base + 1) * extra;
            let group = if id < wide {
                id / (base + 1)
            } else {
                extra + (id - wide) / base
            };
            (group, (id - self.group(group).0) as u32)
        }
        pub fn round_plan(&self, n: u32) -> u32 {
            self.k as u32
                + (n.saturating_sub(self.k as u32) as usize).div_ceil(self.groups) as u32
                    * self.groups as u32
        }
    }
    pub struct MessageEncoder {
        layout: MessageLayout,
        encoders: Vec<Encoder>,
        pq: Option<crate::fec_pq::Encoder>,
    }
    #[allow(unsafe_code)]
    unsafe impl Send for MessageEncoder {}
    pub fn encode_message(message: Arc<Vec<u8>>, block_bytes: usize) -> Option<MessageEncoder> {
        let layout = MessageLayout::new(message.len(), block_bytes)?;
        encode_message_layout(message, layout)
    }
    pub fn encode_message_layout(
        message: Arc<Vec<u8>>,
        layout: MessageLayout,
    ) -> Option<MessageEncoder> {
        if message.len() != layout.len {
            return None;
        }
        if layout.pq {
            let mut job = MessageEncodeJob::new(message, layout)?;
            return match job.run(&mut wirehair::EncodeBudget::unlimited()) {
                wirehair::JobPoll::Ready => job.finish(),
                _ => None,
            };
        }
        if layout.groups == 1 {
            let encoder = encode(message, layout.block_bytes)?;
            return Some(MessageEncoder {
                layout,
                encoders: vec![encoder],
                pq: None,
            });
        }
        let encoders = (0..layout.groups)
            .map(|group| {
                let (start, len) = layout.group_bytes(group);
                encode_range(message.clone(), start, len, layout.block_bytes)
            })
            .collect::<Option<Vec<_>>>()?;
        Some(MessageEncoder { layout, encoders, pq: None })
    }
    /// Builds the same [`MessageEncoder`] as [`encode_message_layout`] in bounded steps
    /// (see [`wirehair::EncoderJob`]), one group after another, so the caller decides how
    /// much encoding happens per call. Dropping it abandons the work.
    pub struct MessageEncodeJob {
        message: Arc<Vec<u8>>,
        layout: MessageLayout,
        encoders: Vec<Encoder>,
        current: Option<wirehair::EncoderJob>,
        failed: bool,
        pq: Option<crate::fec_pq::EncodeJob>,
    }
    impl MessageEncodeJob {
        /// `None` where [`encode_message_layout`] would fail before encoding anything.
        pub fn new(message: Arc<Vec<u8>>, layout: MessageLayout) -> Option<Self> {
            if message.len() != layout.len {
                return None;
            }
            if layout.pq {
                let job = crate::fec_pq::EncodeJob::new(message.clone(), 0, layout.len, layout.block_bytes)?;
                return Some(Self {
                    message,
                    layout,
                    encoders: Vec::new(),
                    current: None,
                    failed: false,
                    pq: Some(job),
                });
            }
            if !init() {
                return None;
            }
            Some(Self {
                message,
                layout,
                encoders: Vec::with_capacity(layout.groups),
                current: None,
                failed: false,
                pq: None,
            })
        }
        pub fn layout(&self) -> MessageLayout {
            self.layout
        }
        pub fn message(&self) -> &Arc<Vec<u8>> {
            &self.message
        }
        /// Advances until done or `budget` is spent. `Ready` means [`Self::finish`] returns
        /// the encoder; `Failed` means the blocking encoder would have failed too.
        pub fn run(&mut self, budget: &mut wirehair::EncodeBudget) -> wirehair::JobPoll {
            use wirehair::JobPoll;
            if let Some(job) = &mut self.pq {
                return job.run(budget);
            }
            loop {
                if self.failed {
                    return JobPoll::Failed(wirehair::WirehairResult::Error);
                }
                if self.encoders.len() == self.layout.groups {
                    return JobPoll::Ready;
                }
                if self.current.is_none() {
                    let (start, len) = if self.layout.groups == 1 {
                        (0, self.layout.len)
                    } else {
                        self.layout.group_bytes(self.encoders.len())
                    };
                    let job = block_count(len, self.layout.block_bytes)
                        .filter(|_| start.checked_add(len).is_some_and(|e| e <= self.message.len()))
                        .and_then(|_| {
                            wirehair::EncoderJob::new(
                                wirehair::InputSource::Shared {
                                    data: self.message.clone(),
                                    start,
                                    len,
                                },
                                len as u64,
                                self.layout.block_bytes as u32,
                                wirehair::WireProfile::LegacyCurrent,
                            )
                            .ok()
                        });
                    match job {
                        Some(job) => self.current = Some(job),
                        None => {
                            self.failed = true;
                            continue;
                        }
                    }
                }
                let job = self.current.as_mut().expect("group job");
                match job.run(budget) {
                    JobPoll::Pending => return JobPoll::Pending,
                    JobPoll::Failed(_) => {
                        self.current = None;
                        self.failed = true;
                    }
                    JobPoll::Ready => {
                        let codec = self.current.take().and_then(|j| j.into_codec());
                        match codec {
                            Some(codec) => self.encoders.push(Encoder {
                                codec: Box::new(codec),
                                message: self.message.clone(),
                                block_bytes: self.layout.block_bytes,
                            }),
                            None => self.failed = true,
                        }
                    }
                }
            }
        }
        /// The finished encoder, if [`Self::run`] returned `Ready`.
        pub fn finish(self) -> Option<MessageEncoder> {
            if let Some(job) = self.pq {
                return Some(MessageEncoder {
                    layout: self.layout,
                    encoders: Vec::new(),
                    pq: Some(job.finish()?),
                });
            }
            if self.failed || self.encoders.len() != self.layout.groups {
                return None;
            }
            Some(MessageEncoder {
                layout: self.layout,
                encoders: self.encoders,
                pq: None,
            })
        }
    }
    impl MessageEncoder {
        #[cfg(test)]
        pub(crate) fn codecs(&self) -> impl Iterator<Item = &wirehair::Codec> {
            self.encoders.iter().map(|e| &*e.codec)
        }
        pub fn block_into(&mut self, id: u32, out: &mut [u8]) -> Option<usize> {
            if let Some(pq) = &self.pq {
                return pq.block_into(id, out);
            }
            let (group, local) = self.layout.local_id(id);
            self.encoders[group].block_into(local, out)
        }
    }
    pub(crate) struct SourceOnly {
        pub(crate) layout: MessageLayout,
        pub(crate) output: Vec<u8>,
        seen: [u64; 4],
        remaining: usize,
        pub(crate) native_failed: bool,
    }
    impl SourceOnly {
        pub(crate) fn charge(layout: MessageLayout) -> Option<usize> {
            if layout.groups != 1 || layout.k > crate::stp::FEC_INLINE_MAX_BLOCKS || layout.k > 256 {
                return None;
            }
            layout.len.checked_add(4096)
        }
        pub(crate) fn new(layout: MessageLayout) -> Self {
            Self {
                layout,
                output: vec![0; layout.len],
                seen: [0; 4],
                remaining: layout.k,
                native_failed: false,
            }
        }
        pub(crate) fn has(&self, id: usize) -> bool {
            self.seen[id / 64] & (1u64 << (id % 64)) != 0
        }
        pub(crate) fn insert(
            &mut self,
            id: u32,
            data: &[u8],
        ) -> Result<(DecodeStatus, bool), DecodeError> {
            let id = id as usize;
            if id >= self.layout.k
                || data.len() != block_len(self.layout.len, self.layout.block_bytes, id as u32)
            {
                return Err(DecodeError::BadBlock);
            }
            let start = id * self.layout.block_bytes;
            let target = &mut self.output[start..start + data.len()];
            let mask = 1u64 << (id % 64);
            if self.seen[id / 64] & mask != 0 {
                if target != data {
                    return Err(DecodeError::BadBlock);
                }
                return Ok((DecodeStatus::NeedMore, false));
            }
            target.copy_from_slice(data);
            self.seen[id / 64] |= mask;
            self.remaining -= 1;
            Ok((
                if self.remaining == 0 {
                    DecodeStatus::Done
                } else {
                    DecodeStatus::NeedMore
                },
                true,
            ))
        }
        pub(crate) fn decoder(&self) -> Result<MessageDecoder, DecodeError> {
            let mut dec = MessageDecoder::with_layout(self.layout).ok_or(DecodeError::Failed(-1))?;
            for id in 0..self.layout.k {
                if self.has(id) {
                    let start = id * self.layout.block_bytes;
                    let end = (start + self.layout.block_bytes).min(self.layout.len);
                    dec.add(id as u32, &self.output[start..end])?;
                }
            }
            Ok(dec)
        }
    }
    pub struct MessageDecoder {
        layout: MessageLayout,
        decoders: Vec<Option<Decoder>>,
        complete: Vec<bool>,
        remaining: usize,
        output: Vec<u8>,
        pq: Option<crate::fec_pq::Decoder>,
    }
    impl MessageDecoder {
        pub fn new(len: usize, block_bytes: usize) -> Option<Self> {
            Self::with_layout(MessageLayout::new(len, block_bytes)?)
        }
        pub fn with_layout(layout: MessageLayout) -> Option<Self> {
            if layout.pq {
                return Some(Self {
                    layout,
                    decoders: Vec::new(),
                    complete: Vec::new(),
                    remaining: 1,
                    output: Vec::new(),
                    pq: Some(crate::fec_pq::Decoder::new(layout.len, layout.block_bytes)?),
                });
            }
            if !init() {
                return None;
            }
            Some(Self {
                layout,
                decoders: (0..layout.groups).map(|_| None).collect(),
                complete: vec![false; layout.groups],
                remaining: layout.groups,
                output: vec![0u8; layout.len],
                pq: None,
            })
        }
        pub fn message_len(&self) -> usize {
            self.layout.len
        }
        pub fn block_bytes(&self) -> usize {
            self.layout.block_bytes
        }
        pub fn add(&mut self, id: u32, data: &[u8]) -> Result<DecodeStatus, DecodeError> {
            let expect = block_len(self.layout.len, self.layout.block_bytes, id);
            if data.len() != expect {
                return Err(DecodeError::BadBlock);
            }
            if let Some(pq) = &mut self.pq {
                if self.remaining == 0 {
                    return Ok(DecodeStatus::Done);
                }
                return match pq.add(id, data) {
                    Ok(crate::fec_pq::Push::NeedMore) => Ok(DecodeStatus::NeedMore),
                    Ok(crate::fec_pq::Push::Done) => self.pq_finish(),
                    Err(crate::fec_pq::PushError::BadBlock) => Err(DecodeError::BadBlock),
                    Err(crate::fec_pq::PushError::Failed) => Err(DecodeError::Failed(-1)),
                };
            }
            let (group, local) = self.layout.local_id(id);
            if !self.complete[group] {
                let (start, len) = self.layout.group_bytes(group);
                if self.decoders[group].is_none() {
                    self.decoders[group] = Some(
                        Decoder::new(len, self.layout.block_bytes).ok_or(DecodeError::Failed(-1))?,
                    );
                }
                let decoder = self.decoders[group].as_mut().unwrap();
                if decoder.add(local, data)? == DecodeStatus::Done {
                    if !decoder.recover_into(&mut self.output[start..start + len]) {
                        return Err(DecodeError::Failed(-1));
                    }
                    self.decoders[group] = None;
                    self.complete[group] = true;
                    self.remaining -= 1;
                }
            }
            Ok(if self.remaining == 0 {
                DecodeStatus::Done
            } else {
                DecodeStatus::NeedMore
            })
        }
        pub fn recover(&mut self) -> Option<Vec<u8>> {
            (self.remaining == 0).then(|| std::mem::take(&mut self.output))
        }
        fn pq_finish(&mut self) -> Result<DecodeStatus, DecodeError> {
            let out = self.pq.as_mut().and_then(|pq| pq.take()).ok_or(DecodeError::Failed(-1))?;
            if out.len() != self.layout.len {
                return Err(DecodeError::Failed(-1));
            }
            self.output = out;
            self.pq = None;
            self.remaining = 0;
            Ok(DecodeStatus::Done)
        }
        /// PQ: leave solver work of large units to [`Self::run`] (the pump's decode service).
        pub fn set_deferred(&mut self) {
            if let Some(pq) = &mut self.pq {
                pq.set_deferred(true);
            }
        }
        /// True while [`Self::run`] has work without new blocks.
        pub fn pending(&self) -> bool {
            self.remaining != 0 && self.pq.as_ref().is_some_and(|pq| pq.pending())
        }
        /// Advances deferred PQ solver work within `budget`.
        pub fn run(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> Result<DecodeStatus, DecodeError> {
            let Some(pq) = &mut self.pq else {
                return Ok(if self.remaining == 0 { DecodeStatus::Done } else { DecodeStatus::NeedMore });
            };
            match pq.run(budget) {
                Ok(crate::fec_pq::Push::NeedMore) => Ok(DecodeStatus::NeedMore),
                Ok(crate::fec_pq::Push::Done) => self.pq_finish(),
                Err(crate::fec_pq::PushError::BadBlock) => Err(DecodeError::BadBlock),
                Err(crate::fec_pq::PushError::Failed) => Err(DecodeError::Failed(-1)),
            }
        }
    }

    // Only the bounded wire-unit worker uses this representation. Its existing full
    // decoder reservation, ingress queue and worker guard remain owned by the job.
    // Generic MessageDecoder and the small SourceOnly path are deliberately unchanged.
    const WORKER_BITMAP_BYTES: usize = crate::stp::FEC_MAX_SOURCE_BLOCKS.div_ceil(8);
    pub(crate) enum WorkerDecoder {
        Originals {
            layout: MessageLayout,
            output: Vec<u8>,
            seen: [u8; WORKER_BITMAP_BYTES],
            remaining: usize,
        },
        Native(MessageDecoder),
        Failed,
    }
    impl WorkerDecoder {
        pub(crate) fn new(layout: MessageLayout, first_id: u32) -> Option<Self> {
            if !layout.pq && layout.groups == 1
                && layout.k > crate::stp::FEC_INLINE_MAX_BLOCKS
                && layout.k <= crate::stp::FEC_MAX_SOURCE_BLOCKS
                && (first_id as usize) < layout.k
            {
                Some(Self::Originals {
                    layout,
                    output: vec![0; layout.len],
                    seen: [0; WORKER_BITMAP_BYTES],
                    remaining: layout.k,
                })
            } else {
                let mut d = MessageDecoder::with_layout(layout)?;
                // PQ solver work runs in bounded steps on the pump's decode service.
                d.set_deferred();
                Some(Self::Native(d))
            }
        }
        /// True while [`Self::run`] has work without new blocks.
        pub(crate) fn pending(&self) -> bool {
            matches!(self, Self::Native(d) if d.pending())
        }
        /// Advances deferred decode work within `budget`.
        pub(crate) fn run(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> Result<DecodeStatus, DecodeError> {
            match self {
                Self::Native(d) => d.run(budget),
                Self::Originals { remaining: 0, .. } => Ok(DecodeStatus::Done),
                Self::Originals { .. } => Ok(DecodeStatus::NeedMore),
                Self::Failed => Err(DecodeError::Failed(-1)),
            }
        }
        pub(crate) fn add(&mut self, id: u32, data: &[u8]) -> Result<DecodeStatus, DecodeError> {
            if let Self::Originals { layout, output, seen, remaining } = self {
                if data.len() != block_len(layout.len, layout.block_bytes, id) {
                    return Err(DecodeError::BadBlock);
                }
                if *remaining == 0 {
                    return Ok(DecodeStatus::Done);
                }
                if (id as usize) < layout.k {
                    let id = id as usize;
                    let start = id * layout.block_bytes;
                    let target = &mut output[start..start + data.len()];
                    let mask = 1u8 << (id % 8);
                    if seen[id / 8] & mask != 0 {
                        if target != data {
                            return Err(DecodeError::BadBlock);
                        }
                        return Ok(DecodeStatus::NeedMore);
                    }
                    target.copy_from_slice(data);
                    seen[id / 8] |= mask;
                    *remaining -= 1;
                    return Ok(if *remaining == 0 { DecodeStatus::Done } else { DecodeStatus::NeedMore });
                }
                self.promote()?;
            }
            match self {
                Self::Native(decoder) => decoder.add(id, data),
                _ => Err(DecodeError::Failed(-1)),
            }
        }
        fn promote(&mut self) -> Result<(), DecodeError> {
            let Self::Originals { layout, output, seen, .. } = std::mem::replace(self, Self::Failed) else {
                return Err(DecodeError::Failed(-1));
            };
            let mut decoder = Decoder::new(layout.len, layout.block_bytes)
                .ok_or(DecodeError::Failed(-1))?;
            // Synchronous replay: at most 4712 saved originals for a valid wire unit.
            // This is finite, NOT an incremental Pump-budget or latency guarantee.
            for id in 0..layout.k {
                if seen[id / 8] & (1u8 << (id % 8)) != 0 {
                    let start = id * layout.block_bytes;
                    let end = (start + layout.block_bytes).min(layout.len);
                    decoder.add(id as u32, &output[start..end])?;
                }
            }
            // Reuse the SAME output allocation. with_layout would allocate a second
            // full message while the saved originals are still live. Publish Native
            // before adding the triggering repair, so BadBlock retains the decoder.
            *self = Self::Native(MessageDecoder {
                layout,
                decoders: vec![Some(decoder)],
                complete: vec![false],
                remaining: 1,
                output,
                pq: None,
            });
            Ok(())
        }
        pub(crate) fn recover(&mut self) -> Option<Vec<u8>> {
            match self {
                Self::Originals { output, remaining: 0, .. } => Some(std::mem::take(output)),
                Self::Native(decoder) => decoder.recover(),
                _ => None,
            }
        }
    }
    pub fn decode_message_blocks(
        layout: MessageLayout,
        rx: std::sync::mpsc::Receiver<(u32, Vec<u8>)>,
        _ingress_bytes: usize,
    ) -> Option<Vec<u8>> {
        let mut decoder = MessageDecoder::with_layout(layout)?;
        while let Ok((id, block)) = rx.recv() {
            match decoder.add(id, &block) {
                Ok(DecodeStatus::Done) => return decoder.recover(),
                Err(DecodeError::Failed(_)) => return None,
                _ => {}
            }
        }
        None
    }

    #[cfg(test)]
    mod encode_job_tests {
        use super::*;
        use crate::wirehair::{EncodeBudget, JobPoll};
        use std::time::{Duration, Instant};

        fn message(len: usize, seed: u64) -> Arc<Vec<u8>> {
            let mut x = seed | 1;
            Arc::new(
                (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        (x >> 32) as u8
                    })
                    .collect(),
            )
        }

        /// Drives a job with a fresh `budget()` per call until it finishes; returns the
        /// encoder and the number of calls.
        fn build(
            msg: &Arc<Vec<u8>>,
            layout: MessageLayout,
            mut budget: impl FnMut() -> EncodeBudget,
        ) -> (MessageEncoder, usize) {
            let mut job = MessageEncodeJob::new(msg.clone(), layout).expect("job");
            let mut calls = 0;
            loop {
                calls += 1;
                match job.run(&mut budget()) {
                    JobPoll::Pending => assert!(calls < 50_000_000, "job does not progress"),
                    JobPoll::Ready => return (job.finish().expect("finished encoder"), calls),
                    JobPoll::Failed(r) => panic!("job failed: {r:?}"),
                }
            }
        }

        /// Asserts the incremental encoder equals the blocking reference: codec state,
        /// recovery blocks and every symbol for ids `0..max(2k, k + 64)`.
        fn assert_same(msg: &Arc<Vec<u8>>, layout: MessageLayout, mut job: MessageEncoder) {
            let mut reference = encode_message_layout(msg.clone(), layout).expect("reference");
            for (a, b) in reference.codecs().zip(job.codecs()) {
                assert_eq!(a.testing_state(), b.testing_state(), "state len={} bb={}", layout.len, layout.block_bytes);
                assert!(
                    a.testing_recovery_blocks() == b.testing_recovery_blocks(),
                    "recovery blocks len={} bb={}",
                    layout.len,
                    layout.block_bytes
                );
            }
            assert_eq!(reference.codecs().count(), job.codecs().count());
            let mut x = vec![0u8; layout.block_bytes];
            let mut y = vec![0u8; layout.block_bytes];
            let n = (2 * layout.k as u32).max(layout.k as u32 + 64);
            for id in (0..n).chain([n + 1000, 0x00ff_ffff]) {
                let a = reference.block_into(id, &mut x);
                let b = job.block_into(id, &mut y);
                assert_eq!(a, b, "id {id} len={} bb={}", layout.len, layout.block_bytes);
                if let Some(a) = a {
                    assert!(x[..a] == y[..a], "id {id} len={} bb={}", layout.len, layout.block_bytes);
                }
            }
        }

        fn check(len: usize, block_bytes: usize, budgets: &[u64]) {
            let msg = message(len, (len * 31 + block_bytes) as u64);
            let layout = MessageLayout::new(len, block_bytes).expect("layout");
            for &steps in budgets {
                let (enc, _) = build(&msg, layout, || EncodeBudget::steps(steps));
                assert_same(&msg, layout, enc);
            }
        }

        #[test]
        fn incremental_encoder_matches_blocking_for_every_small_k() {
            for k in 2..=300usize {
                check(k * 7 - (k % 7).min(6), 7, &[1, 3]);
            }
        }

        #[test]
        fn incremental_encoder_matches_blocking_across_k_and_block_sizes() {
            let ks = [255usize, 256, 257, 511, 512, 513, 777, 1000, 1024, 1500, 1748, 2000, 2400, 4096];
            for bb in [1usize, 64, 333, 1200, 1400] {
                for &k in &ks {
                    if bb == 1 && k > 2000 {
                        continue;
                    }
                    check(k * bb - (k % 5).min(bb - 1), bb, &[1, 17, u64::MAX]);
                }
            }
            // Full 2 MiB segments at the STP block widths.
            for bb in [1200usize, 1400, 1428] {
                check(2 << 20, bb, &[1, 64, u64::MAX]);
            }
        }

        #[test]
        fn incremental_encoder_matches_blocking_for_multi_group_layouts() {
            // Groups only exist past MAX_BLOCKS source blocks.
            for (len, bb, limit) in [(70_000usize, 1usize, GROUP_MAX_BLOCKS), (200_001, 2, 20_000)] {
                let msg = message(len, 7);
                let layout = MessageLayout::with_group_limit(len, bb, limit).expect("layout");
                assert!(layout.groups > 1);
                for steps in [1, 50] {
                    let (enc, _) = build(&msg, layout, || EncodeBudget::steps(steps));
                    assert_same(&msg, layout, enc);
                }
            }
        }

        #[test]
        fn incremental_encoder_matches_blocking_for_random_shapes_and_budgets() {
            let mut x: u64 = 0x2545_f491_4f6c_dd1d;
            let mut next = |m: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % m
            };
            for _ in 0..150 {
                let bb = 1 + next(1500) as usize;
                let k = 2 + next(2200) as usize;
                let len = (k * bb).saturating_sub(next(bb as u64) as usize).max(1);
                let steps = 1 + next(40);
                let Some(layout) = MessageLayout::new(len, bb) else { continue };
                let msg = message(len, next(u64::MAX));
                let (enc, _) = build(&msg, layout, || EncodeBudget::steps(steps));
                assert_same(&msg, layout, enc);
            }
        }

        #[test]
        fn one_step_budget_runs_one_step_per_call() {
            let len = 2 << 20;
            let msg = message(len, 3);
            let mut job = crate::wirehair::EncoderJob::new(
                crate::wirehair::InputSource::Shared { data: msg.clone(), start: 0, len },
                len as u64,
                1200,
                crate::wirehair::WireProfile::LegacyCurrent,
            )
            .expect("job");
            let mut calls = 0u64;
            while job.run(&mut EncodeBudget::steps(1)) == JobPoll::Pending {
                calls += 1;
                assert_eq!(job.steps_run(), calls);
            }
            assert!(calls > 100, "a 2 MiB encode takes many steps, got {calls}");
        }

        #[test]
        fn time_budgeted_encoder_matches_blocking() {
            let len = 2 << 20;
            let msg = message(len, 9);
            let layout = MessageLayout::new(len, 1200).expect("layout");
            let (enc, calls) = build(&msg, layout, || {
                EncodeBudget::until(Instant::now() + Duration::from_micros(50))
            });
            assert!(calls > 1);
            assert_same(&msg, layout, enc);
        }

        #[test]
        fn dropping_a_job_mid_encode_is_clean() {
            let len = 2 << 20;
            let msg = message(len, 5);
            let layout = MessageLayout::new(len, 1200).expect("layout");
            for steps in [0u64, 1, 10, 100, 500] {
                let mut job = MessageEncodeJob::new(msg.clone(), layout).expect("job");
                assert_eq!(job.run(&mut EncodeBudget::steps(steps)), JobPoll::Pending);
                drop(job);
            }
            assert_eq!(Arc::strong_count(&msg), 1, "a dropped job holds no message reference");
        }
    }
}

pub mod fec_adapt {
    type DemandCapture = ();
    pub(crate) fn mean_repairs(k: u64, p: f64) -> u64 {
        if k == 0 {
            return 0;
        }
        ((k as f64 * p.clamp(0.0, 0.9) / (1.0 - p.clamp(0.0, 0.9))).ceil() as u64)
            .saturating_add(2)
            .min(k)
    }
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct AdaptiveFecConfig {
        pub eps: f64,
        pub min_loss: f64,
        pub initial_loss: f64,
        pub max_redundancy: f64,
        pub extra_blocks: u32,
        pub bucket_ns: u64,
        pub min_packets: u64,
        pub slot_ns: u64,
        pub slots: usize,
        pub window_ns: u64,
    }
    impl Default for AdaptiveFecConfig {
        fn default() -> Self {
            crate::ship::FEC
        }
    }
    pub fn z_for_eps(eps: f64) -> f64 {
        let eps = eps.clamp(1e-300, 0.5);
        let t = (-2.0 * eps.ln()).sqrt();
        t - (2.515517 + 0.802853 * t + 0.010328 * t * t)
            / (1.0 + 1.432788 * t + 0.189269 * t * t + 0.001308 * t * t * t)
    }
    pub fn formula_repair_blocks(k: u64, p: f64, z: f64) -> u64 {
        let p = p.clamp(1e-9, 0.9);
        let s = (p * (1.0 - p)).sqrt();
        let c = ((z * z - 1.0) * (1.0 - 2.0 * p) / 6.0).max(0.0);
        let kk = k as f64 + c;
        let x = (z * s + (z * z * s * s + 4.0 * (1.0 - p) * kk).sqrt()) / (2.0 * (1.0 - p));
        let n = (x * x).ceil() as u64;
        n.saturating_sub(k)
    }
    fn binomial_tail(n: u64, p: f64, m: u64) -> f64 {
        if m == 0 {
            return 1.0;
        }
        if m > n {
            return 0.0;
        }
        let mut pmf = (1.0 - p).powi(n as i32);
        let r = p / (1.0 - p);
        let mut tail = 0.0;
        for j in 0..=n {
            if j >= m {
                tail += pmf;
            }
            pmf *= (n - j) as f64 / (j + 1) as f64 * r;
        }
        tail
    }
    const EXACT_MAX_K: u64 = 128;
    pub fn min_repair_blocks(k: u64, p: f64, z: f64, eps: f64) -> u64 {
        if k > EXACT_MAX_K {
            return formula_repair_blocks(k, p, z);
        }
        let p = p.clamp(1e-9, 0.9);
        let mut n = k;
        let limit = k + formula_repair_blocks(k, p, z);
        while n < limit && binomial_tail(n, p, n - k + 1) > eps {
            n += 1;
        }
        n - k
    }
    pub fn iid_count_quantile(n: u64, p: f64, eps: f64) -> u64 {
        if n == 0 {
            return 0;
        }
        let p = p.clamp(1e-9, 0.9);
        let eps = eps.clamp(1e-300, 0.5);
        if n <= EXACT_MAX_K {
            let (mut lo, mut hi) = (0u64, n);
            while lo < hi {
                let mid = (lo + hi) / 2;
                if binomial_tail(n, p, mid + 1) <= eps {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            return lo;
        }
        let z = z_for_eps(eps);
        let np = n as f64 * p;
        let q = np + z * (np * (1.0 - p)).sqrt() + (z * z - 1.0) * (1.0 - 2.0 * p) / 6.0;
        if !(q > 0.0) {
            return 0;
        }
        (q.ceil() as u64).min(n)
    }
    pub(crate) const BASE_EPS_ROOT: f64 = 0.001;
    pub(crate) fn base_group_eps(codecs: usize) -> f64 {
        BASE_EPS_ROOT / codecs.max(1) as f64
    }
    pub(crate) fn budget_repair_limit(k: u64) -> u64 {
        budget_repair_limit_for_cap(k, 15)
    }
    pub(crate) fn budget_repair_limit_for_cap(k: u64, cap_percent: u32) -> u64 {
        assert!(cap_percent == 15 || cap_percent == 25);
        (cap_percent as u128 * k as u128 / 100) as u64
    }
    const BASE_ITER_LIMIT: usize = 64;
    pub fn repair_blocks(k: u64, p: f64, z: f64, eps: f64, extra: u32, max_redundancy: f64) -> u64 {
        let r = min_repair_blocks(k, p, z, eps) + extra as u64;
        let cap = ((k as f64 * max_redundancy).ceil() as u64).max(1);
        r.clamp(1, cap)
    }
    #[derive(Clone, Copy, Debug)]
    struct ShortTerm {
        start_ns: u64,
        finalized: u64,
        lost: u64,
    }
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct LossTracker {
        cfg: AdaptiveFecConfig,
        st: ShortTerm,
        ring: [(u64, u64, u64); 16],
        have_sample: bool,
        last_sample: f64,
        cached: f64,
        mean: f64,
        last_refresh_ns: u64,
    }
    impl LossTracker {
        pub fn new(cfg: AdaptiveFecConfig, now_ns: u64) -> Self {
            LossTracker {
                cfg,
                st: ShortTerm {
                    start_ns: now_ns,
                    finalized: 0,
                    lost: 0,
                },
                ring: [(u64::MAX, 0, 0); 16],
                have_sample: false,
                last_sample: 0.0,
                cached: cfg.initial_loss,
                mean: cfg.initial_loss,
                last_refresh_ns: now_ns,
            }
        }
        pub fn on_tick(&mut self, now_ns: u64, finalized_delta: u64, lost_delta: u64) {
            debug_assert!(lost_delta <= finalized_delta);
            self.st.finalized += finalized_delta;
            self.st.lost += lost_delta;
            let elapsed = now_ns.saturating_sub(self.st.start_ns);
            if elapsed >= self.cfg.bucket_ns
                && (self.st.finalized >= self.cfg.min_packets.max(1)
                    || self.st.lost >= self.cfg.min_packets.max(4).div_ceil(4))
            {
                let sample = self.st;
                self.st = ShortTerm {
                    start_ns: now_ns,
                    finalized: 0,
                    lost: 0,
                };
                self.on_sample(now_ns, sample.finalized, sample.lost);
            } else if now_ns.saturating_sub(self.last_refresh_ns) >= self.cfg.bucket_ns {
                self.refresh(now_ns);
            }
        }
        fn on_sample(&mut self, now_ns: u64, finalized: u64, lost: u64) {
            let loss = lost as f64 / finalized as f64;
            self.mean = if self.have_sample {
                self.mean * 0.875 + loss * 0.125
            } else {
                loss
            };
            self.have_sample = true;
            self.last_sample = loss;
            let cfg = self.cfg;
            let n = cfg.slots.clamp(1, 16);
            let idx = now_ns / cfg.slot_ns.max(1);
            let s = &mut self.ring[(idx % n as u64) as usize];
            if s.0 != idx {
                *s = (idx, 0, 0);
            }
            s.1 += finalized;
            s.2 += lost;
            self.refresh(now_ns);
        }
        fn refresh(&mut self, now_ns: u64) {
            self.last_refresh_ns = now_ns;
            if !self.have_sample {
                return;
            }
            let cfg = self.cfg;
            let n = cfg.slots.clamp(1, 16) as u64;
            let idx = now_ns / cfg.slot_ns.max(1);
            let (finalized, lost) = self
                .ring
                .iter()
                .filter(|s| s.0 != u64::MAX && s.0 + n > idx)
                .fold((0u64, 0u64), |(f, l), s| (f + s.1, l + s.2));
            self.cached = lost as f64 / finalized.max(1) as f64;
        }
        pub fn estimate(&self) -> f64 {
            self.cached
        }
        pub fn last_sample(&self) -> f64 {
            self.last_sample
        }
        pub fn config(&self) -> &AdaptiveFecConfig {
            &self.cfg
        }
    }
    const SPAN_LOSS_BINS: usize = 288;
    #[derive(Clone, Debug)]
    pub(crate) struct SpanLossProfile {
        data_sent: [u64; crate::stp::PACKETS_WAITING_ACK_WORDS],
        history: [u64; 1024],
        counts: [u32; 16],
        hist: [[[u32; SPAN_LOSS_BINS]; 16]; 2],
        epochs: [u64; 2],
        seen: u64,
        lost_total: u64,
        sent_total: u64,
        pending_peak: u64,
    }
    impl Default for SpanLossProfile {
        fn default() -> Self {
            Self {
                data_sent: [0; crate::stp::PACKETS_WAITING_ACK_WORDS],
                history: [0; 1024],
                counts: [0; 16],
                hist: [[[0; SPAN_LOSS_BINS]; 16]; 2],
                epochs: [u64::MAX; 2],
                seen: 0,
                lost_total: 0,
                sent_total: 0,
                pending_peak: 0,
            }
        }
    }
    impl SpanLossProfile {
        fn bin(losses: u32) -> usize {
            if losses < 128 {
                return losses as usize;
            }
            let log = 31 - losses.leading_zeros();
            let base = 1u32 << log;
            128 + (log as usize - 7) * 16 + (losses - base).div_ceil(base / 16) as usize
        }
        fn upper(bin: usize) -> u64 {
            if bin < 128 {
                return bin as u64;
            }
            let base = 128u64 << ((bin - 128) / 16);
            base + ((bin - 128) % 16) as u64 * (base / 16)
        }
        pub fn on_data_sent(&mut self, seq: u64) {
            let bit = seq as usize % (self.data_sent.len() * 64);
            self.data_sent[bit / 64] |= 1u64 << (bit % 64);
            self.sent_total += 1;
            self.pending_peak = self.pending_peak.max(self.unresolved_data_packets());
        }
        pub fn unresolved_data_packets(&self) -> u64 {
            self.sent_total.saturating_sub(self.seen)
        }
        pub fn on_sequence_finalized(&mut self, seq: u64, lost: bool, now_ns: u64, window_ns: u64) {
            let bit = seq as usize % (self.data_sent.len() * 64);
            if self.data_sent[bit / 64] & (1u64 << (bit % 64)) == 0 {
                return;
            }
            self.data_sent[bit / 64] &= !(1u64 << (bit % 64));
            self.on_outcome(lost, now_ns, window_ns);
        }
        pub fn on_outcome(&mut self, lost: bool, now_ns: u64, window_ns: u64) {
            let epoch = now_ns / (window_ns / 2).max(1);
            let h = epoch as usize % 2;
            if self.epochs[h] != epoch {
                self.hist[h] = [[0; SPAN_LOSS_BINS]; 16];
                self.epochs[h] = epoch;
            }
            let pos = self.seen as usize & 65535;
            for scale in 0..16 {
                let n = 2usize << scale;
                let old = (pos + 65536 - n) & 65535;
                let expired = (self.history[old / 64] >> (old % 64)) & 1;
                self.counts[scale] = self.counts[scale] + lost as u32 - expired as u32;
                let stride = (n / 16).max(1);
                if self.seen + 1 >= n as u64 && (self.seen + 1).is_multiple_of(stride as u64) {
                    let bin = Self::bin(self.counts[scale]);
                    self.hist[h][scale][bin] = self.hist[h][scale][bin].saturating_add(1);
                }
            }
            if lost {
                self.history[pos / 64] |= 1u64 << (pos % 64);
            } else {
                self.history[pos / 64] &= !(1u64 << (pos % 64));
            }
            self.seen += 1;
            self.lost_total += lost as u64;
        }
        pub fn tail_losses_now(&self, n: u64, eps: f64, now_ns: u64, window_ns: u64) -> Option<u64> {
            self.tail_losses_now_details(n, eps, now_ns, window_ns).0
        }
        fn tail_losses_now_details(
            &self,
            n: u64,
            eps: f64,
            now_ns: u64,
            window_ns: u64,
        ) -> (Option<u64>, u16, u64) {
            let Some(latest) = self.epochs.iter().copied().filter(|x| *x != u64::MAX).max() else {
                return (None, 0, 0);
            };
            self.tail_losses_latest_details(n, eps, latest.max(now_ns / (window_ns / 2).max(1)))
        }
        fn tail_losses_latest_details(&self, n: u64, eps: f64, latest: u64) -> (Option<u64>, u16, u64) {
            let pieces = n.div_ceil(65536).max(1);
            let n = n.div_ceil(pieces).max(2);
            let scale = (64 - (n - 1).leading_zeros() as usize)
                .saturating_sub(1)
                .min(15);
            let mut bins = [0u64; SPAN_LOSS_BINS];
            for h in 0..2 {
                if self.epochs[h] != u64::MAX && self.epochs[h] + 1 >= latest {
                    for (b, count) in bins.iter_mut().zip(self.hist[h][scale]) {
                        *b += count as u64;
                    }
                }
            }
            let total: u64 = bins.iter().sum();
            if total == 0 {
                return (None, scale as u16, 0);
            }
            let allowed_tail = (total as f64 * (eps / pieces as f64).clamp(0.0, 0.5)).floor() as u64;
            let rank = total - allowed_tail;
            let mut acc = 0;
            for (b, count) in bins.iter().enumerate() {
                acc += count;
                if acc >= rank {
                    return (Some(Self::upper(b) * pieces), scale as u16, total);
                }
            }
            (None, scale as u16, total)
        }
    }
    #[derive(Clone, Debug)]
    pub(crate) struct FecAdaptiveState {
        pub tracker: LossTracker,
        last_finalized: u64,
        last_lost: u64,
        pub p: f64,
        span: Box<SpanLossProfile>,
        data_generation: u64,
        base_now_ns: u64,
        base_horizon: Option<u64>,
        /// Datagrams per FEC symbol (PQ pieces; 1 everywhere else). `p` is the symbol loss
        /// `crate::fec_pq::symbol_loss(packet loss, pieces)`, identical to the packet loss when 1.
        pieces: usize,
    }
    impl FecAdaptiveState {
        /// Sets the datagrams per symbol used to turn measured packet loss into symbol loss.
        pub fn set_pieces(&mut self, pieces: usize) {
            let pieces = pieces.max(1);
            if pieces != self.pieces {
                self.pieces = pieces;
                self.p = crate::fec_pq::symbol_loss(self.tracker.mean, pieces);
            }
        }
        pub fn new(cfg: AdaptiveFecConfig, now_ns: u64) -> Self {
            let tracker = LossTracker::new(cfg, now_ns);
            FecAdaptiveState {
                tracker,
                last_finalized: 0,
                last_lost: 0,
                p: tracker.estimate().max(cfg.min_loss),
                span: Box::new(SpanLossProfile::default()),
                data_generation: {
                    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                },
                base_now_ns: now_ns,
                base_horizon: None,
                pieces: 1,
            }
        }
        pub fn on_tick(&mut self, now_ns: u64) {
            self.base_now_ns = self.base_now_ns.max(now_ns);
            let finalized = self.span.seen;
            let lost = self.span.lost_total;
            self.tracker.on_tick(
                now_ns,
                finalized - self.last_finalized,
                lost - self.last_lost,
            );
            self.last_finalized = finalized;
            self.last_lost = lost;
            self.p = crate::fec_pq::symbol_loss(self.tracker.mean, self.pieces);
        }
        pub fn on_data_sent(&mut self, seq: u64) {
            self.span.on_data_sent(seq);
        }
        pub fn on_sequence_finalized(&mut self, seq: u64, lost: bool, now_ns: u64) {
            self.base_now_ns = self.base_now_ns.max(now_ns);
            self.span
                .on_sequence_finalized(seq, lost, now_ns, self.tracker.cfg.window_ns);
        }
        pub fn repair_blocks(&self, k: u64) -> u64 {
            2.min(k)
        }
        pub fn base_parity_active(&self) -> bool {
            false
        }
        pub fn budget_base_active(&self) -> bool {
            true
        }
        pub fn repair_cap_percent(&self) -> u32 {
            0
        }
        pub(crate) fn target_selector(&self) -> u32 {
            2
        }
        pub(crate) fn unresolved_data_packets(&self) -> u64 {
            self.span.unresolved_data_packets()
        }
        pub(crate) fn cost_smooth_active(&self) -> bool {
            true
        }
        pub fn data_anchor(&self) -> (u64, u64) {
            (self.data_generation, self.span.sent_total)
        }
        pub fn budget_unresolved_span(&self, anchor: Option<(u64, u64)>, own: u64) -> (u64, bool) {
            match anchor {
                Some((generation, a))
                    if generation == self.data_generation && a <= self.span.sent_total =>
                {
                    (
                        self.span
                            .sent_total
                            .saturating_sub(self.span.seen.max(a))
                            .max(own)
                            .saturating_add(1),
                        false,
                    )
                }
                _ => (
                    self.span
                        .unresolved_data_packets()
                        .max(own)
                        .saturating_add(1),
                    true,
                ),
            }
        }
        fn empirical_tail_active(&self) -> bool {
            true
        }
        pub fn budget_tail_repairs(
            &self,
            kg: u64,
            start: u64,
            d: u64,
            rs: u64,
            ug: u64,
            eps: f64,
            uc: u64,
        ) -> (u64, bool) {
            self.budget_tail_impl(
                kg,
                start,
                d,
                rs,
                ug,
                if self.empirical_tail_active() {
                    eps * 10.0
                } else {
                    eps
                },
                eps,
                uc,
                None,
            )
        }
        pub fn budget_tail_for_codecs(
            &self,
            kg: u64,
            start: u64,
            d: u64,
            rs: u64,
            ug: u64,
            codecs: usize,
            uc: u64,
            whole_k: u64,
            capture: Option<&mut DemandCapture>,
        ) -> (u64, bool) {
            if self.cost_smooth_active() {
                return self.cost_tail(kg, whole_k, start, d, rs, ug, codecs, uc, capture);
            }
            self.budget_tail_impl(
                kg,
                start,
                d,
                rs,
                ug,
                if self.empirical_tail_active() {
                    0.01 / codecs.max(1) as f64
                } else {
                    base_group_eps(codecs)
                },
                base_group_eps(codecs),
                uc,
                capture,
            )
        }
        fn cost_target(
            &self,
            whole_k: u64,
            codecs: usize,
            known_multi: bool,
        ) -> Option<(f64, f64, u64)> {
            if !self.p.is_finite()
                || !(0.0..1.0).contains(&self.p)
                || !self.tracker.cfg.min_loss.is_finite()
                || !(0.0..1.0).contains(&self.tracker.cfg.min_loss)
            {
                return None;
            }
            let p = self.p.max(self.tracker.cfg.min_loss);
            if p == 0.0 || whole_k == 0 || whole_k > u32::MAX as u64 {
                return None;
            }
            let h = self.base_horizon.unwrap_or(whole_k).max(1) as f64;
            let eps = (p / (1.0 + whole_k as f64 / h) / codecs.max(1) as f64).clamp(1e-12, 0.5);
            // Wirehair documents ~.02 mean extra symbols, not a worst-case bound. Model a geometric rank-risk prior .02 per
            // extra equation, weighted by >=2 erasures; first repair is XOR and every sampled single erasure decodes
            // without a reserve. This is an ASSUMED rank-tail heuristic, not a calibrated tail or bound. Native fixtures do
            // NOT establish this geometric distribution.
            let zero = (1.0 - p).powf(whole_k as f64);
            let one = whole_k as f64 * p * (1.0 - p).powf(whole_k.saturating_sub(1) as f64);
            let multi = (1.0 - zero - one).clamp(0.0, 1.0);
            let empirical_multi = self
                .span
                .tail_losses_now(
                    whole_k,
                    eps * 0.5,
                    self.base_now_ns,
                    self.tracker.cfg.window_ns,
                )
                .is_some_and(|q| q >= 2);
            let mut rank_risk = 0.02
                * if known_multi || empirical_multi {
                    1.0
                } else {
                    multi
                };
            let mut reserve = 0;
            while rank_risk > eps * 0.5 && reserve < 16 {
                rank_risk *= 0.02;
                reserve += 1;
            }
            Some((eps, p, reserve))
        }
        fn cost_tail(
            &self,
            kg: u64,
            whole_k: u64,
            start: u64,
            d: u64,
            rs: u64,
            ug: u64,
            codecs: usize,
            uc: u64,
            mut capture: Option<&mut DemandCapture>,
        ) -> (u64, bool) {
            let fail = |capture: Option<&mut DemandCapture>| {
                let known = start.max(d);
                let retained = if kg <= u32::MAX as u64 && known <= u32::MAX as u64 - kg {
                    known
                } else {
                    start
                };
                (retained, true)
            };
            if kg == 0 {
                return if start == 0 && d == 0 {
                    (0, false)
                } else {
                    fail(capture)
                };
            }
            let Some((eps, p, rank)) = self.cost_target(whole_k, codecs, d >= 2) else {
                return fail(capture);
            };
            let Some(limit) = (u32::MAX as u64).checked_sub(kg) else {
                return fail(capture);
            };
            if start > limit {
                return fail(capture);
            }
            let mut r = start;
            for i in 0..BASE_ITER_LIMIT {
                let e = r.saturating_sub(rs);
                let Some(n) = uc.checked_add(e) else {
                    return fail(capture);
                };
                if n > u32::MAX as u64 {
                    return fail(capture);
                }
                let (empirical, scale, samples) = self.span.tail_losses_now_details(
                    n,
                    eps * 0.5,
                    self.base_now_ns,
                    self.tracker.cfg.window_ns,
                );
                let iid = if p <= 0.9 {
                    iid_count_quantile(n, p, eps * 0.5)
                } else if n <= EXACT_MAX_K {
                    let (mut lo, mut hi) = (0, n);
                    while lo < hi {
                        let mid = (lo + hi) / 2;
                        if 1.0 - binomial_tail(n, 1.0 - p, n - mid) <= eps * 0.5 {
                            hi = mid;
                        } else {
                            lo = mid + 1;
                        }
                    }
                    lo
                } else {
                    let z = z_for_eps(eps * 0.5);
                    (n as f64 * p
                        + z * (n as f64 * p * (1.0 - p)).sqrt()
                        + ((z * z - 1.0) * (1.0 - 2.0 * p) / 6.0).max(0.0))
                    .ceil()
                    .min(n as f64) as u64
                };
                let selected = empirical.unwrap_or(0).max(iid).min(n);
                let Some(exposure) = ug.checked_add(e) else {
                    return fail(capture);
                };
                let speculative = exposure.min(selected).saturating_add(rank);
                let Some(want) = d.checked_add(speculative) else {
                    return fail(capture);
                };
                let next = r.max(want);
                if next > limit {
                    return fail(capture);
                }
                if next == r {
                    return (r, false);
                }
                r = next;
            }
            fail(capture)
        }
        fn budget_tail_impl(
            &self,
            kg: u64,
            start: u64,
            d: u64,
            rs: u64,
            ug: u64,
            eps_e: f64,
            eps_i: f64,
            uc: u64,
            mut capture: Option<&mut DemandCapture>,
        ) -> (u64, bool) {
            let mut r = start.min(kg);
            for _iteration in 0..BASE_ITER_LIMIT {
                let e = r.saturating_sub(rs);
                let n = uc.saturating_add(e);
                let (selected, _empirical, _iid, _scale, _samples) =
                    self.budget_count_details(n, eps_e, eps_i);
                let future = ug.saturating_add(e).min(selected);
                let want = r.max(d.saturating_add(2).saturating_add(future));
                let next = want.min(kg);
                if next == r {
                    return (r, want > kg);
                }
                r = next;
            }
            (kg, true)
        }
        fn budget_count_details(
            &self,
            n: u64,
            eps_e: f64,
            eps_i: f64,
        ) -> (u64, Option<u64>, u64, u16, u64) {
            if n == 0 {
                return (0, None, 0, 0, 0);
            }
            let c = &self.tracker.cfg;
            let prior = if self.span.seen < 4096 {
                c.initial_loss
            } else {
                c.min_loss
            };
            let (empirical, scale, samples) =
                self.span
                    .tail_losses_now_details(n, eps_e, self.base_now_ns, c.window_ns);
            let iid = iid_count_quantile(n, prior, eps_i);
            (
                empirical.unwrap_or(0).max(iid).min(n),
                empirical,
                iid,
                scale,
                samples,
            )
        }
        pub fn set_base_context(&mut self, now_ns: u64, rate_upps: u64, timeout_ns: Option<u64>) {
            self.base_now_ns = self.base_now_ns.max(now_ns);
            self.base_horizon = timeout_ns
                .map(|t| {
                    (rate_upps as u128 * t as u128)
                        .div_ceil(1_000_000_000_000_000)
                        .min(u64::MAX as u128) as u64
                })
                .filter(|&h| h > 0);
        }
        pub fn base_horizon(&self) -> Option<u64> {
            self.base_horizon
        }
        pub fn base_count_quantile(&self, n: u64, eps: f64) -> u64 {
            self.budget_count_details(n, eps, eps).0
        }
        pub fn base_initial_repairs(&self, kg: u64, eps: f64) -> (u64, bool) {
            let h = self.base_horizon.map_or(kg, |h| h.min(kg));
            let mut b = 2.min(kg);
            for _ in 0..BASE_ITER_LIMIT {
                let want =
                    b.max(2u64.saturating_add(self.base_count_quantile(h.saturating_add(b), eps)));
                let next = want.min(kg);
                if next == b {
                    return (b, want > kg);
                }
                b = next;
            }
            (kg, true)
        }
        pub fn base_tail_repairs(
            &self,
            kg: u64,
            start: u64,
            d: u64,
            rs: u64,
            ug: u64,
            eps: f64,
        ) -> (u64, bool) {
            self.budget_tail_impl(
                kg,
                start,
                d,
                rs,
                ug,
                eps,
                eps,
                self.span.unresolved_data_packets(),
                None,
            )
        }
        pub fn representative_ppm(&self) -> u32 {
            (self.repair_blocks(1000) * 1000).clamp(1, 1_000_000) as u32
        }
    }
}
pub mod target_validation {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, OnceLock};
    pub const PLAN_VERSION: &str = "frozen-target-v1";
    pub const FORECAST_SHA256: &str =
        "5e5081cd1ebdc9ddb78391fdb8f7eaaabdb74586bda86bbc6d590a238e153ef5";
    pub const MIX_SEED: u64 = 0x5354505f544d0001;
    pub const EVIDENCE_CAPACITY: usize = 4096;
    pub const MAX_PLAN_K: u32 = 32000;
    const fn adaptive_root_source_upper(total: usize) -> u64 {
        if total == 0 {
            return 0;
        }
        let units = total / crate::stp::ADAPTIVE_MIN_UNIT_LEN;
        let units = if units == 0 { 1 } else { units };
        (units + (total - units) / crate::stp::FEC_MIN_BLOCK_BYTES) as u64
    }
    const _: () = assert!(
        adaptive_root_source_upper(crate::stp::MAX_JUMBOGRAM_LEN) <= u32::MAX as u64,
        "the tail-plan k bound must fit u32 at this minimum TU"
    );
    pub(crate) const MAX_TAIL_PLAN_K: u32 =
        adaptive_root_source_upper(crate::stp::MAX_JUMBOGRAM_LEN) as u32;
    /// The shipped cohort profile: `(name, p, h, mix seed)`.
    const CONFIG: (&str, f64, f64, u64) = ("b20r20", 0.005739999999999967, 33.333333333333336, MIX_SEED);
    /// The shipped target policy `(p, h, e)`: base loss floor, horizon and exponent.
    const POLICY: (f64, f64, f64) = (0.001, 33.333333333333336, 1.);
    fn tv_override() -> Option<(f64, f64, f64)> {
        Some(POLICY)
    }
    /// Application-limited delivery evidence of a PQ connection: ACK-backed delivery samples,
    /// application-limited ones included, merged into windows of at least `W` ([`pq_app_window_ns`]);
    /// `level` is the highest such window rate in the current and previous hold periods (each
    /// `max(N_SUSTAIN SRTT, 1 s)`), cleared by any accepted congestion event. Delivered traffic is a
    /// lower bound on what the path carries, so while the sender is not backlogged the risk anchor is
    /// at least `level` ([`risk_anchor`]): steady sending the path has been delivering is not probing,
    /// even when a stale congestion-controller anchor is far lower.
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub(crate) struct AppEvidence {
        acc_units: u128,
        acc_span_ns: u64,
        cur: u64,
        prev: u64,
        period_start_ns: u64,
    }
    impl AppEvidence {
        pub(crate) fn level(&self) -> u64 {
            self.cur.max(self.prev)
        }
        pub(crate) fn sample(&mut self, now: u64, span_ns: u64, rate: u64, srtt_ns: u64) {
            let hold = srtt_ns.saturating_mul(N_SUSTAIN).max(1_000_000_000);
            if self.period_start_ns == 0 {
                self.period_start_ns = now.max(1);
            }
            while now.saturating_sub(self.period_start_ns) >= hold {
                self.prev = self.cur;
                self.cur = 0;
                self.period_start_ns = self.period_start_ns.saturating_add(hold);
                if now.saturating_sub(self.period_start_ns) >= hold {
                    self.prev = 0;
                    self.period_start_ns = now.max(1);
                }
            }
            if span_ns == 0 {
                return;
            }
            self.acc_units += u128::from(rate) * u128::from(span_ns);
            self.acc_span_ns = self.acc_span_ns.saturating_add(span_ns);
            if self.acc_span_ns >= pq_app_window_ns(srtt_ns) {
                let r = (self.acc_units / u128::from(self.acc_span_ns)).min(u128::from(u64::MAX)) as u64;
                self.cur = self.cur.max(r);
                self.acc_units = 0;
                self.acc_span_ns = 0;
            }
        }
        pub(crate) fn clear(&mut self, now: u64) {
            *self = AppEvidence { period_start_ns: now.max(1), ..Default::default() };
        }
        pub(crate) fn rescale(&mut self, old: u64, new: u64) {
            if new != 0 {
                let f = |x: u64| (u128::from(x) * u128::from(old) / u128::from(new)).min(u128::from(u64::MAX)) as u64;
                self.cur = f(self.cur);
                self.prev = f(self.prev);
            }
            self.acc_units = 0;
            self.acc_span_ns = 0;
        }
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    struct RiskSnapshot {
        rate: u64,
        anchor: u64,
        latest_rtt_ns: u64,
        min_rtt_ns: u64,
        qd_ref_ns: u64,
        mode: char,
        smoothed_rtt_ns: u64,
        latch_ns: Option<u64>,
        event_ns: Option<u64>,
        rand: RandState,
        rand_guard_until_ns: u64,
        /// The design-loss model (PROTOCOL.md, "Design loss and risk"), set by the first `risk_rate`: p from
        /// the rate and queue signals with the 1% floor and 15% cap, the risk anchor carrying the
        /// sustained-delivery ratchet and app evidence, no background-loss estimator. Both handshakes use it;
        /// `false` only in unit tests of the earlier IK risk ramp.
        design: bool,
        ratchet: RiskRatchet,
        evidence: AppEvidence,
        trace: crate::stp::RiskTraceInfo,
        /// PQ sender not backlogged (application-limited or idle): [`AppSend`] `(recent, allowed, tail)`, the measured data
        /// send rate including application-limited windows and the allowed rate, both capped to the
        /// planning rate. `None` when backlogged, delay-quieted, or IK. See [`root_send_rate`].
        app: Option<AppSend>,
        /// Last `risk_rate` call (PQ time accounting).
        acct_ns: u64,
        /// Last `STP_PQ_RISK_LOG` line.
        log_ns: u64,
    }
    /// Sustained lossless delivery a PQ connection must show before the risk anchor rises to it
    /// (PROTOCOL.md, "Design loss and risk", "Risk anchor ratchet"): `N_SUSTAIN` smoothed RTTs of
    /// continuous ACK-backed delivery at or above the level...
    pub(crate) const N_SUSTAIN: u64 = 20;
    /// ...and `N_QUIET` smoothed RTTs since the last accepted congestion event (or connection start).
    pub(crate) const N_QUIET: u64 = 50;
    const RATCHET_SAMPLES: usize = 32;
    /// The risk anchor ratchet of a PQ connection. Only the risk computation (repair planning, tail
    /// reserve, duplication) reads it; the congestion controller's rate curve never does.
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub(crate) struct RiskRatchet {
        /// Ratcheted level in the congestion controller's rate unit; 0 before the first rise.
        pub level: u64,
        /// Last accepted congestion event, or connection start; 0 until started.
        quiet_since_ns: u64,
        /// Start of the current run of unlimited delivery samples.
        run_start_ns: Option<u64>,
        /// Unlimited samples of the run, oldest first: (end, delivery rate). When full, the two oldest
        /// merge into one (later end, lower rate), which keeps the window minimum conservative.
        samples: [(u64, u64); RATCHET_SAMPLES],
        len: usize,
    }
    impl RiskRatchet {
        pub(crate) fn start(&mut self, now: u64) {
            if self.quiet_since_ns == 0 {
                self.quiet_since_ns = now.max(1);
            }
        }
        /// An accepted congestion event: the ratchet falls to the new anchor and the quiet period restarts.
        pub(crate) fn congestion(&mut self, now: u64, anchor: u64) {
            self.level = anchor;
            self.quiet_since_ns = now.max(1);
            self.restart();
        }
        fn restart(&mut self) {
            self.run_start_ns = None;
            self.len = 0;
        }
        /// Rescales the level to a new rate unit (TU change); the run restarts.
        pub(crate) fn rescale(&mut self, old: u64, new: u64) {
            if new != 0 {
                self.level = (u128::from(self.level) * u128::from(old) / u128::from(new)).min(u128::from(u64::MAX)) as u64;
            }
            self.restart();
        }
        /// One ACK-backed delivery-rate sample over `(now - span_ns, now]`. `limited`: the sender was
        /// application-limited (or otherwise not data-active) at some point of it, so the run restarts.
        /// Returns whether the level rose.
        pub(crate) fn sample(&mut self, now: u64, span_ns: u64, rate: u64, limited: bool, srtt_ns: u64) -> bool {
            if limited || span_ns == 0 || rate == 0 {
                self.restart();
                return false;
            }
            self.start(now);
            if self.run_start_ns.is_none() {
                self.run_start_ns = Some(now.saturating_sub(span_ns));
            }
            if self.len == RATCHET_SAMPLES {
                self.samples[1] = (self.samples[1].0, self.samples[0].1.min(self.samples[1].1));
                self.samples.copy_within(1.., 0);
                self.len -= 1;
            }
            self.samples[self.len] = (now, rate);
            self.len += 1;
            if srtt_ns == 0 {
                return false;
            }
            let cut = now.saturating_sub(N_SUSTAIN.saturating_mul(srtt_ns));
            let old = self.samples[..self.len].iter().take_while(|s| s.0 <= cut).count().min(self.len - 1);
            if old != 0 {
                self.samples.copy_within(old..self.len, 0);
                self.len -= old;
            }
            if self.run_start_ns.is_some_and(|t| t > cut)
                || now.saturating_sub(self.quiet_since_ns) < N_QUIET.saturating_mul(srtt_ns)
            {
                return false;
            }
            let l = self.samples[..self.len].iter().map(|s| s.1).min().unwrap_or(0);
            if l > self.level {
                self.level = l;
                return true;
            }
            false
        }
    }
    #[cfg(test)]
    mod risk_ratchet_tests {
        use super::{RiskRatchet, N_QUIET, N_SUSTAIN};
        const RTT: u64 = 1_000_000;
        const T0: u64 = 1_000_000_000;
        /// Feeds one per-RTT sample ending at `T0 + k` RTTs; returns the level after it.
        fn at(r: &mut RiskRatchet, k: u64, rate: u64, limited: bool) -> u64 {
            r.sample(T0 + k * RTT, RTT, rate, limited, RTT);
            r.level
        }
        fn started() -> RiskRatchet {
            let mut r = RiskRatchet::default();
            r.start(T0);
            r
        }
        #[test]
        fn fec_ratchet_rises_only_after_sustain_and_quiet() {
            assert_eq!((N_SUSTAIN, N_QUIET), (20, 50));
            let mut r = started();
            // Continuous delivery at >= 100 (minimum 100) from the start: 20 RTTs of it are not enough
            // until 50 RTTs have passed since the start.
            for k in 1..N_QUIET {
                assert_eq!(at(&mut r, k, if k % 2 == 0 { 100 } else { 120 }, false), 0, "k={k}");
            }
            assert_eq!(at(&mut r, N_QUIET, 120, false), 100, "L is the window minimum, not the mean");
            // Quiet long satisfied: a higher level needs 20 full RTTs at it.
            for k in N_QUIET + 1..N_QUIET + N_SUSTAIN {
                let level = at(&mut r, k, 200, false);
                assert!((100..=120).contains(&level), "k={k} level={level}");
            }
            assert_eq!(at(&mut r, N_QUIET + N_SUSTAIN, 200, false), 200);
            // Upward only: lower delivery never lowers it.
            assert_eq!(at(&mut r, N_QUIET + N_SUSTAIN + 1, 50, false), 200);
        }
        #[test]
        fn fec_ratchet_dip_restarts_window() {
            let mut r = started();
            for k in 1..=N_QUIET {
                at(&mut r, k, 100, false);
            }
            assert_eq!(r.level, 100);
            let dip = N_QUIET + 11;
            for k in N_QUIET + 1..dip + N_SUSTAIN {
                let level = at(&mut r, k, if k == dip { 150 } else { 200 }, false);
                // Until the dip ages out, the window minimum is at most the dip.
                assert!(level <= 150, "k={k} level={level}");
            }
            assert_eq!(at(&mut r, dip + N_SUSTAIN, 200, false), 200);
        }
        #[test]
        fn fec_ratchet_app_limited_restarts_window() {
            let mut r = started();
            for k in 1..=N_QUIET {
                at(&mut r, k, 100, false);
            }
            let limited = N_QUIET + 11;
            // The application-limited sample breaks "continuously" although its rate is high.
            for k in N_QUIET + 1..limited + N_SUSTAIN {
                assert_eq!(at(&mut r, k, 200, k == limited), 100, "k={k}");
            }
            assert_eq!(at(&mut r, limited + N_SUSTAIN, 200, false), 200);
        }
        #[test]
        fn fec_ratchet_congestion_event_resets() {
            let mut r = started();
            for k in 1..=N_QUIET {
                at(&mut r, k, 300, false);
            }
            assert_eq!(r.level, 300);
            let event = N_QUIET + 5;
            r.congestion(T0 + event * RTT, 50);
            assert_eq!(r.level, 50, "the ratchet falls to the new cc anchor");
            // 20 RTTs of sustained delivery are not enough until 50 RTTs after the event.
            for k in event + 1..event + N_QUIET {
                assert_eq!(at(&mut r, k, 300, false), 50, "k={k}");
            }
            assert_eq!(at(&mut r, event + N_QUIET, 300, false), 300);
        }
        #[test]
        fn fec_ratchet_fine_samples_merge_conservatively() {
            // Samples much finer than an RTT overflow the ring; merging must keep the minimum.
            let mut r = started();
            let step = RTT / 10;
            let mut level = 0;
            for i in 1..=(N_QUIET * 10) {
                let rate = if i == N_QUIET * 10 - 100 { 70 } else { 100 };
                r.sample(T0 + i * step, step, rate, false, RTT);
                level = r.level;
            }
            assert_eq!(level, 70);
        }
    }
    fn risk_anchor(s: &RiskSnapshot) -> u64 {
        if s.design && s.anchor != 0 {
            let app = if s.app.is_some() { s.evidence.level() } else { 0 };
            s.anchor.max(s.ratchet.level).max(app)
        } else {
            s.anchor
        }
    }
    #[derive(Clone, Default)]
    pub(crate) struct RiskState(Arc<Mutex<RiskSnapshot>>);
    impl std::fmt::Debug for RiskState {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("RiskState { .. }")
        }
    }
    impl RiskState {
        pub(crate) fn same_connection(&self, other: &Self) -> bool {
            Arc::ptr_eq(&self.0, &other.0)
        }
    }
    fn risk_now_ns() -> u64 {
        static START: OnceLock<std::time::Instant> = OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos()
            .min((u64::MAX - 1) as u128) as u64
            + 1
    }
    fn refresh_latch(s: &mut RiskSnapshot) {
        update_latch(s, risk_config(), risk_now_ns());
    }
    /// `STP_PQ_RISK_LOG` set: PQ connections print `pqrisk` lines (p_rate, p_queue, p) to stderr, at most
    /// one per 20 ms. A measurement aid.
    fn pq_risk_log() -> bool {
        static LOG: OnceLock<bool> = OnceLock::new();
        *LOG.get_or_init(|| std::env::var_os("STP_PQ_RISK_LOG").is_some())
    }
    pub(crate) fn risk_rate(
        state: &RiskState,
        rate: u64,
        anchor: u64,
        mode: char,
        smoothed_rtt_ns: u64,
        app: Option<AppSend>,
    ) {
        let mut s = state.0.lock().unwrap();
        s.design = true;
        s.rate = rate;
        s.app = app;
        s.anchor = anchor;
        s.mode = mode;
        s.smoothed_rtt_ns = smoothed_rtt_ns;
        if s.design {
            s.ratchet.start(risk_now_ns());
        }
        s.trace.risk_anchor_upps = risk_anchor(&s);
        s.trace.ratchet_upps = s.ratchet.level;
        refresh_latch(&mut s);
        if s.design {
            // Time at the floor vs probing, and in rate/anchor bands, for traces. Gaps are capped at 100 ms.
            let now = risk_now_ns();
            let dt = if s.acct_ns == 0 { 0 } else { now.saturating_sub(s.acct_ns).min(100_000_000) };
            s.acct_ns = now;
            let (p, p_rate, p_queue) = pq_p(&s);
            if p > P_FLOOR_PQ {
                s.trace.probe_ns += dt;
            } else {
                s.trace.floor_ns += dt;
            }
            let band = [P_FLOOR_PQ, 0.02, 0.05, 0.10, 0.125, PHI_PQ - 1e-9].iter().position(|&b| p <= b).unwrap_or(6);
            s.trace.ratio_band_ns[band] += dt;
            s.trace.p_ppm_us += (p * 1e6) as u64 * (dt / 1000);
            let qd = s.latest_rtt_ns.saturating_sub(s.min_rtt_ns);
            let qb = if s.qd_ref_ns == 0 {
                5
            } else {
                let x = qd as f64 / s.qd_ref_ns as f64;
                [0.25, 0.5, 0.75, 1.0].iter().position(|&b| x < b).unwrap_or(4)
            };
            s.trace.qd_band_ns[qb] += dt;
            s.trace.last_p_rate_ppm = (p_rate * 1e6) as u64;
            s.trace.last_p_queue_ppm = (p_queue * 1e6) as u64;
            if pq_risk_log() && now.saturating_sub(s.log_ns) >= 20_000_000 {
                s.log_ns = now;
                let anchor = risk_anchor(&s);
                eprintln!(
                    "pqrisk t_ms={} p_rate={:.4} p_queue={:.4} p={:.4} ratio={:.3} dup={}",
                    now / 1_000_000,
                    p_rate,
                    p_queue,
                    p,
                    if anchor == 0 { 0. } else { s.rate as f64 / anchor as f64 },
                    u8::from(p >= PQ_DUP_P || s.latch_ns.is_some())
                );
            }
        }
    }
    /// A closed ACK-backed delivery window of a PQ connection: `rate` over `span_ns`, `limited` when the
    /// sender was not data-active during it.
    pub(crate) fn risk_delivery(state: &RiskState, span_ns: u64, rate: u64, limited: bool) {
        let mut s = state.0.lock().unwrap();
        if !s.design {
            return;
        }
        let srtt = s.smoothed_rtt_ns;
        s.evidence.sample(risk_now_ns(), span_ns, rate, srtt);
        if s.ratchet.sample(risk_now_ns(), span_ns, rate, limited, srtt) {
            s.trace.ratchet_rises += 1;
        }
        s.trace.ratchet_samples += 1;
        s.trace.ratchet_limited_samples += u64::from(limited);
        s.trace.ratchet_upps = s.ratchet.level;
        s.trace.risk_anchor_upps = risk_anchor(&s);
        refresh_latch(&mut s);
    }
    /// Any accepted congestion event at `anchor` (the new congestion-controller anchor).
    pub(crate) fn risk_event(state: &RiskState, anchor: u64) {
        let mut s = state.0.lock().unwrap();
        if !s.design {
            return;
        }
        s.ratchet.congestion(risk_now_ns(), anchor);
        s.evidence.clear(risk_now_ns());
        s.trace.ratchet_resets += 1;
        s.trace.ratchet_upps = s.ratchet.level;
        refresh_latch(&mut s);
    }
    /// The rate unit changed (TU): the ratchet level follows the anchor's rescale.
    pub(crate) fn risk_rescale(state: &RiskState, old: u64, new: u64) {
        let mut s = state.0.lock().unwrap();
        s.ratchet.rescale(old, new);
        s.evidence.rescale(old, new);
        s.trace.ratchet_upps = s.ratchet.level;
    }
    pub(crate) fn risk_trace(state: &RiskState) -> crate::stp::RiskTraceInfo {
        state.0.lock().unwrap().trace
    }
    /// Records the risk admission of a new logical root.
    pub(crate) fn trace_root(state: &RiskState, a: &RiskAdmission) {
        let mut s = state.0.lock().unwrap();
        refresh_latch(&mut s);
        let dup = dup_config() && duplicate_from(*s, risk_config());
        let ppm = |x: f64| (x * 1e6).round().max(0.) as u64;
        let quiet = s.rate == 0;
        let t = &mut s.trace;
        t.roots += 1;
        t.last_risk_ppm = ppm(a.risk);
        t.last_ratio_ppm = ppm(a.rate_over_anchor);
        t.last_p_eff_ppm = ppm(a.p_eff);
        t.last_proactive = 0;
        t.last_tail = 0;
        t.last_dup = dup;
        t.risk_sum_ppm += t.last_risk_ppm;
        t.ratio_sum_ppm += t.last_ratio_ppm;
        t.p_eff_sum_ppm += t.last_p_eff_ppm;
        t.dup_roots += u64::from(dup);
        t.quiet_roots += u64::from(quiet);
        t.slow_roots += u64::from(a.slow);
    }
    /// Records proactive repairs planned at a unit's first admission (summed into its root).
    pub(crate) fn trace_proactive(state: &RiskState, proactive: u64) {
        let t = &mut state.0.lock().unwrap().trace;
        t.last_proactive += proactive;
        t.proactive_sum += proactive;
    }
    /// Records a root's end-of-message tail reserve (repairs added).
    pub(crate) fn trace_tail(state: &RiskState, added: u64) {
        let t = &mut state.0.lock().unwrap().trace;
        t.last_tail += added;
        t.tail_sum += added;
    }
    pub(crate) fn risk_rtt(state: &RiskState, sample_ns: u64, min_rtt_ns: u64) {
        let mut s = state.0.lock().unwrap();
        s.latest_rtt_ns = sample_ns;
        s.min_rtt_ns = min_rtt_ns;
        refresh_latch(&mut s);
    }
    pub(crate) fn risk_congestion(
        state: &RiskState,
        anchor: u64,
        rtt_ns: u64,
        guard_rtts: f64,
        recovery_rtts: u64,
        queue_signal: bool,
    ) {
        let mut s = state.0.lock().unwrap();
        refresh_latch(&mut s);
        s.anchor = anchor;
        s.event_ns = Some(risk_now_ns());
        if rand_config().is_some() {
            let now = s.event_ns.unwrap();
            rand_queue_guard(&mut s, queue_signal, now, rtt_ns, guard_rtts, recovery_rtts);
        }
        let qd = s.latest_rtt_ns.saturating_sub(s.min_rtt_ns);
        if qd != 0 {
            s.qd_ref_ns = qd;
        }
        refresh_latch(&mut s);
    }
    #[derive(Clone, Copy, Debug)]
    struct RandConfig {
        mult: f64,
        alpha: f64,
        max: f64,
    }
    fn rand_config() -> Option<RandConfig> {
        static RAND: OnceLock<RandConfig> = OnceLock::new();
        Some(*RAND.get_or_init(|| RandConfig {
            mult: 2.,
            alpha: -(-std::f64::consts::LN_2 / 4000.).exp_m1(),
            max: 0.05,
        }))
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    struct RandState {
        p: f64,
        bg_packets: u64,
        bg_lost: u64,
        p_base: f64,
    }
    impl RandState {
        fn observe(&mut self, cfg: Option<RandConfig>, background: bool, lost: bool) {
            let Some(c) = cfg else { return };
            if !background {
                return;
            }
            self.bg_packets = self.bg_packets.saturating_add(1);
            self.bg_lost = self.bg_lost.saturating_add(u64::from(lost));
            self.p += c.alpha * ((if lost { 1. } else { 0. }) - self.p);
        }
        fn base(self, c: RandConfig, floor: f64) -> f64 {
            (c.mult * self.p).max(floor).min(c.max)
        }
    }
    fn rand_queue_guard(
        s: &mut RiskSnapshot,
        queue_signal: bool,
        now: u64,
        rtt_ns: u64,
        guard_rtts: f64,
        recovery_rtts: u64,
    ) {
        if !queue_signal {
            return;
        }
        let duration = if rtt_ns == 0 {
            u64::MAX
        } else {
            (rtt_ns as f64 * guard_rtts.max(recovery_rtts as f64)) as u64
        };
        s.rand_guard_until_ns = s.rand_guard_until_ns.max(now.saturating_add(duration));
    }
    fn background_risk(s: RiskSnapshot, c: RiskConfig) -> f64 {
        let ramp = |x: f64, lo: f64, hi: f64| ((x - lo) / (hi - lo)).clamp(0., 1.);
        let cc = (s.anchor != 0).then(|| ramp(s.rate as f64 / s.anchor as f64, c.lo, c.hi));
        let queue = (s.qd_ref_ns != 0).then(|| {
            ramp(
                s.latest_rtt_ns.saturating_sub(s.min_rtt_ns) as f64 / s.qd_ref_ns as f64,
                c.lo2,
                c.hi2,
            )
        });
        match c.src {
            1 => cc.unwrap_or(0.),
            2 => queue.unwrap_or(0.),
            3 => cc.unwrap_or(0.).max(queue.unwrap_or(0.)),
            4 => match (cc, queue) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => a.or(b).unwrap_or(0.),
            },
            _ => unreachable!(),
        }
    }
    fn background_from(s: RiskSnapshot, cfg: Option<RiskConfig>, now: u64, outage: bool) -> bool {
        !outage && now > s.rand_guard_until_ns && cfg.is_none_or(|c| background_risk(s, c) == 0.)
    }
    pub(crate) fn rand_enabled() -> bool {
        rand_config().is_some()
    }
    pub(crate) fn rand_background(state: &RiskState, outage: bool) -> bool {
        if !rand_enabled() {
            return false;
        }
        let mut s = state.0.lock().unwrap();
        if s.design {
            // PQ has no background-loss estimator (constant P_FLOOR_PQ).
            return false;
        }
        refresh_latch(&mut s);
        background_from(*s, risk_config(), risk_now_ns(), outage)
    }
    pub(crate) fn rand_resolved(state: &RiskState, background: bool, lost: bool) {
        if !background {
            return;
        }
        let mut s = state.0.lock().unwrap();
        s.rand.observe(rand_config(), background, lost);
    }
    pub(crate) fn rand_counters(state: &RiskState) -> (u64, u64, u64, u64) {
        if !rand_enabled() {
            return (0, 0, 0, 0);
        }
        let r = state.0.lock().unwrap().rand;
        (
            r.bg_packets,
            r.bg_lost,
            (r.p * 1e6).round() as u64,
            (r.p_base * 1e6).round() as u64,
        )
    }
    fn rand_admission_from(
        s: RiskSnapshot,
        cfg: Option<RiskConfig>,
        base: f64,
        rand: Option<RandConfig>,
    ) -> RiskAdmission {
        let Some(c) = rand else {
            return admission_from(s, cfg, base);
        };
        let p_base = s.rand.base(c, base);
        let cfg = cfg.map(|c| RiskConfig {
            phi: c.phi.max(p_base),
            ..c
        });
        let mut a = admission_from(s, cfg, p_base);
        if cfg.is_none() {
            a.p_eff = p_base;
        }
        a.p_base = p_base;
        a
    }
    #[derive(Clone, Copy, Debug)]
    struct RiskConfig {
        src: u32,
        lo: f64,
        hi: f64,
        lo2: f64,
        hi2: f64,
        phi: f64,
        eps: Option<f64>,
        step: u32,
        hold: Option<(f64, f64)>,
    }
    const RISK_CONFIG: RiskConfig = RiskConfig {
        src: 4,
        lo: 0.98,
        hi: 1.02,
        lo2: 0.5,
        hi2: 0.7,
        phi: 0.1,
        eps: Some(0.002),
        step: 2,
        hold: Some((1., 10.)),
    };
    fn risk_config() -> Option<RiskConfig> {
        Some(RISK_CONFIG)
    }
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct RiskAdmission {
        pub risk: f64,
        pub p_eff: f64,
        pub rate_over_anchor: f64,
        pub queue_delay_us: f64,
        pub qd_ref_us: f64,
        pub mode: char,
        pub p_base: f64,
        /// PQ root sent well below the risk anchor by an application-limited sender: no loss is
        /// expected, so it plans only the repair floor ([`pq_floor_repairs`]) and no tail reserve
        /// ([`SLOW_FRACTION`]).
        pub slow: bool,
    }
    /// A PQ root is *slow* when the sender is not backlogged and the rate the root is actually sent at
    /// ([`root_send_rate`]) is at most this fraction of the risk anchor (PROTOCOL.md, "Design loss and
    /// risk", "Application-limited roots").
    pub(crate) const SLOW_FRACTION: f64 = 0.5;
    /// The largest root, in packets, whose own size counts as phase slack against application-limited
    /// delivery evidence (one 64 KiB message at a 1452-byte transfer unit).
    const PQ_APP_ROOT_SLACK: u64 = 48;
    /// The application-limited averaging window of a PQ sender, `W = max(2 SRTT, 50 ms)`: the recent
    /// send rate, a root's own rate ([`root_send_rate`]) and the application-limited delivery evidence
    /// ([`AppEvidence`]) are all measured over at least W, so a lone small root over a tiny SRTT is
    /// not mistaken for a probe.
    pub(crate) fn pq_app_window_ns(srtt_ns: u64) -> u64 {
        const PQ_APP_WINDOW_MIN_NS: u64 = 50_000_000;
        srtt_ns.saturating_mul(2).max(PQ_APP_WINDOW_MIN_NS)
    }
    /// The rate a root of `packets` data packets is actually sent at by a non-backlogged PQ sender:
    /// its own packets spread over the horizon `H = max(packets / allowed, W)` (the time it takes at
    /// the allowed pace, at least the window `W = max(2 SRTT, 50 ms)`, [`pq_app_window_ns`]), on top of
    /// the recent send rate over W, capped to the allowed rate. A root that by itself needs at least W
    /// at the allowed pace is sent at the allowed rate, exactly as before. Rates are in the congestion
    /// controller's unit (10^-6 packets/s).
    pub(crate) fn root_send_rate(tail: &[f64; 17], allowed: u64, packets: u64, srtt_ns: u64) -> u64 {
        const UNIT_NS: f64 = 1e15; // rate unit x ns per second
        if allowed == 0 {
            return 0;
        }
        let w = pq_app_window_ns(srtt_ns) as f64;
        let pace_ns = packets as f64 * UNIT_NS / allowed as f64;
        let h_ns = pace_ns.max(w).max(1.);
        // Packets already sent in the part of the window before this root, (now + pace - H, now].
        let x = ((h_ns - pace_ns) / w * 16.).clamp(0., 16.);
        let (i, f) = (x.floor() as usize, x.fract());
        let prior = if i >= 16 { tail[16] } else { tail[i] + f * (tail[i + 1] - tail[i]) };
        (((prior + packets as f64) * UNIT_NS / h_ns) as u64).min(allowed)
    }
    /// A PQ sender's recent send history while not backlogged: `(recent, allowed, tail)`, the send rate
    /// over the window W and the allowed rate (congestion-controller unit), and `tail[k]`, the data
    /// packets sent in the last `k W / 16` ([`pq_app_window_ns`]).
    pub(crate) type AppSend = (u64, u64, [f64; 17]);
    fn raw_risk(s: RiskSnapshot, c: RiskConfig) -> f64 {
        if s.design {
            return pq_risk_of(pq_p(&s).0);
        }
        let anchor = risk_anchor(&s);
        let ratio = if anchor == 0 {
            0.
        } else {
            s.rate as f64 / anchor as f64
        };
        let ramp = |x: f64, lo: f64, hi: f64| ((x - lo) / (hi - lo)).clamp(0., 1.);
        let cc = if s.anchor == 0 {
            1.
        } else {
            ramp(ratio, c.lo, c.hi)
        };
        let qd = s.latest_rtt_ns.saturating_sub(s.min_rtt_ns);
        let queue = if s.qd_ref_ns == 0 {
            cc
        } else {
            ramp(qd as f64 / s.qd_ref_ns as f64, c.lo2, c.hi2)
        };
        match c.src {
            1 => cc,
            2 => queue,
            3 => cc.max(queue),
            4 => cc.min(queue),
            _ => unreachable!(),
        }
    }
    fn update_latch(s: &mut RiskSnapshot, cfg: Option<RiskConfig>, now: u64) {
        let Some(c) = cfg else { return };
        let Some((h, m)) = c.hold else { return };
        if let Some(start) = s.latch_ns {
            let event = s.event_ns.filter(|&t| t > start);
            let expired = s.smoothed_rtt_ns != 0
                && match event {
                    Some(t) => now.saturating_sub(t) as f64 >= h * s.smoothed_rtt_ns as f64,
                    None => now.saturating_sub(start) as f64 >= m * s.smoothed_rtt_ns as f64,
                };
            if expired {
                s.latch_ns = None;
            }
        }
        if s.latch_ns.is_none() && step_hit(*s, c) {
            s.latch_ns = Some(now);
        }
    }
    /// The stepped trigger: IK raw risk 1; PQ design loss at or above [`PQ_DUP_P`].
    fn step_hit(s: RiskSnapshot, c: RiskConfig) -> bool {
        if s.design {
            pq_p(&s).0 >= PQ_DUP_P
        } else {
            raw_risk(s, c) >= 1.
        }
    }
    fn decision_risk(s: RiskSnapshot, c: RiskConfig, step: bool) -> f64 {
        let raw = raw_risk(s, c);
        if step {
            if step_hit(s, c) || (c.hold.is_some() && s.latch_ns.is_some()) {
                1.
            } else {
                0.
            }
        } else {
            raw
        }
    }
    fn admission_from(s: RiskSnapshot, cfg: Option<RiskConfig>, base: f64) -> RiskAdmission {
        let anchor = risk_anchor(&s);
        let ratio = if anchor == 0 {
            0.
        } else {
            s.rate as f64 / anchor as f64
        };
        let qd = s.latest_rtt_ns.saturating_sub(s.min_rtt_ns);
        let risk = cfg.map_or(0., |c| decision_risk(s, c, c.step == 1));
        RiskAdmission {
            p_base: 0.,
            risk,
            p_eff: cfg.map_or(0., |c| base + (c.phi - base) * risk),
            rate_over_anchor: ratio,
            queue_delay_us: qd as f64 / 1000.,
            qd_ref_us: s.qd_ref_ns as f64 / 1000.,
            mode: s.mode,
            slow: false,
        }
    }
    fn dup_config() -> bool {
        true
    }
    pub(crate) fn duplicate_at_risk(enabled: bool, risk: f64) -> bool {
        enabled && risk >= 1.
    }
    fn duplicate_from(s: RiskSnapshot, cfg: Option<RiskConfig>) -> bool {
        cfg.is_some_and(|c| duplicate_at_risk(true, decision_risk(s, c, c.step != 0)))
    }
    pub(crate) fn duplicate_now(state: &RiskState) -> bool {
        if !dup_config() {
            return false;
        }
        let cfg = risk_config();
        let mut s = state.0.lock().unwrap();
        refresh_latch(&mut s);
        duplicate_from(*s, cfg)
    }
    /// Risk admission of a new root of `root_packets` data packets (source packets of the whole root).
    pub(crate) fn risk_admission(state: &RiskState, root_packets: u64) -> RiskAdmission {
        let cfg = risk_config();
        let rand = rand_config();
        let base = if cfg.is_some() || rand.is_some() {
            tv_override().unwrap().0
        } else {
            0.
        };
        let mut s = state.0.lock().unwrap();
        refresh_latch(&mut s);
        let mut view = *s;
        let mut slow = false;
        if let Some((_, allowed, tail)) = s.app {
            view.rate = root_send_rate(&tail, allowed, root_packets, s.smoothed_rtt_ns);
            // Granularity: a steady sender's count of roots in a window of W shifts by one root with the
            // phase, so measured against the delivered evidence a steady flow reads up to one root high.
            // Allow one root (at most PQ_APP_ROOT_SLACK packets) over its horizon on top of evidence.
            let level = view.evidence.level();
            if level != 0 && allowed != 0 {
                let w = pq_app_window_ns(s.smoothed_rtt_ns) as f64;
                let h = (root_packets as f64 * 1e15 / allowed as f64).max(w);
                let slack = (root_packets.min(PQ_APP_ROOT_SLACK) as f64 * 1e15 / h) as u64;
                view.evidence.cur = level.saturating_add(slack);
            }
            let anchor = risk_anchor(&s);
            slow = s.anchor != 0 && anchor != 0 && view.rate as f64 <= SLOW_FRACTION * anchor as f64;
        }
        if s.design {
            // PQ: no background-loss estimator; p from the rate and queue signals.
            let mut a = pq_admission(view);
            a.slow = slow;
            if pq_risk_log() {
                eprintln!(
                    "pqadm k={root_packets} app={:?} root_rate={} cc_anchor={} ratchet={} evidence={} srtt_us={} qd_us={} qd_ref_us={} p={:.4}",
                    s.app.map(|(r, a, t)| (r, a, t[16] as u64)),
                    view.rate,
                    s.anchor,
                    s.ratchet.level,
                    s.evidence.level(),
                    s.smoothed_rtt_ns / 1000,
                    s.latest_rtt_ns.saturating_sub(s.min_rtt_ns) / 1000,
                    s.qd_ref_ns / 1000,
                    a.p_eff
                );
            }
            return a;
        }
        let a = rand_admission_from(view, cfg, base, rand);
        if rand.is_some() {
            s.rand.p_base = a.p_base;
        }
        a
    }
    /// Bounds of a PQ repair-planning slice, in bytes (PROTOCOL.md, "PQ repair curve").
    pub(crate) const PQ_SLICE_MIN_BYTES: u64 = 64 << 10;
    pub(crate) const PQ_SLICE_MAX_BYTES: u64 = 1 << 20;
    /// Source symbols of the next PQ planning slice: one smoothed RTT at the current rate, within
    /// `PQ_SLICE_MIN_BYTES..=PQ_SLICE_MAX_BYTES` (`PQ_SLICE_MAX_BYTES` while the rate or RTT is unknown),
    /// at least one symbol.
    pub(crate) fn pq_slice_symbols(state: &RiskState, symbol_bytes: u64) -> u32 {
        let s = *state.0.lock().unwrap();
        let bytes = if s.rate == 0 || s.smoothed_rtt_ns == 0 {
            PQ_SLICE_MAX_BYTES
        } else {
            let rtt = s.rate as f64 * s.smoothed_rtt_ns as f64 / 1e15 * symbol_bytes as f64;
            (rtt as u64).clamp(PQ_SLICE_MIN_BYTES, PQ_SLICE_MAX_BYTES)
        };
        bytes.div_ceil(symbol_bytes.max(1)).clamp(1, u64::from(u32::MAX)) as u32
    }
    fn tail_config() -> Option<f64> {
        Some(3.)
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub(crate) struct TailPlan {
        pub risk: f64,
        pub k: u32,
        pub added: u32,
    }
    fn tail_from(
        k: u32,
        remaining: u32,
        selector: u32,
        profile: &str,
        mix_draw: u64,
        s: RiskSnapshot,
        rtt_ns: u64,
        cfg: Option<RiskConfig>,
        tail: Option<f64>,
        root_base: f64,
        pq: bool,
        sym_bytes: u32,
    ) -> Result<TailPlan, String> {
        let Some(t) = tail else {
            return Ok(TailPlan::default());
        };
        let c = cfg.ok_or("tail requires risk")?;
        if pq {
            // PQ: the same p and repair curve over the tail's kt symbols at their root offset; the root's
            // still unsent repairs count against it (no stacking).
            if k > MAX_TAIL_PLAN_K || !t.is_finite() || t <= 0. {
                return Err("unsupported tail exposure/root base".into());
            }
            let a = pq_admission(s);
            let kt = ((s.rate as f64 / 1_000_000.) * (rtt_ns as f64 / 1e9) * t).ceil().min(k as f64) as u32;
            let tail_draw = draw(mix_draw ^ 0x5441494c5f525356);
            let reserve = if kt == 0 {
                0
            } else {
                let sym = u64::from(sym_bytes.max(1));
                let mut e = pq_curve(kt, a.p_eff, u64::from(k - kt) * sym, u64::from(kt) * sym);
                if kt > PQ_BLEND_K.0 {
                    let eps = plan_with_policy_max(kt, selector, profile, tail_draw, Some((a.p_eff, c.eps)), tv_override(), MAX_TAIL_PLAN_K, true)?;
                    e = pq_blend(kt, e, plan_mean(&eps));
                }
                pq_resolve(kt, e, tail_draw).proactive
            };
            return Ok(TailPlan { risk: a.risk, k: kt, added: reserve.saturating_sub(remaining) });
        }
        if k > MAX_TAIL_PLAN_K
            || !t.is_finite()
            || t <= 0.
            || !root_base.is_finite()
            || !(0. ..1.).contains(&root_base)
        {
            return Err("unsupported tail exposure/root base".into());
        }
        let a = if s.design {
            // Design-loss model: the tail plans at the current p (no root base).
            pq_admission(s)
        } else if root_base > 0. {
            admission_from(
                s,
                Some(RiskConfig {
                    phi: c.phi.max(root_base),
                    ..c
                }),
                root_base,
            )
        } else {
            admission_from(s, Some(c), tv_override().map_or(0.005, |o| o.0))
        };
        let kt = ((s.rate as f64 / 1_000_000.) * (rtt_ns as f64 / 1e9) * t)
            .ceil()
            .min(k as f64) as u32;
        let tail_draw = draw(mix_draw ^ 0x5441494c5f525356);
        let reserve = if kt == 0 {
            0
        } else if kt <= MAX_PLAN_K {
            plan_for_risk(kt, selector, profile, tail_draw, a, Some(c), pq)?.proactive
        } else {
            plan_with_policy_max(
                kt,
                selector,
                profile,
                tail_draw,
                Some((a.p_eff, c.eps)),
                tv_override(),
                MAX_TAIL_PLAN_K,
                pq,
            )
            ?
            .proactive
        };
        Ok(TailPlan {
            risk: a.risk,
            k: kt,
            added: reserve.saturating_sub(remaining),
        })
    }
    pub(crate) fn tail_plan(
        state: &RiskState,
        k: u32,
        remaining: u32,
        selector: u32,
        mix_draw: u64,
        root_base: f64,
        pq: bool,
        sym_bytes: u32,
    ) -> Result<TailPlan, String> {
        let tail = tail_config();
        if tail.is_none() {
            return Ok(TailPlan::default());
        }
        let mut s = state.0.lock().unwrap();
        refresh_latch(&mut s);
        let rtt = s.smoothed_rtt_ns;
        tail_from(
            k,
            remaining,
            selector,
            configuration().0,
            mix_draw,
            *s,
            rtt,
            risk_config(),
            tail,
            root_base,
            pq,
            sym_bytes,
        )
    }
    pub fn configuration() -> (&'static str, f64, f64, u64) {
        CONFIG
    }
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub struct Plan {
        pub k: u32,
        pub proactive: u32,
        pub lower: u32,
        pub upper: u32,
        pub upper_probability: f64,
        pub mix_threshold: u64,
        pub mix_draw: u64,
    }
    pub fn draw(sequence: u64) -> u64 {
        let mut z = MIX_SEED.wrapping_add(sequence.wrapping_mul(0x9e3779b97f4a7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn delivery(k: u32, r: u32, p: f64) -> f64 {
        let n = k + r;
        let mode = (((n + 1) as f64 * p).floor() as u32).min(n);
        let mut total = 1.;
        let mut good = if mode <= r { 1. } else { 0. };
        let mut mass = 1.;
        for i in (1..=mode).rev() {
            mass *= i as f64 / (n - i + 1) as f64 * (1. - p) / p;
            total += mass;
            if i - 1 <= r {
                good += mass;
            }
        }
        mass = 1.;
        for i in mode..n {
            mass *= (n - i) as f64 / (i + 1) as f64 * p / (1. - p);
            total += mass;
            if i < r {
                good += mass;
            }
        }
        (good / total).clamp(0., 1.)
    }
    fn tail_delivery(k: u32, r: u32, p: f64) -> (f64, u32) {
        let n = k + r;
        let mode = (((n + 1) as f64 * p).floor() as u32).min(n);
        let mut total = 1.;
        let mut good = if mode <= r { 1. } else { 0. };
        let mut terms = 1;
        let mut mass = 1.;
        let mut i = mode;
        while i > 0 {
            let q = i as f64 / (n - i + 1) as f64 * (1. - p) / p;
            if q < 1. && mass * q / (1. - q) <= f64::EPSILON * 0.25 * total {
                break;
            }
            mass *= q;
            i -= 1;
            terms += 1;
            total += mass;
            if i <= r {
                good += mass;
            }
        }
        mass = 1.;
        i = mode;
        while i < n {
            let q = (n - i) as f64 / (i + 1) as f64 * p / (1. - p);
            if q < 1. && mass * q / (1. - q) <= f64::EPSILON * 0.25 * total {
                break;
            }
            mass *= q;
            i += 1;
            terms += 1;
            total += mass;
            if i <= r {
                good += mass;
            }
        }
        ((good / total).clamp(0., 1.), terms)
    }
    pub fn frozen_plan(k: u32, selector: u32, profile: &str, mix_draw: u64) -> Result<Plan, String> {
        plan_with_loss(k, selector, profile, mix_draw, None, false)
    }
    pub(crate) fn plan_at_admission(
        k: u32,
        selector: u32,
        profile: &str,
        mix_draw: u64,
        a: RiskAdmission,
        pq: bool,
    ) -> Result<Plan, String> {
        if risk_config().is_none() && rand_enabled() {
            return plan_with_loss(k, selector, profile, mix_draw, Some((a.p_eff, None)), pq);
        }
        plan_for_risk(k, selector, profile, mix_draw, a, risk_config(), pq)
    }
    fn plan_for_risk(
        k: u32,
        selector: u32,
        profile: &str,
        mix_draw: u64,
        a: RiskAdmission,
        cfg: Option<RiskConfig>,
        pq: bool,
    ) -> Result<Plan, String> {
        plan_with_loss(
            k,
            selector,
            profile,
            mix_draw,
            cfg.map(|c| (a.p_eff, c.eps)),
            pq,
        )
    }
    /// The derived draw resolving a PQ unit's fractional repair count.
    fn unit_draw(root_draw: u64, unit_offset: u32) -> u64 {
        draw(root_draw ^ 0x464c_4f4f_525f_5251 ^ u64::from(unit_offset))
    }
    fn validate_unit_extent(offset: u32, len: u32, total: u32) -> Result<(), String> {
        if len == 0 || total == 0 || offset.checked_add(len).is_none_or(|end| end > total) {
            return Err("invalid immutable unit extent".into());
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_at_unit_admission(
        k: u32,
        selector: u32,
        profile: &str,
        root_draw: u64,
        a: RiskAdmission,
        unit_offset: u32,
        unit_len: u32,
        root_total: u32,
        pq: bool,
    ) -> Result<Plan, String> {
        validate_unit_extent(unit_offset, unit_len, root_total)?;
        if !pq {
            return plan_at_unit_body(k, selector, profile, root_draw, a, unit_offset, unit_len, root_total, false);
        }
        // PQ: the repair curve at p, blended into the epsilon rule at large K (PROTOCOL.md, "PQ repair curve").
        if k == 0 || k > PQ_MAX_PLAN_K {
            return Err("unsupported frozen target K/selector".into());
        }
        let e = pq_curve(k, a.p_eff, u64::from(unit_offset), u64::from(unit_len));
        pq_unit_plan(k, selector, profile, root_draw, a, e, unit_offset, unit_len, root_total)
    }
    /// PQ unit planned slice by slice (PROTOCOL.md, "PQ repair curve"): `e` is the curve summed over the
    /// unit's slices, each at the p of its own start; `a.p_eff` is the source-weighted mean of those p,
    /// used for the epsilon rule's mean at large K. Called once, when the unit's last source is sent.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_at_unit_slices(
        k: u32,
        selector: u32,
        profile: &str,
        root_draw: u64,
        a: RiskAdmission,
        e: f64,
        unit_offset: u32,
        unit_len: u32,
        root_total: u32,
    ) -> Result<Plan, String> {
        validate_unit_extent(unit_offset, unit_len, root_total)?;
        if k == 0 || k > PQ_MAX_PLAN_K {
            return Err("unsupported frozen target K/selector".into());
        }
        pq_unit_plan(k, selector, profile, root_draw, a, e, unit_offset, unit_len, root_total)
    }
    #[allow(clippy::too_many_arguments)]
    fn pq_unit_plan(
        k: u32,
        selector: u32,
        profile: &str,
        root_draw: u64,
        a: RiskAdmission,
        mut e: f64,
        unit_offset: u32,
        unit_len: u32,
        root_total: u32,
    ) -> Result<Plan, String> {
        if k > PQ_BLEND_K.0 {
            let eps = plan_at_unit_body(k, selector, profile, root_draw, a, unit_offset, unit_len, root_total, true)?;
            e = pq_blend(k, e, plan_mean(&eps));
        }
        Ok(pq_resolve(k, e, unit_draw(root_draw, unit_offset)))
    }
    #[allow(clippy::too_many_arguments)]
    fn plan_at_unit_body(
        k: u32,
        selector: u32,
        profile: &str,
        root_draw: u64,
        a: RiskAdmission,
        unit_offset: u32,
        unit_len: u32,
        root_total: u32,
        pq: bool,
    ) -> Result<Plan, String> {
        if unit_len == root_total {
            return plan_at_admission(k, selector, profile, root_draw, a, pq);
        }
        let loss = risk_config()
            .map(|c| (a.p_eff, c.eps))
            .or_else(|| rand_config().map(|_| (a.p_eff, None)));
        let loss = unit_loss(
            profile,
            loss,
            unit_offset,
            unit_len,
            root_total,
            tv_override(),
        )?;
        let mix_draw = draw(root_draw ^ (0x554e495400000000 | u64::from(unit_offset)));
        plan_with_loss(k, selector, profile, mix_draw, Some(loss), pq)
    }
    pub(crate) fn adaptive_unit_packet_upper(
        k: u32,
        profile: &str,
        a: RiskAdmission,
        root_total: u32,
    ) -> Result<u32, String> {
        if k == 0 || k > MAX_PLAN_K {
            return Err("unsupported frozen target K/selector".into());
        }
        let loss = risk_config()
            .map(|c| (a.p_eff, c.eps))
            .or_else(|| rand_config().map(|_| (a.p_eff, None)));
        let (p, epsilon) = unit_loss(
            profile,
            loss,
            0,
            crate::stp::ADAPTIVE_MIN_UNIT_LEN as u32,
            root_total,
            tv_override(),
        )?;
        let epsilon = epsilon.ok_or("missing unit epsilon")?;
        let upper = reserve_upper(|r| delivery(k, r, p), epsilon, MAX_PLAN_K)?;
        k.checked_add(upper)
            .ok_or_else(|| "unit packet bound overflow".into())
    }
    fn reserve_upper(cdf: impl Fn(u32) -> f64, target: f64, max_k: u32) -> Result<u32, String> {
        let good = |r| 1. - cdf(r) <= target;
        let mut hi = 0;
        if !good(0) {
            hi = 1;
            while !good(hi) {
                hi = hi
                    .checked_mul(2)
                    .filter(|v| *v <= max_k)
                    .ok_or("unbounded frozen reserve")?;
            }
            let mut lo = 0;
            while lo + 1 < hi {
                let mid = (lo + hi) / 2;
                if good(mid) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
        }
        Ok(hi)
    }
    fn policy_parameters(
        profile: &str,
        policy: Option<(f64, f64, f64)>,
    ) -> Result<(f64, f64, f64), String> {
        match (policy, profile) {
            (Some(o), _) => Ok(o),
            (None, "g4") => Ok((0.04354000000000002, 333.33333333333337, 1.)),
            (None, "b20r20") => Ok((0.005739999999999967, 33.333333333333336, 1.)),
            _ => Err("unknown frozen profile".into()),
        }
    }
    fn unit_loss(
        profile: &str,
        loss: Option<(f64, Option<f64>)>,
        offset: u32,
        len: u32,
        total: u32,
        policy: Option<(f64, f64, f64)>,
    ) -> Result<(f64, Option<f64>), String> {
        validate_unit_extent(offset, len, total)?;
        let (base, h, e) = policy_parameters(profile, policy)?;
        let p = loss.map_or(base, |v| v.0);
        if !p.is_finite()
            || p <= 0.
            || p >= 1.
            || !h.is_finite()
            || h <= 0.
            || !e.is_finite()
            || e <= 0.
        {
            return Err("invalid unit admission loss/policy".into());
        }
        let root_k = adaptive_root_source_upper(total as usize);
        let root_epsilon = loss
            .and_then(|v| v.1)
            .unwrap_or_else(|| p / (1. + (root_k as f64 / h).powf(e)));
        let epsilon = root_epsilon * (len as f64 / total as f64);
        if !root_epsilon.is_finite()
            || root_epsilon <= 0.
            || root_epsilon > 1.
            || !epsilon.is_finite()
            || epsilon <= 0.
            || epsilon > 1.
        {
            return Err("invalid unit admission epsilon".into());
        }
        Ok((p, Some(epsilon)))
    }
    fn plan_with_loss(
        k: u32,
        selector: u32,
        profile: &str,
        mix_draw: u64,
        loss: Option<(f64, Option<f64>)>,
        pq: bool,
    ) -> Result<Plan, String> {
        plan_with_policy(k, selector, profile, mix_draw, loss, tv_override(), pq)
    }
    /// PQ design loss cap (IK keeps `RiskConfig::phi`, 0.1).
    pub(crate) const PHI_PQ: f64 = 0.15;
    /// PQ design loss floor: the constant base design loss of a PQ connection (no background estimator).
    pub(crate) const P_FLOOR_PQ: f64 = 0.01;
    /// PQ duplicates whole-frame datagrams (stepped risk 1, with the latch) at design loss at or above this.
    pub(crate) const PQ_DUP_P: f64 = 0.10;
    /// PQ queue signal: `PHI_PQ x ramp(qd / qd_ref, lo, hi)`.
    pub(crate) const PQ_QUEUE_RAMP: (f64, f64) = (0.5, 1.0);
    /// PQ no-repair zone: the first `PQ_FREE_BYTES_P / p` bytes of a root carry no repair (51,200 at 1%).
    pub(crate) const PQ_FREE_BYTES_P: f64 = 512.;
    /// PQ blend into the epsilon rule: weight 0 at K <= lo sources, 1 at K >= hi, log-linear between.
    pub(crate) const PQ_BLEND_K: (u32, u32) = (200, 1000);
    /// PQ design loss from the snapshot (PROTOCOL.md, "Design loss and risk", PQ part):
    /// `(p, p_rate, p_queue)`, `p = clamp(max(p_rate, p_queue), P_FLOOR_PQ, PHI_PQ)`,
    /// `p_rate = 1 - risk_anchor / rate_risk` above the anchor (PHI_PQ with no anchor yet), else 0;
    /// `p_queue = PHI_PQ x ramp(qd / qd_ref, PQ_QUEUE_RAMP)`, 0 with qd_ref unknown.
    fn pq_p(s: &RiskSnapshot) -> (f64, f64, f64) {
        let anchor = risk_anchor(s);
        let p_rate = if s.anchor == 0 || anchor == 0 {
            PHI_PQ
        } else if s.rate > anchor {
            1. - anchor as f64 / s.rate as f64
        } else {
            0.
        };
        let qd = s.latest_rtt_ns.saturating_sub(s.min_rtt_ns);
        let p_queue = if s.qd_ref_ns == 0 {
            0.
        } else {
            let (lo, hi) = PQ_QUEUE_RAMP;
            PHI_PQ * ((qd as f64 / s.qd_ref_ns as f64 - lo) / (hi - lo)).clamp(0., 1.)
        };
        (p_rate.max(p_queue).clamp(P_FLOOR_PQ, PHI_PQ), p_rate, p_queue)
    }
    /// PQ continuous risk, for traces and the shared admission fields: where p sits between floor and cap.
    fn pq_risk_of(p: f64) -> f64 {
        ((p - P_FLOOR_PQ) / (PHI_PQ - P_FLOOR_PQ)).clamp(0., 1.)
    }
    fn pq_admission(s: RiskSnapshot) -> RiskAdmission {
        let anchor = risk_anchor(&s);
        let (p, _, _) = pq_p(&s);
        RiskAdmission {
            p_base: P_FLOOR_PQ,
            risk: pq_risk_of(p),
            p_eff: p,
            rate_over_anchor: if anchor == 0 { 0. } else { s.rate as f64 / anchor as f64 },
            queue_delay_us: s.latest_rtt_ns.saturating_sub(s.min_rtt_ns) as f64 / 1000.,
            qd_ref_us: s.qd_ref_ns as f64 / 1000.,
            mode: s.mode,
            slow: false,
        }
    }
    /// PQ expected repairs of a unit of `k` sources covering root bytes `[offset, offset + len)` at design
    /// loss `p`: `E = p x (bytes of the unit past root offset 512 / p) / S`, `S = len / k`, i.e.
    /// `p x excess x k / len`.
    pub(crate) fn pq_curve(k: u32, p: f64, offset: u64, len: u64) -> f64 {
        if len == 0 {
            return 0.;
        }
        let free = PQ_FREE_BYTES_P / p;
        let excess = ((offset + len) as f64 - (offset as f64).max(free)).max(0.);
        p * excess * f64::from(k) / len as f64
    }
    /// Blends the curve `e` into the epsilon plan's mean `m` above `PQ_BLEND_K.0` sources:
    /// `e + w(k) max(0, m - e)`, `w = ln(k / lo) / ln(hi / lo)` clamped to [0, 1] (deterministic `ln_det`).
    pub(crate) fn pq_blend(k: u32, e: f64, m: f64) -> f64 {
        let (lo, hi) = PQ_BLEND_K;
        if k <= lo {
            return e;
        }
        let w = (ln_det(f64::from(k) / f64::from(lo)) / ln_det(f64::from(hi) / f64::from(lo))).clamp(0., 1.);
        e + w * (m - e).max(0.)
    }
    /// The mean of a Selector 2 plan.
    fn plan_mean(plan: &Plan) -> f64 {
        f64::from(plan.lower) + plan.upper_probability * f64::from(plan.upper - plan.lower)
    }
    /// A plan of `e` repairs in expectation, resolved by the draw `d`: `floor(e) + [d / 2^64 < frac(e)]`.
    pub(crate) fn pq_resolve(k: u32, e: f64, d: u64) -> Plan {
        let e = e.max(0.);
        let lower = e.floor() as u32;
        let frac = e - e.floor();
        let threshold = (frac * 18446744073709551616.).floor() as u64;
        let upper = if threshold == 0 { lower } else { lower + 1 };
        Plan {
            k,
            proactive: if d < threshold { upper } else { lower },
            lower,
            upper,
            upper_probability: if upper == lower { 1. } else { frac },
            mix_threshold: if upper == lower { u64::MAX } else { threshold },
            mix_draw: d,
        }
    }
    fn plan_with_policy(
        k: u32,
        selector: u32,
        profile: &str,
        mix_draw: u64,
        loss: Option<(f64, Option<f64>)>,
        policy: Option<(f64, f64, f64)>,
        pq: bool,
    ) -> Result<Plan, String> {
        let max_k = if pq { PQ_MAX_PLAN_K } else { MAX_PLAN_K };
        plan_with_policy_max(k, selector, profile, mix_draw, loss, policy, max_k, pq)
    }
    /// Largest K one PQ plan accepts: a whole PQ unit (`fec_pq::MAX_K`).
    pub(crate) const PQ_MAX_PLAN_K: u32 = crate::fec_pq::MAX_K as u32;
    /// PQ plans for K up to this use the full-sum bisection (as IK); it is faster there.
    const PQ_FULL_SUM_K: u32 = 12;
    const _: () = assert!(PQ_MAX_PLAN_K <= MAX_TAIL_PLAN_K);
    /// Natural log from IEEE basic operations only (no platform libm), for the PQ reserve
    /// search's starting point and secant steps. Accurate to about 1e-13; `x` must be > 0.
    fn ln_det(x: f64) -> f64 {
        let (mut x, mut e) = (x, 0i32);
        if x < f64::MIN_POSITIVE {
            x *= 18014398509481984.; // 2^54
            e -= 54;
        }
        let bits = x.to_bits();
        e += ((bits >> 52) & 0x7ff) as i32 - 1023;
        let mut m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
        if m > std::f64::consts::SQRT_2 {
            m *= 0.5;
            e += 1;
        }
        let s = (m - 1.) / (m + 1.);
        let s2 = s * s;
        let mut sum = 0.;
        for d in [19., 17., 15., 13., 11., 9., 7., 5., 3.] {
            sum = (sum + 1. / d) * s2;
        }
        2. * s * (1. + sum) + e as f64 * std::f64::consts::LN_2
    }
    /// PQ reserve search: the smallest r with `1 - tail_delivery(k, r, p) <= target`, r at most the
    /// largest power of two <= `max_k` (the same bound as `reserve_upper`), with the truncated CDF at
    /// r - 1 and r. Starts at a normal-approximation guess and refines by safeguarded secant steps on
    /// ln(miss) inside the bracket, so it evaluates the CDF a handful of times instead of ~2 log2 r.
    /// The result depends only on the exact predicate at the final bracket (r - 1 fails, r passes);
    /// the guess and steps use `ln_det`, IEEE basic operations only, so they are platform independent.
    fn pq_reserve(k: u32, p: f64, target: f64, max_k: u32) -> Result<(u32, f64, f64), String> {
        let cdf = |r| tail_delivery(k, r, p).0;
        let good = |d: f64| 1. - d <= target;
        let cap = 1u32 << (31 - max_k.max(1).leading_zeros());
        let d0 = cdf(0);
        if good(d0) {
            return Ok((0, d0, d0));
        }
        let lt = ln_det(target);
        // Normal guess: z with Q(z) ~ target (Q(z) ~ phi(z)/z), then r - p(k+r) = z sd(k+r).
        let mut z = (-2. * lt).sqrt();
        for _ in 0..2 {
            let v = 2. * (-lt - ln_det(z.max(1.)) - 0.9189385332046727);
            z = if v > 0. { v.sqrt() } else { 0. };
        }
        let kf = k as f64;
        let mut rg = kf * p / (1. - p);
        for _ in 0..2 {
            rg = (kf * p + z * ((kf + rg) * p * (1. - p)).sqrt()) / (1. - p);
        }
        let mut cand = if rg.is_finite() && rg < cap as f64 { (rg.ceil() as u32).max(1) } else { cap };
        let (mut lo, mut dlo) = (0u32, d0);
        let mut hi: Option<(u32, f64)> = None;
        // The last two evaluated points with a finite ln(miss), for the secant.
        let mut pts: [Option<(u32, f64)>; 2] = [None, None];
        let mut steps = 0;
        loop {
            let d = cdf(cand);
            let t = 1. - d;
            if good(d) {
                hi = Some((cand, d));
            } else {
                if cand == cap {
                    return Err("unbounded frozen reserve".into());
                }
                (lo, dlo) = (cand, d);
            }
            if t > 0. {
                pts = [pts[1], Some((cand, ln_det(t)))];
            }
            if let Some((h, dh)) = hi
                && h == lo + 1 {
                    return Ok((h, dlo, dh));
                }
            steps += 1;
            let top = hi.map_or(cap, |(h, _)| h - 1);
            let secant = match pts {
                [Some((r1, l1)), Some((r2, l2))] if steps <= 8 && l2 < l1 && r1 != r2 => {
                    let slope = (l2 - l1) / (r2 as f64 - r1 as f64);
                    let x = r2 as f64 + (lt - l2) / slope;
                    x.is_finite().then(|| x.ceil().clamp(0., u32::MAX as f64) as u32)
                }
                _ => None,
            };
            cand = match (secant, hi) {
                (Some(x), _) => x.clamp(lo + 1, top),
                // No usable secant: bisect the bracket, or double the offset until one exists.
                (None, Some((h, _))) => lo + (h - lo) / 2,
                (None, None) => lo.saturating_mul(2).clamp(lo + 1, cap),
            };
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn plan_with_policy_max(
        k: u32,
        selector: u32,
        profile: &str,
        mix_draw: u64,
        loss: Option<(f64, Option<f64>)>,
        policy: Option<(f64, f64, f64)>,
        max_k: u32,
        pq: bool,
    ) -> Result<Plan, String> {
        if max_k > MAX_TAIL_PLAN_K || k == 0 || k > max_k || !(1..=2).contains(&selector) {
            return Err("unsupported frozen target K/selector".into());
        }
        let (base, h, e) = policy_parameters(profile, policy)?;
        let p = loss.map_or(base, |v| v.0);
        if !p.is_finite() || p <= 0. || p >= 1. {
            return Err("invalid admission design loss".into());
        }
        let target = loss
            .and_then(|v| v.1)
            .unwrap_or_else(|| p / (1. + (k as f64 / h).powf(e)));
        if !target.is_finite() || target <= 0. || target > 1. || (max_k > MAX_PLAN_K && target == 1.) {
            return Err("invalid admission epsilon".into());
        }
        // PQ above PQ_FULL_SUM_K: the truncated-sum secant search. At and below it (and for IK
        // always) the original bisection, which is cheaper there than the search's setup.
        let (hi, dlo, dhi) = if pq && k > PQ_FULL_SUM_K {
            pq_reserve(k, p, target, max_k)?
        } else {
            let cdf = |r| {
                if k <= MAX_PLAN_K {
                    delivery(k, r, p)
                } else {
                    tail_delivery(k, r, p).0
                }
            };
            let hi = reserve_upper(cdf, target, max_k)?;
            (hi, cdf(hi.saturating_sub(1)), cdf(hi))
        };
        let lo = hi.saturating_sub(1);
        let w = if dhi > dlo {
            ((1. - target - dlo) / (dhi - dlo)).clamp(0., 1.)
        } else {
            0.
        };
        let threshold = (w * 18446744073709551616.).floor() as u64;
        let proactive = if selector == 1 || w == 1. || mix_draw < threshold {
            hi
        } else {
            lo
        };
        Ok(Plan {
            k,
            proactive,
            lower: lo,
            upper: hi,
            upper_probability: w,
            mix_threshold: threshold,
            mix_draw,
        })
    }
    pub(crate) fn active() -> bool {
        true
    }
    #[cfg(test)]
    mod plan_pq_tests {
        use super::*;
        /// The planning computation as it was before the PQ fast path (e91e408), verbatim.
        fn old_plan(
            k: u32,
            selector: u32,
            profile: &str,
            mix_draw: u64,
            loss: Option<(f64, Option<f64>)>,
            policy: Option<(f64, f64, f64)>,
            max_k: u32,
        ) -> Result<Plan, String> {
            if max_k > MAX_TAIL_PLAN_K || k == 0 || k > max_k || !(1..=2).contains(&selector) {
                return Err("unsupported frozen target K/selector".into());
            }
            let (base, h, e) = policy_parameters(profile, policy)?;
            let p = loss.map_or(base, |v| v.0);
            if !p.is_finite() || p <= 0. || p >= 1. {
                return Err("invalid admission design loss".into());
            }
            let target = loss
                .and_then(|v| v.1)
                .unwrap_or_else(|| p / (1. + (k as f64 / h).powf(e)));
            if !target.is_finite() || target <= 0. || target > 1. || (max_k > MAX_PLAN_K && target == 1.) {
                return Err("invalid admission epsilon".into());
            }
            let cdf = |r| {
                if k <= MAX_PLAN_K {
                    delivery(k, r, p)
                } else {
                    tail_delivery(k, r, p).0
                }
            };
            let hi = reserve_upper(cdf, target, max_k)?;
            let lo = hi.saturating_sub(1);
            let dlo = cdf(lo);
            let dhi = cdf(hi);
            let w = if dhi > dlo {
                ((1. - target - dlo) / (dhi - dlo)).clamp(0., 1.)
            } else {
                0.
            };
            let threshold = (w * 18446744073709551616.).floor() as u64;
            let proactive = if selector == 1 || w == 1. || mix_draw < threshold {
                hi
            } else {
                lo
            };
            Ok(Plan {
                k,
                proactive,
                lower: lo,
                upper: hi,
                upper_probability: w,
                mix_threshold: threshold,
                mix_draw,
            })
        }
        /// Full-sum reference for PQ: the old search with `delivery` (all n terms) at every k.
        fn full_sum_plan(k: u32, mix_draw: u64, p: f64, target: f64, max_k: u32) -> Plan {
            let cdf = |r| delivery(k, r, p);
            let hi = reserve_upper(cdf, target, max_k).unwrap();
            let lo = hi.saturating_sub(1);
            let (dlo, dhi) = (cdf(lo), cdf(hi));
            let w = if dhi > dlo { ((1. - target - dlo) / (dhi - dlo)).clamp(0., 1.) } else { 0. };
            let threshold = (w * 18446744073709551616.).floor() as u64;
            let proactive = if w == 1. || mix_draw < threshold { hi } else { lo };
            Plan { k, proactive, lower: lo, upper: hi, upper_probability: w, mix_threshold: threshold, mix_draw }
        }
        fn same(a: &Result<Plan, String>, b: &Result<Plan, String>) -> bool {
            match (a, b) {
                (Ok(a), Ok(b)) => a == b && a.upper_probability.to_bits() == b.upper_probability.to_bits(),
                (Err(a), Err(b)) => a == b,
                _ => false,
            }
        }
        const PROFILE: &str = CONFIG.0;
        const IK_K: [u32; 14] = [1, 2, 3, 8, 50, 117, 230, 1000, 1834, 5000, 16000, 25000, 31999, 32000];
        const PS: [f64; 7] = [0.001, 0.002, 0.005, 0.01, 0.03, 0.07, 0.1];
        const EPSES: [Option<f64>; 5] = [Some(0.002), Some(0.002 * 0.32), Some(2e-6), Some(1e-12), None];
        #[test]
        fn ik_plans_are_bit_identical_to_the_old_code() {
            let mut n = 0;
            for &k in &IK_K {
                for &p in &PS {
                    for &eps in &EPSES {
                        for sel in 1..=2 {
                            for d in [0u64, 1 << 63, u64::MAX, draw(k as u64)] {
                                let loss = Some((p, eps));
                                let new = plan_with_policy(k, sel, PROFILE, d, loss, tv_override(), false);
                                let old = old_plan(k, sel, PROFILE, d, loss, tv_override(), MAX_PLAN_K);
                                assert!(same(&new, &old), "k {k} p {p} eps {eps:?}: {new:?} vs {old:?}");
                                n += 1;
                            }
                        }
                    }
                }
            }
            // IK still rejects K > 32000 per plan; the IK tail path above 32000 is unchanged.
            for k in [32001, 40000, 60000] {
                let loss = Some((0.01, Some(0.002)));
                assert!(plan_with_policy(k, 2, PROFILE, 7, loss, tv_override(), false).is_err());
                let new = plan_with_policy_max(k, 2, PROFILE, 7, loss, tv_override(), MAX_TAIL_PLAN_K, false);
                let old = old_plan(k, 2, PROFILE, 7, loss, tv_override(), MAX_TAIL_PLAN_K);
                assert!(same(&new, &old), "tail k {k}");
            }
            assert!(n > 2000);
        }
        /// Literal pins of IK plans (computed by the e91e408 code), so a change to the shared
        /// helpers (`delivery`, `tail_delivery`, `reserve_upper`) is caught too.
        #[test]
        fn ik_plan_pins() {
            for (k, p, eps, lower, upper, threshold) in IK_PINS {
                let plan = plan_with_policy(k, 2, PROFILE, 0, Some((p, Some(eps))), tv_override(), false).unwrap();
                assert_eq!((plan.lower, plan.upper, plan.mix_threshold), (lower, upper, threshold), "k {k} p {p} eps {eps}");
            }
        }
        #[rustfmt::skip]
        const IK_PINS: [(u32, f64, f64, u32, u32, u64); 30] = [
            (2, 0.001, 0.002, 0, 0, 0),
            (2, 0.001, 2e-7, 1, 2, 17239124315844468736),
            (2, 0.01, 0.002, 0, 1, 16845052490531637248),
            (2, 0.01, 2e-7, 2, 3, 17739063656179064832),
            (2, 0.1, 0.002, 2, 3, 9678847199168729088),
            (2, 0.1, 2e-7, 6, 7, 15087614751791476736),
            (8, 0.001, 0.002, 0, 1, 13881285803761182720),
            (8, 0.001, 2e-7, 1, 2, 18405097253987469312),
            (8, 0.01, 0.002, 1, 2, 7972755494824045568),
            (8, 0.01, 2e-7, 3, 4, 17687667816269156352),
            (8, 0.1, 0.002, 4, 5, 12603406957485068288),
            (8, 0.1, 2e-7, 9, 10, 17622771938367694848),
            (230, 0.001, 0.002, 1, 2, 18212289617394634752),
            (230, 0.001, 2e-7, 4, 5, 18365122494653257728),
            (230, 0.01, 0.002, 7, 8, 7815569729902420992),
            (230, 0.01, 2e-7, 13, 14, 2994486038978237440),
            (230, 0.1, 0.002, 41, 42, 15576834781992122368),
            (230, 0.1, 2e-7, 56, 57, 16712785526674892800),
            (1834, 0.001, 0.002, 6, 7, 7251303222112370688),
            (1834, 0.001, 2e-7, 11, 12, 14084327069133379584),
            (1834, 0.01, 0.002, 31, 32, 12832406527328497664),
            (1834, 0.01, 2e-7, 43, 44, 16039637918567309312),
            (1834, 0.1, 0.002, 248, 249, 901602313581877888),
            (1834, 0.1, 2e-7, 284, 285, 9649303043579115520),
            (25000, 0.001, 0.002, 40, 41, 1722902880008586496),
            (25000, 0.001, 2e-7, 53, 54, 14461590813227253760),
            (25000, 0.01, 0.002, 299, 300, 4075596450567973888),
            (25000, 0.01, 2e-7, 337, 338, 1472377177443031296),
            (25000, 0.1, 0.002, 2938, 2939, 12139463905988055040),
            (25000, 0.1, 2e-7, 3063, 3064, 16470733097160929280),
        ];
        #[test]
        #[allow(clippy::approx_constant)]
        fn ln_det_matches_ln() {
            for x in [1e-300, 1e-20, 2e-6, 0.002, 0.3, 0.5, 0.7071, 1., 1.5, 2., 10., 1e10, 5e-324, 2.2e-308] {
                let (a, b) = (ln_det(x), x.ln());
                assert!((a - b).abs() <= 1e-12 * b.abs().max(1.), "{x}: {a} vs {b}");
            }
        }
        fn pq_grid_k() -> Vec<u32> {
            let mut ks: Vec<u32> = (2..=64).collect();
            let mut x = 64f64;
            while x < 60000. {
                x *= 1.09;
                ks.push((x as u32).min(60000));
            }
            ks.extend([230, 1834, 25000, 32000, 32001, 58254, 60000]);
            ks.sort();
            ks.dedup();
            ks
        }
        /// Difference between the PQ fast plan and the full-sum plan over a (k, p, ε) grid.
        /// Returns rows (p, cases, upper diffs, max |Δupper|, threshold diffs, max rel Δw, proactive diffs/draws).
        fn pq_diff(ks: &[u32], ps: &[f64], epses: &[f64], draws: u64) -> Vec<(f64, u64, u64, u32, u64, f64, u64, u64)> {
            let mut rows = Vec::new();
            for &p in ps {
                let mut row = (p, 0u64, 0u64, 0u32, 0u64, 0f64, 0u64, 0u64);
                for &k in ks {
                    for &eps in epses {
                        let new = plan_with_policy(k, 2, PROFILE, 0, Some((p, Some(eps))), tv_override(), true).unwrap();
                        let old = full_sum_plan(k, 0, p, eps, PQ_MAX_PLAN_K);
                        row.1 += 1;
                        if new.upper != old.upper {
                            row.2 += 1;
                            row.3 = row.3.max(new.upper.abs_diff(old.upper));
                        }
                        if new.mix_threshold != old.mix_threshold {
                            row.4 += 1;
                            let rel = (new.upper_probability - old.upper_probability).abs();
                            row.5 = row.5.max(rel);
                        }
                        for i in 0..draws {
                            let d = draw(i ^ (u64::from(k) << 32));
                            let pick = |pl: &Plan| if pl.upper_probability == 1. || d < pl.mix_threshold { pl.upper } else { pl.lower };
                            row.7 += 1;
                            if pick(&new) != pick(&old) {
                                row.6 += 1;
                            }
                        }
                    }
                }
                rows.push(row);
            }
            rows
        }
        #[test]
        fn pq_plan_matches_full_sum_up_to_rounding() {
            let ks = [2, 3, 8, 64, 230, 1834, 9000, 25000];
            // The secant search itself, also where plans use the full sum (k <= PQ_FULL_SUM_K).
            for k in 1..=64 {
                for p in [0.001, 0.005, 0.03, 0.1] {
                    for eps in [0.002, 2e-4, 2e-7, 1e-12] {
                        let full = full_sum_plan(k, 0, p, eps, PQ_MAX_PLAN_K);
                        let (hi, ..) = pq_reserve(k, p, eps, PQ_MAX_PLAN_K).unwrap();
                        assert!(hi.abs_diff(full.upper) <= 1, "k {k} p {p} eps {eps}: {hi} vs {}", full.upper);
                    }
                }
            }
            for r in pq_diff(&ks, &[0.001, 0.005, 0.03, 0.1], &[0.002, 2e-4, 2e-7], 16) {
                assert!(r.3 <= 1 && r.2 * 20 <= r.1, "{r:?}");
                assert!(r.5 < 1e-6, "{r:?}");
            }
        }
        #[test]
        #[ignore = "report: cargo test --release --lib plan_pq_tests::pq_diff_report -- --ignored --nocapture"]
        fn pq_diff_report() {
            let ks = pq_grid_k();
            let ps = [0.001, 0.0015, 0.002, 0.003, 0.005, 0.0075, 0.01, 0.015, 0.02, 0.03, 0.05, 0.07, 0.1];
            let epses = [0.002, 0.002 * 0.32, 0.002 * 0.01, 2e-6, 2e-9];
            println!("k values {} ({}..{}), eps {epses:?}, 64 draws per case", ks.len(), ks[0], ks[ks.len() - 1]);
            println!("p | cases | upper differs | max |d upper| | threshold differs | max |d w| | proactive differs / draws");
            for r in pq_diff(&ks, &ps, &epses, 64) {
                println!("{} | {} | {} | {} | {} | {:.3e} | {} / {}", r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7);
            }
        }
        #[test]
        fn pq_unit_above_32000_gets_a_proactive_plan() {
            let a = RiskAdmission { p_eff: 0.005, ..Default::default() };
            let (unit, total) = (32u32 << 20, 100u32 << 20);
            for k in [32001, 37450, 58254, 60000] {
                let plan = plan_at_unit_admission(k, 2, PROFILE, draw(1), a, 0, unit, total, true).unwrap();
                assert!(plan.lower > 0 && plan.proactive >= plan.lower, "k {k}: {plan:?}");
                assert!(plan_at_unit_admission(k, 2, PROFILE, draw(1), a, 0, unit, total, false).is_err());
            }
            assert!(plan_at_unit_admission(60001, 2, PROFILE, draw(1), a, 0, unit, total, true).is_err());
        }
        #[test]
        #[ignore = "bench: cargo test --release --lib plan_pq_tests::pq_plan_bench -- --ignored --nocapture"]
        fn pq_plan_bench() {
            use std::time::Instant;
            let total = 100u32 << 20;
            for p in [0.001, 0.005, 0.03, 0.1] {
                let a = RiskAdmission { p_eff: p, ..Default::default() };
                for (k, len) in [(2, 1000), (8, 4000), (16, 9000), (32, 18000), (64, 36000), (128, 72000), (230, 300_000), (1834, 2_600_000), (25000, 32 << 20), (60000, 32 << 20)] {
                    let len = len as u32;
                    let reps = if k >= 25000 { 20 } else { 200 };
                    let t = Instant::now();
                    let mut x = 0u64;
                    for i in 0..reps {
                        x += plan_at_unit_admission(k, 2, PROFILE, i, a, 0, len, total, true).unwrap().proactive as u64;
                    }
                    let new = t.elapsed().as_secs_f64() / reps as f64 * 1e6;
                    let loss = unit_loss(PROFILE, Some((p, Some(0.002))), 0, len, total, tv_override()).unwrap();
                    let t = Instant::now();
                    for i in 0..reps {
                        let max = if k > MAX_PLAN_K { MAX_TAIL_PLAN_K } else { MAX_PLAN_K };
                        x += old_plan(k, 2, PROFILE, i, Some(loss), tv_override(), max).unwrap().proactive as u64;
                    }
                    let old = t.elapsed().as_secs_f64() / reps as f64 * 1e6;
                    let ikt = Instant::now();
                    if k <= MAX_PLAN_K {
                        for i in 0..reps {
                            x += plan_at_unit_admission(k, 2, PROFILE, i, a, 0, len, total, false).unwrap().proactive as u64;
                        }
                    }
                    let ik = ikt.elapsed().as_secs_f64() / reps as f64 * 1e6;
                    println!("p {p} K {k}: old {old:.2} us, new PQ {new:.2} us, IK now {ik:.2} us ({x})");
                }
            }
        }
    }
    #[cfg(test)]
    mod smallrisk_tests {
        use super::*;
        const PPS: u64 = 1_000_000; // one packet per second in the rate unit
        const SRTT: u64 = 50_000_000;
        fn state(rate_pps: u64, anchor_pps: u64, app: Option<(u64, u64)>) -> RiskState {
            let st = RiskState::default();
            risk_rate(&st, rate_pps * PPS, anchor_pps * PPS, 'C', SRTT, app.map(|(r, a)| (r * PPS, a * PPS, steady(r, SRTT))));
            st
        }
        /// The send history of a sender steady at `pps` for at least W.
        fn steady(pps: u64, srtt: u64) -> [f64; 17] {
            let w = pq_app_window_ns(srtt) as f64 / 1e9;
            std::array::from_fn(|k| pps as f64 * w * k as f64 / 16.)
        }
        fn p_of(st: &RiskState) -> (f64, f64, f64) {
            pq_p(&st.0.lock().unwrap())
        }
        #[test]
        fn smallrisk_root_send_rate() {
            let near = |got: u64, want_pps: f64| (got as f64 / PPS as f64 - want_pps).abs() < 1.;
            // Steady 1500 pkt/s, W = 2 SRTT = 100 ms: a 3-packet root paced at 40k pkt/s (75 us) counts the
            // 99.925 ms of sending before it plus itself: 1500 pkt/s, not 1500 + its own 30.
            let r = root_send_rate(&steady(1500, SRTT), 40_000 * PPS, 3, SRTT);
            assert!(near(r, (1500. * 0.099925 + 3.) / 0.1), "{r}");
            // Tiny SRTT (loopback): W is at least 50 ms, so a lone 47-packet root is 940 pkt/s, not 117k.
            assert!(near(root_send_rate(&steady(0, 400_000), 137_000 * PPS, 47, 400_000), 940.));
            // Periodic 47-packet roots every 43 ms, last one 43 ms ago, W = 50 ms: paced at 2400 pkt/s (19.6 ms),
            // the window (now - 30.4 ms, now] holds none of it, so this root alone: 940 pkt/s.
            let mut tail = [0.; 17];
            for (k, t) in tail.iter_mut().enumerate() {
                *t = if k as f64 * 50. / 16. >= 43. { 47. } else { 0. };
            }
            assert!(near(root_send_rate(&tail, 2_400 * PPS, 47, 20_000_000), 940.));
            // A root needing more than W at the allowed pace is sent at the allowed rate.
            assert_eq!(root_send_rate(&steady(0, SRTT), 40_000 * PPS, 72_000, SRTT), 40_000 * PPS);
            assert_eq!(root_send_rate(&steady(5_000, SRTT), 8_600 * PPS, 720, 1_000_000), 8_600 * PPS);
            assert_eq!(root_send_rate(&steady(0, SRTT), 0, 3, SRTT), 0);
        }
        #[test]
        fn smallrisk_app_evidence() {
            // App-limited delivery at 1500 pkt/s raises the anchor of a non-backlogged sender only.
            let st = state(1500, 600, Some((1500, 40_000)));
            assert!((p_of(&st).0 - PHI_PQ).abs() < 1e-9);
            for _ in 0..10 {
                risk_delivery(&st, SRTT, 1500 * PPS, true);
            }
            {
                let s = st.0.lock().unwrap();
                assert_eq!(s.evidence.level(), 1500 * PPS);
                assert_eq!(risk_anchor(&s), 1500 * PPS);
                assert!((pq_p(&s).0 - P_FLOOR_PQ).abs() < 1e-12);
            }
            // Roots of a steady 1500 pkt/s flow the path has been delivering: the floor at any small size.
            for n in [3, 15, 47] {
                let a = risk_admission(&st, n);
                assert_eq!(a.p_eff, P_FLOOR_PQ, "{n} {a:?}");
            }
            // Bursts from idle still probe: 1 MiB (720 packets, paced 18 ms at 40k pkt/s, counted over
            // W = 100 ms: 7200 pkt/s) and 100 MiB (sent at the allowed rate) both sit at the cap over
            // an anchor of 600 and app-limited evidence of 1500 pkt/s.
            let idle = state(0, 600, Some((0, 40_000)));
            for _ in 0..10 {
                risk_delivery(&idle, SRTT, 1500 * PPS, true);
            }
            for n in [720, 72_000] {
                let a = risk_admission(&idle, n);
                assert_eq!(a.p_eff, PHI_PQ, "{n} {a:?}");
            }
            // Backlogged: the evidence does not apply; the anchor is the congestion controller's.
            risk_rate(&st, 1500 * PPS, 600 * PPS, 'C', SRTT, None);
            assert_eq!(risk_anchor(&st.0.lock().unwrap()), 600 * PPS);
            // An accepted congestion event clears it.
            risk_rate(&st, 1500 * PPS, 600 * PPS, 'C', SRTT, Some((1500 * PPS, 40_000 * PPS, steady(1500, SRTT))));
            risk_event(&st, 600 * PPS);
            assert_eq!(risk_anchor(&st.0.lock().unwrap()), 600 * PPS);
        }
        #[test]
        fn smallrisk_app_evidence_windows() {
            let mut e = AppEvidence::default();
            // Samples shorter than W merge: 50 ms at 100 and 50 ms at 300 -> one 100 ms window at 200.
            e.sample(1_000_000_000, 50_000_000, 100, SRTT);
            assert_eq!(e.level(), 0);
            e.sample(1_050_000_000, 50_000_000, 300, SRTT);
            assert_eq!(e.level(), 200);
            // A lower later window does not lower it; it expires after two idle hold periods.
            e.sample(1_200_000_000, 100_000_000, 50, SRTT);
            assert_eq!(e.level(), 200);
            e.sample(2_100_000_000, 0, 0, SRTT);
            assert_eq!(e.level(), 200);
            e.sample(3_100_000_000, 0, 0, SRTT);
            assert_eq!(e.level(), 0);
            // Rescale with the anchor.
            e.sample(3_200_000_000, 100_000_000, 400, SRTT);
            e.rescale(1, 2);
            assert_eq!(e.level(), 200);
        }
        #[test]
        fn smallrisk_pq_p_rate() {
            // At or below the anchor: the 1% floor. Above: 1 - A / rate, capped at 15%.
            for (rate, want) in [(7_000, 0.01), (10_000, 0.01), (10_200, 0.02 / 1.02), (10_500, 0.05 / 1.05), (11_000, 0.1 / 1.1), (11_500, 0.015 / 0.115), (12_500, 0.15), (20_000, 0.15)] {
                let (p, _, q) = p_of(&state(rate, 10_000, None));
                assert!((p - f64::max(want, 0.01)).abs() < 1e-9 && q == 0., "rate={rate} {p}");
            }
            // Startup (no anchor yet): the cap.
            let st = RiskState::default();
            risk_rate(&st, 10_000 * PPS, 0, 'S', SRTT, None);
            assert_eq!(p_of(&st).0, PHI_PQ);
            // Both handshakes use the design-loss model: at the anchor, the 1% floor (the earlier IK ramp
            // read raw risk 0.5 here).
            let st = RiskState::default();
            risk_rate(&st, 10_000 * PPS, 10_000 * PPS, 'C', SRTT, None);
            assert_eq!(p_of(&st).0, P_FLOOR_PQ);
        }
        #[test]
        fn smallrisk_pq_p_queue() {
            // A congestion event with 10 ms queue delay sets qd_ref = 10 ms. Then qd = 7.5 ms at the anchor:
            // p_queue = 0.15 x ramp(0.75; 0.5, 1) = 0.075.
            let st = RiskState::default();
            risk_rtt(&st, 60_000_000, 50_000_000);
            risk_congestion(&st, 10_000 * PPS, 50_000_000, 0., 0, false);
            risk_rtt(&st, 57_500_000, 50_000_000);
            risk_rate(&st, 10_000 * PPS, 10_000 * PPS, 'C', SRTT, None);
            let (p, r, q) = p_of(&st);
            assert!((q - 0.075).abs() < 1e-9 && r == 0. && p == q, "{p} {r} {q}");
        }
        #[test]
        fn smallrisk_app_limited_and_bursts() {
            // App-limited small messages are sent well below the anchor: the 1% floor, no repair below 50 KiB.
            let a = risk_admission(&state(1500, 10_000, Some((1500, 40_000))), 3);
            assert!(a.p_eff == P_FLOOR_PQ && a.risk == 0., "{a:?}");
            let plan = plan_at_unit_admission(3, 2, CONFIG.0, 1, a, 0, 4000, 4000, true).unwrap();
            assert_eq!((plan.proactive, plan.upper), (0, 0));
            // 100 MiB from idle: sent at the allowed rate, 4x the anchor: the cap.
            let a = risk_admission(&state(0, 10_000, Some((0, 40_000))), 72_000);
            assert_eq!(a.p_eff, PHI_PQ, "{a:?}");
            // Backlogged growth 15% past the anchor: p = 0.15 / 1.15 at any root size.
            for n in [3, 1000] {
                let a = risk_admission(&state(11_500, 10_000, None), n);
                assert!((a.p_eff - 0.15 / 1.15).abs() < 1e-9, "{a:?}");
            }
        }
        #[test]
        fn smallrisk_curve() {
            // E = p x max(0, B - 512 / p) / S.
            assert_eq!(pq_curve(3, 0.01, 0, 4000), 0.);
            assert_eq!(pq_curve(37, 0.01, 0, 51_200), 0.);
            assert!((pq_curve(73, 0.01, 0, 102_400) - 0.365).abs() < 1e-12);
            assert!((pq_curve(73, 0.1, 0, 102_400) - 0.1 * (102_400. - 5120.) * 73. / 102_400.).abs() < 1e-9);
            // Second unit: no offset.
            let u = 32u64 << 20;
            assert!((pq_curve(3667, 0.01, u, u) - 36.67).abs() < 1e-9);
            // Draw resolution: E = 0.365 -> 1 for draws below 0.365 x 2^64.
            assert_eq!(pq_resolve(73, 0.365, 0).proactive, 1);
            assert_eq!(pq_resolve(73, 0.365, u64::MAX).proactive, 0);
            assert_eq!(pq_resolve(73, 2.0, 5), Plan { k: 73, proactive: 2, lower: 2, upper: 2, upper_probability: 1., mix_threshold: u64::MAX, mix_draw: 5 });
        }
        #[test]
        fn smallrisk_plan_monotone_and_blends() {
            // Expected repairs, monotone in K and p, never below the curve, the epsilon mean from K = 1000 on.
            let ps = [0.01, 0.02, 0.05, 0.1, 0.2, 0.3];
            let ks: Vec<u32> = (2..=60).chain((61..=3000).step_by(7)).chain([5000, 25000, 60000]).collect();
            let s = 1408u32;
            let mut prev_p = vec![0f64; ks.len()];
            for &p in &ps {
                let mut prev_k = 0f64;
                for (i, &k) in ks.iter().enumerate() {
                    let a = RiskAdmission { p_eff: p, ..Default::default() };
                    let len = k * s;
                    let plan = plan_at_unit_admission(k, 2, CONFIG.0, 3, a, 0, len, len, true).unwrap();
                    let e = plan_mean(&plan);
                    let c = pq_curve(k, p, 0, u64::from(len));
                    assert!(e >= c - 1e-9 && e + 1e-9 >= prev_k && e + 1e-9 >= prev_p[i], "k={k} p={p} {plan:?}");
                    assert!(plan.upper - plan.lower <= 1);
                    if k >= PQ_BLEND_K.1 {
                        let eps = plan_with_policy(k, 2, CONFIG.0, 3, Some((p, RISK_CONFIG.eps)), tv_override(), true).unwrap();
                        assert!((e - plan_mean(&eps).max(c)).abs() < 1e-6, "k={k} p={p}");
                    }
                    prev_k = e;
                    prev_p[i] = e;
                }
            }
        }
        /// Large-K epsilon plan vs a cap at `p/(1-p) + 2 sigma`, `sigma = sqrt(K p)/(1-p)` repairs
        /// (cargo test --release --lib smallrisk_cap_table -- --ignored --nocapture). Miss probabilities
        /// are `1 - tail_delivery(K, r, p)` (the planner's own delivery model), the plan's mixed over its draw.
        #[test]
        #[ignore]
        fn smallrisk_cap_table() {
            let eps = RISK_CONFIG.eps;
            println!("eps={eps:?}");
            println!("| K | p | plan (eps rule) | plan % of K | p/(1-p) | cap = p/(1-p)+2σ | cap % of K | miss at plan | miss at cap |");
            for k in [1000u32, 5000, 25_000, 60_000] {
                for p in [0.01, 0.05, 0.1, 0.2, 0.3] {
                    let plan = plan_with_policy_max(k, 2, CONFIG.0, 0, Some((p, eps)), tv_override(), MAX_TAIL_PLAN_K, true).unwrap();
                    let m = plan_mean(&plan);
                    let miss = |r: u32| 1. - tail_delivery(k, r, p).0;
                    let w = plan.upper_probability;
                    let miss_plan = (1. - w) * miss(plan.lower) + w * miss(plan.upper);
                    let kf = f64::from(k);
                    let sigma = (kf * p).sqrt() / (1. - p);
                    let cap = (kf * p / (1. - p) + 2. * sigma).ceil() as u32;
                    println!(
                        "| {k} | {p} | {m:.1} | {:.2}% | {:.2}% | {cap} | {:.2}% | {miss_plan:.2e} | {:.2e} |",
                        100. * m / kf,
                        100. * p / (1. - p),
                        100. * f64::from(cap) / kf,
                        miss(cap)
                    );
                }
            }
        }
        /// Prints the repair table (cargo test --release --lib smallrisk_table -- --ignored --nocapture).
        #[test]
        #[ignore]
        fn smallrisk_table() {
            let bs: [(&str, u64); 10] = [("4 KB", 4000), ("20 KB", 20_000), ("50 KB", 50_000), ("64 KiB", 65_536), ("100 KB", 100_000), ("256 KiB", 262_144), ("1 MiB", 1 << 20), ("16 MiB", 16 << 20), ("32 MiB", 32 << 20), ("100 MiB", 100 << 20)];
            for s in [576u64, 1408, 9152] {
                for p in [0.01, 0.02, 0.05, 0.1, 0.15] {
                    let mut row = format!("S={s} p={p}:");
                    for (name, b) in bs {
                        let unit = 32u64 << 20;
                        let (mut e, mut kk, mut off) = (0f64, 0u64, 0u64);
                        while off < b {
                            let len = (b - off).min(unit);
                            let k = len.div_ceil(s) as u32;
                            let a = RiskAdmission { p_eff: p, ..Default::default() };
                            let plan = plan_at_unit_admission(k, 2, CONFIG.0, 3, a, off as u32 % (1 << 31), len as u32, b.min(u64::from(u32::MAX)) as u32, true);
                            let plan = match plan { Ok(x) => x, Err(_) => { let c = pq_curve(k, p, off, len); pq_resolve(k, c, 0) } };
                            e += plan_mean(&plan);
                            kk += u64::from(k);
                            off += len;
                        }
                        row += &format!(" {name}: K={kk} E={e:.2} ({:.2}%)", 100. * e / kk as f64);
                    }
                    println!("{row}");
                }
            }
        }
        #[test]
        fn smallrisk_tail_large_root() {
            // A 100 MiB root (K = 74,473 at S = 1408) gets a PQ tail reserve; it must not be refused.
            let st = state(12_000, 10_000, None);
            risk_rtt(&st, 50_000_000, 50_000_000);
            let t = tail_plan(&st, 74_473, 0, 2, 7, 0., true, 1408).unwrap();
            assert!(t.k > 0 && t.added > 0, "{t:?}");
        }
        #[test]
        fn smallrisk_dup_threshold() {
            // Stepped duplication fires at p >= PQ_DUP_P: 1.11x the anchor yes, 1.05x no.
            for (rate, want) in [(10_500, false), (11_200, true)] {
                let st = state(rate, 10_000, None);
                let s = *st.0.lock().unwrap();
                assert_eq!(step_hit(s, RISK_CONFIG), want, "rate={rate}");
            }
        }
    }
}
