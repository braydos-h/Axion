use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use super::{IpProtocol, ReassembledPacket, MAX_IP_PACKET};

const MAX_PIECES_PER_SET: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FragmentKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub id: u32,
    pub protocol: u8,
    pub ipv6: bool,
}

#[derive(Debug)]
struct Piece {
    offset: usize,
    data: Vec<u8>,
    more_fragments: bool,
}

impl Piece {
    fn end(&self) -> usize {
        self.offset + self.data.len()
    }
}

#[derive(Debug)]
struct FragmentSet {
    pieces: Vec<Piece>,
    total_len: Option<usize>,
    updated: Instant,
    first_timestamp: Option<SystemTime>,
    last_timestamp: Option<SystemTime>,
    ipv6: bool,
    protocol: IpProtocol,
    bytes: usize,
}

/// Bounded IPv4/IPv6 fragment reassembly cache.
///
/// Conflicting overlaps are discarded instead of silently picking one
/// interpretation; this closes a common IDS/IPS evasion technique.
#[derive(Debug)]
pub struct FragmentCache {
    sets: HashMap<FragmentKey, FragmentSet>,
    max_sets: usize,
    max_total_bytes: usize,
    timeout: Duration,
    total_bytes: usize,
    last_expire: Option<Instant>,
    dropped: u64,
}

impl FragmentCache {
    pub fn new(max_sets: usize, max_total_bytes: usize, timeout: Duration) -> Self {
        Self {
            sets: HashMap::new(),
            max_sets: max_sets.max(1),
            max_total_bytes: max_total_bytes.max(MAX_IP_PACKET),
            timeout,
            total_bytes: 0,
            last_expire: None,
            dropped: 0,
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    fn note_dropped(&mut self) {
        self.dropped = self.dropped.saturating_add(1);
    }

    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    pub fn memory_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Insert a fragment and return a completed packet when all bytes are
    /// present. Any malformed, oversized or conflicting input is dropped.
    pub fn insert(
        &mut self,
        view: &super::FragmentedView<'_>,
        now: Instant,
    ) -> Option<ReassembledPacket> {
        // Avoid O(number of sets) expiry scans on every fragment; run at most
        // once per quarter-timeout (explicit maintenance can still expire).
        let interval = (self.timeout / 4).max(Duration::from_millis(1));
        if self
            .last_expire
            .is_none_or(|last| now.saturating_duration_since(last) >= interval)
        {
            self.expire(now);
        }
        if view.payload.is_empty() && view.more_fragments {
            self.note_dropped();
            return None;
        }
        let offset = view.offset as usize;
        let Some(end) = offset
            .checked_add(view.payload.len())
            .filter(|&end| end <= MAX_IP_PACKET)
        else {
            self.note_dropped();
            return None;
        };
        let key = FragmentKey {
            src: view.src,
            dst: view.dst,
            id: view.id,
            protocol: view.protocol.0,
            ipv6: view.ipv6,
        };

        if let Some(set) = self.sets.get(&key) {
            let inconsistent_end = set.total_len.is_some_and(|total| {
                if view.more_fragments {
                    end >= total
                } else {
                    end != total
                }
            }) || (!view.more_fragments
                && set.pieces.iter().any(|piece| {
                    piece.end() > end || (piece.end() == end && piece.more_fragments)
                }));
            if inconsistent_end {
                self.discard(&key);
                return None;
            }
            if set.pieces.len() >= MAX_PIECES_PER_SET {
                self.note_dropped();
                return None;
            }
            for piece in &set.pieces {
                if piece.offset == offset
                    && piece.data == view.payload
                    && piece.more_fragments == view.more_fragments
                {
                    self.note_dropped();
                    return None;
                }
                let start = piece.offset.max(offset);
                let stop = piece.end().min(end);
                if start < stop
                    && (view.ipv6
                        || piece.data[start - piece.offset..stop - piece.offset]
                            != view.payload[start - offset..stop - offset])
                {
                    self.discard(&key);
                    return None;
                }
            }
        }

        while view.payload.len() > self.max_total_bytes - self.total_bytes {
            self.evict_oldest();
        }
        if !self.sets.contains_key(&key) && self.sets.len() >= self.max_sets {
            self.evict_oldest();
        }
        let set = self.sets.entry(key).or_insert_with(|| FragmentSet {
            pieces: Vec::new(),
            total_len: None,
            updated: now,
            first_timestamp: view.timestamp,
            last_timestamp: view.timestamp,
            ipv6: view.ipv6,
            protocol: view.protocol,
            bytes: 0,
        });
        set.updated = now;
        if view.timestamp.is_some() {
            if set.first_timestamp.is_none() {
                set.first_timestamp = view.timestamp;
            }
            set.last_timestamp = view.timestamp;
        }
        if !view.more_fragments {
            set.total_len = Some(end);
        }
        let data = view.payload.to_vec();
        self.total_bytes += data.len();
        set.bytes += data.len();
        set.pieces.push(Piece {
            offset,
            data,
            more_fragments: view.more_fragments,
        });
        set.pieces.sort_by_key(|p| p.offset);

        self.try_complete(&key)
    }

    fn try_complete(&mut self, key: &FragmentKey) -> Option<ReassembledPacket> {
        let set = self.sets.get(key)?;
        let total = set.total_len?;
        if set.pieces.first().map(|p| p.offset) != Some(0) {
            return None;
        }
        let mut covered = 0;
        for piece in &set.pieces {
            if piece.offset > covered {
                return None;
            }
            covered = covered.max(piece.end());
        }
        if covered > total {
            let set = self.sets.remove(key)?;
            self.total_bytes = self.total_bytes.saturating_sub(set.bytes);
            self.note_dropped();
            return None;
        }
        if covered < total {
            return None;
        }

        // Insertion checked the final length and any overlapping bytes.
        let mut out = vec![0u8; total];
        for piece in &set.pieces {
            out[piece.offset..piece.end()].copy_from_slice(&piece.data);
        }

        let set = self.sets.remove(key)?;
        self.total_bytes = self.total_bytes.saturating_sub(set.bytes);
        Some(ReassembledPacket {
            timestamp: set.first_timestamp.or(set.last_timestamp),
            src: key.src,
            dst: key.dst,
            protocol: set.protocol,
            ipv6: set.ipv6,
            payload: out,
        })
    }

    pub fn expire(&mut self, now: Instant) {
        self.last_expire = Some(now);
        let timeout = self.timeout;
        let mut removed_bytes = 0usize;
        let before = self.sets.len();
        self.sets.retain(|_, set| {
            let keep = now.saturating_duration_since(set.updated) < timeout;
            if !keep {
                removed_bytes = removed_bytes.saturating_add(set.bytes);
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        self.dropped = self
            .dropped
            .saturating_add((before - self.sets.len()) as u64);
    }

    fn evict_oldest(&mut self) {
        let Some(oldest) = self
            .sets
            .iter()
            .min_by_key(|(_, set)| set.updated)
            .map(|(key, _)| *key)
        else {
            return;
        };
        self.discard(&oldest);
    }

    fn discard(&mut self, key: &FragmentKey) {
        if let Some(set) = self.sets.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(set.bytes);
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::FragmentedView;
    use std::net::{IpAddr, Ipv4Addr};

    fn frag(offset: u32, data: &'static [u8], more: bool) -> FragmentedView<'static> {
        FragmentedView {
            timestamp: None,
            src: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            protocol: IpProtocol::TCP,
            id: 7,
            offset,
            more_fragments: more,
            payload: data,
            ipv6: false,
        }
    }

    #[test]
    fn out_of_order_reassembly() {
        let mut cache = FragmentCache::new(16, 1 << 20, Duration::from_secs(30));
        let now = Instant::now();
        assert!(cache.insert(&frag(16, b"cccccccc", false), now).is_none());
        let done = cache.insert(&frag(0, b"aaaaaaaabbbbbbbb", true), now);
        let pkt = done.expect("complete");
        assert_eq!(&pkt.payload[..], b"aaaaaaaabbbbbbbbcccccccc");
    }

    #[test]
    fn overlap_conflict_is_dropped() {
        let mut cache = FragmentCache::new(16, 1 << 20, Duration::from_secs(30));
        let now = Instant::now();
        assert!(cache.insert(&frag(0, b"aaaa", true), now).is_none());
        // The cache releases the incomplete set on conflict.
        assert!(cache.insert(&frag(2, b"XXXX", true), now).is_none());
        assert!(cache.is_empty());
        assert_eq!(cache.memory_bytes(), 0);
        assert_eq!(cache.dropped(), 1);
    }

    #[test]
    fn duplicate_does_not_extend_the_cache() {
        let mut cache = FragmentCache::new(16, 1 << 20, Duration::from_secs(30));
        let now = Instant::now();
        let first = frag(0, b"aaaaaaaa", true);
        assert!(cache.insert(&first, now).is_none());
        assert!(cache.insert(&first, now).is_none());
        assert_eq!(cache.memory_bytes(), first.payload.len());
        let complete = cache.insert(&frag(8, b"b", false), now).unwrap();
        assert_eq!(complete.payload, b"aaaaaaaab");
    }

    #[test]
    fn same_offset_conflict_is_not_treated_as_a_retransmission() {
        let mut cache = FragmentCache::new(16, 1 << 20, Duration::from_secs(30));
        let now = Instant::now();
        assert!(cache.insert(&frag(0, b"aaaaaaaa", true), now).is_none());
        assert!(cache.insert(&frag(0, b"bbbbbbbb", true), now).is_none());
        assert!(cache.is_empty());
        assert_eq!(cache.dropped(), 1);
    }

    #[test]
    fn expires_incomplete_sets() {
        let mut cache = FragmentCache::new(16, 1 << 20, Duration::from_millis(10));
        let now = Instant::now();
        cache.insert(&frag(0, b"aaaa", true), now);
        cache.expire(now + Duration::from_secs(1));
        assert!(cache.is_empty());
        assert_eq!(cache.dropped(), 1);
    }

    #[test]
    fn bounds_piece_count() {
        let mut cache = FragmentCache::new(16, 1 << 20, Duration::from_secs(30));
        let now = Instant::now();
        for i in 0..(MAX_PIECES_PER_SET + 2) {
            let offset = (i as u32 + 1) * 8;
            let data = vec![0u8; 8];
            let view = FragmentedView {
                payload: &data,
                offset,
                more_fragments: true,
                ..frag(0, b"", true)
            };
            cache.insert(&view, now);
        }
        assert!(cache.len() <= 1);
    }
}
