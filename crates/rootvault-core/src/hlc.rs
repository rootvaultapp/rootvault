//! Hybrid Logical Clock (format.md §7.1).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding;
use crate::error::{Error, Result};

/// A totally ordered timestamp: wall clock milliseconds, counter, node id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hlc {
    pub wall: u64,
    pub counter: u16,
    pub node: [u8; 8],
}

impl Hlc {
    pub const ZERO: Hlc = Hlc { wall: 0, counter: 0, node: [0; 8] };

    pub fn parse(s: &str) -> Result<Hlc> {
        let bad = || Error::Format(format!("invalid HLC {s:?}"));
        let mut parts = s.split('-');
        let (w, c, n) = (parts.next(), parts.next(), parts.next());
        if parts.next().is_some() {
            return Err(bad());
        }
        let (w, c, n) = (w.ok_or_else(bad)?, c.ok_or_else(bad)?, n.ok_or_else(bad)?);
        if w.len() != 12 || c.len() != 4 || n.len() != 16 {
            return Err(bad());
        }
        let wall = encoding::unhex(&format!("0000{w}")).map_err(|_| bad())?;
        let counter = encoding::unhex(c).map_err(|_| bad())?;
        let node = encoding::unhex(n).map_err(|_| bad())?;
        Ok(Hlc {
            wall: u64::from_be_bytes(wall.try_into().unwrap()),
            counter: u16::from_be_bytes(counter.try_into().unwrap()),
            node: node.try_into().unwrap(),
        })
    }

    /// Milliseconds since the Unix epoch.
    pub fn millis(&self) -> u64 {
        self.wall
    }
}

impl fmt::Display for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:012x}-{:04x}-{}", self.wall, self.counter, encoding::hex(&self.node))
    }
}

impl fmt::Debug for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hlc({self})")
    }
}

impl Serialize for Hlc {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Hlc {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Hlc::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Largest accepted clock skew of other devices.
pub const MAX_SKEW_MS: u64 = 24 * 3600 * 1000;

pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Clock state of one device.
#[derive(Clone, Debug)]
pub struct Clock {
    pub last: Hlc,
    pub node: [u8; 8],
}

impl Clock {
    pub fn new(node: [u8; 8], last: Hlc) -> Self {
        Clock { last, node }
    }

    /// Next timestamp for a local event.
    pub fn tick(&mut self) -> Hlc {
        self.tick_at(now_millis())
    }

    pub fn tick_at(&mut self, now: u64) -> Hlc {
        let next = if now > self.last.wall {
            Hlc { wall: now, counter: 0, node: self.node }
        } else if self.last.counter < u16::MAX {
            Hlc { wall: self.last.wall, counter: self.last.counter + 1, node: self.node }
        } else {
            Hlc { wall: self.last.wall + 1, counter: 0, node: self.node }
        };
        self.last = next;
        next
    }

    /// Account for a timestamp received from another device. Timestamps more than a day
    /// ahead of the local clock are not adopted, so a skewed device cannot drag this
    /// clock into the far future.
    pub fn observe(&mut self, other: Hlc) {
        if other.wall > now_millis().saturating_add(MAX_SKEW_MS) {
            return;
        }
        if other > self.last {
            self.last = Hlc { node: self.node, ..other };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_roundtrip_and_order() {
        let a = Hlc { wall: 0x18f3a2b4c5d, counter: 1, node: [0xab; 8] };
        let s = a.to_string();
        assert_eq!(s, "018f3a2b4c5d-0001-abababababababab");
        assert_eq!(Hlc::parse(&s).unwrap(), a);
        let b = Hlc { counter: 2, ..a };
        assert!(a < b && a.to_string() < b.to_string());
        assert!(Hlc::parse("018f3a2b4c5d-0001-ABABABABABABABAB").is_err());
    }

    #[test]
    fn monotonic() {
        let mut c = Clock::new([1; 8], Hlc::ZERO);
        let a = c.tick_at(100);
        let b = c.tick_at(50); // clock went backwards
        assert!(b > a);
        c.observe(Hlc { wall: 1000, counter: 7, node: [9; 8] });
        c.observe(Hlc { wall: u64::MAX / 2, counter: 0, node: [9; 8] }); // ignored: far future
        let d = c.tick_at(10);
        assert!(d > Hlc { wall: 1000, counter: 7, node: [9; 8] });
        assert_eq!(d.node, [1; 8]);
    }
}
