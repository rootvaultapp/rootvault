//! Shamir's secret sharing of a 32-byte secret over GF(2^8) (format.md §12.4).
//!
//! Each byte is shared with its own random polynomial. The field is that of AES
//! (x^8 + x^4 + x^3 + x + 1); multiplication uses no tables and no secret-dependent
//! branches.

use zeroize::Zeroizing;

use crate::crypto::{self, Key};
use crate::error::{Error, Result};

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    for _ in 0..8 {
        r ^= a & (b & 1).wrapping_neg();
        a = (a << 1) ^ (0x1b & (a >> 7).wrapping_neg());
        b >>= 1;
    }
    r
}

/// a^254, the inverse of `a` (0 for 0).
fn inv(a: u8) -> u8 {
    let mut r = 1;
    let mut p = a;
    for bit in 0..8 {
        if 254 >> bit & 1 == 1 {
            r = mul(r, p);
        }
        p = mul(p, p);
    }
    r
}

/// The shares of `secret` for x = 1 to `of`; any `need` of them give it back.
pub fn split(secret: &[u8; 32], need: u8, of: u8) -> Result<Vec<Key>> {
    if need < 2 || need > of {
        return Err(Error::invalid("a split backup needs at least 2 sheets to restore, and no more than it has"));
    }
    let coefficients: Vec<Key> = (1..need).map(|_| crypto::random_key()).collect();
    Ok((1..=of)
        .map(|x| {
            let mut y = Zeroizing::new([0u8; 32]);
            for (i, out) in y.iter_mut().enumerate() {
                // Horner, highest coefficient first.
                *out = mul(coefficients.iter().rev().fold(0, |acc, c| mul(acc, x) ^ c[i]), x) ^ secret[i];
            }
            y
        })
        .collect())
}

/// The secret from shares with distinct x. With too few or foreign shares the result is
/// a wrong secret, which the encryption it opens notices.
pub fn combine(shares: &[(u8, &Key)]) -> Result<Key> {
    let bad = shares.iter().enumerate().any(|(i, (x, _))| *x == 0 || shares[..i].iter().any(|(o, _)| o == x));
    if shares.is_empty() || bad {
        return Err(Error::Format("invalid backup shares".into()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, (xi, yi)) in shares.iter().enumerate() {
        // The Lagrange coefficient at 0; the x values are public.
        let mut l = 1;
        for (j, (xj, _)) in shares.iter().enumerate() {
            if i != j {
                l = mul(l, mul(*xj, inv(xi ^ xj)));
            }
        }
        for (o, y) in out.iter_mut().zip(yi.iter()) {
            *o ^= mul(*y, l);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field() {
        // FIPS 197 §4.2.
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        assert_eq!(inv(0), 0);
        for a in 1..=255 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
        }
    }

    #[test]
    fn every_large_enough_subset_restores() {
        let secret = crypto::random_key();
        for (need, of) in [(2, 2), (2, 3), (3, 5), (5, 5)] {
            let shares = split(&secret, need, of).unwrap();
            assert_eq!(shares.len(), usize::from(of));
            for subset in 1u32..1 << of {
                let picked: Vec<(u8, &Key)> = (0..of).filter(|i| subset >> i & 1 == 1).map(|i| (i + 1, &shares[usize::from(i)])).collect();
                let ok = *combine(&picked).unwrap() == *secret;
                assert_eq!(ok, picked.len() >= usize::from(need), "{need} of {of}, {subset:b}");
            }
        }
        assert_eq!(split(&secret, 2, 255).unwrap().len(), 255);
    }

    #[test]
    fn refuses_nonsense() {
        let secret = crypto::random_key();
        assert!(split(&secret, 1, 3).is_err());
        assert!(split(&secret, 4, 3).is_err());
        let s = split(&secret, 2, 3).unwrap();
        assert!(combine(&[]).is_err());
        assert!(combine(&[(0, &s[0])]).is_err());
        assert!(combine(&[(1, &s[0]), (1, &s[0])]).is_err());
    }
}
