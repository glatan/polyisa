// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ソフトウェア浮動小数点の積和演算および平方根で用いる最小限の多倍長自然数演算である。

/// 内部利用の最小限の多倍長自然数。リムは little-endian で、
/// 末尾の 0 リムは持たない。空は 0 を表す。
fn big_trim(mut v: Vec<u64>) -> Vec<u64> {
    while v.last() == Some(&0) {
        v.pop();
    }
    v
}

pub(crate) fn big_shifted(v: u128, shift: usize) -> Vec<u64> {
    let limb_shift = shift / 64;
    let bit = (shift % 64) as u32;
    let mut out = vec![0; limb_shift];
    let mut carry = 0u64;
    for limb in [v as u64, (v >> 64) as u64] {
        if bit == 0 {
            out.push(limb);
        } else {
            out.push((limb << bit) | carry);
            carry = limb >> (64 - bit);
        }
    }
    if bit != 0 && carry != 0 {
        out.push(carry);
    }
    big_trim(out)
}

pub(crate) fn big_shl(v: &[u64], shift: usize) -> Vec<u64> {
    let limb_shift = shift / 64;
    let bit = (shift % 64) as u32;
    let mut out = vec![0; limb_shift];
    let mut carry = 0u64;
    for limb in v.iter().copied() {
        if bit == 0 {
            out.push(limb);
        } else {
            out.push((limb << bit) | carry);
            carry = limb >> (64 - bit);
        }
    }
    if bit != 0 && carry != 0 {
        out.push(carry);
    }
    big_trim(out)
}

pub(crate) fn big_bitlen(v: &[u64]) -> usize {
    let Some((i, hi)) = v.iter().enumerate().rev().find(|(_, x)| **x != 0) else {
        return 0;
    };
    i * 64 + (64 - hi.leading_zeros() as usize)
}

pub(crate) fn big_cmp(a: &[u64], b: &[u64]) -> core::cmp::Ordering {
    let la = big_bitlen(a);
    let lb = big_bitlen(b);
    if la != lb {
        return la.cmp(&lb);
    }
    for i in (0..a.len().max(b.len())).rev() {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    core::cmp::Ordering::Equal
}

pub(crate) fn big_add(a: &[u64], b: &[u64]) -> Vec<u64> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry = 0u64;
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        let (s1, c1) = x.overflowing_add(y);
        let (s2, c2) = s1.overflowing_add(carry);
        out.push(s2);
        carry = u64::from(c1 || c2);
    }
    if carry != 0 {
        out.push(carry);
    }
    big_trim(out)
}

/// `a - b`。`a >= b` を要求する。
pub(crate) fn big_sub(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0u64;
    for (i, x) in a.iter().copied().enumerate() {
        let y = b.get(i).copied().unwrap_or(0);
        let (d1, b1) = x.overflowing_sub(y);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out.push(d2);
        borrow = u64::from(b1 || b2);
    }
    debug_assert_eq!(borrow, 0);
    big_trim(out)
}

fn big_bit(v: &[u64], bit: usize) -> bool {
    (v.get(bit / 64).copied().unwrap_or(0) >> (bit % 64)) & 1 != 0
}

/// `v >> shift` の下位 `bits` ビットを返す。`bits <= 128` とする。
pub(crate) fn big_shr_low(v: &[u64], shift: usize, bits: usize) -> u128 {
    debug_assert!(bits <= 128);
    let mut out = 0u128;
    for i in 0..bits {
        if big_bit(v, shift + i) {
            out |= 1u128 << i;
        }
    }
    out
}

/// 下位 `bits` ビットのどれかが立つか。`bits=0` は偽。
pub(crate) fn big_any_below(v: &[u64], bits: usize) -> bool {
    if bits == 0 {
        return false;
    }
    let whole = bits / 64;
    if v.iter().take(whole).any(|x| *x != 0) {
        return true;
    }
    let rem = bits % 64;
    rem != 0 && (v.get(whole).copied().unwrap_or(0) & ((1u64 << rem) - 1)) != 0
}

/// 128 ビットに収まることを確かめて返す。
pub(crate) fn big_to_u128(v: &[u64]) -> u128 {
    debug_assert!(big_bitlen(v) <= 128);
    v.iter()
        .take(2)
        .enumerate()
        .fold(0u128, |a, (i, x)| a | ((*x as u128) << (i * 64)))
}

pub(crate) fn bitlen_u128(mut v: u128) -> i64 {
    let mut n = 0;
    while v != 0 {
        v >>= 1;
        n += 1;
    }
    n
}

/// 整数平方根。商と余りを返す。ビット単位の筆算であり、余りは正確である。
pub(crate) fn isqrt_rem(n: u128) -> (u128, u128) {
    let mut op = n;
    let mut res: u128 = 0;
    let mut one: u128 = 1 << 126;
    while one != 0 {
        if op >= res + one {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    (res, op)
}
