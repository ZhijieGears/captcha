//! Bytes as letters.

pub(crate) fn hex(bytes: &[u8]) -> String {
    let digit = |n: u8| char::from_digit(u32::from(n), 16).unwrap_or('0');
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(digit(byte >> 4));
        out.push(digit(byte & 15));
    }
    out
}

/// Only small letters, as we and the widget write them.
#[cfg(feature = "puzzle")]
pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let value = |letter: u8| match letter {
        b'0'..=b'9' => Some(letter - b'0'),
        b'a'..=b'f' => Some(letter - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != N || !rest.is_empty() {
        return None;
    }
    let mut out = [0; N];
    for (out, [high, low]) in out.iter_mut().zip(pairs) {
        *out = value(*high)? << 4 | value(*low)?;
    }
    Some(out)
}
