//! Reference bucket order for datasets, hosts and IP pairs. Use a
//! zero seed when a deterministic table walk is requested.
//! Based on Bob Jenkins' public domain lookup3.c (May 2006).

fn mix(a: &mut u32, b: &mut u32, c: &mut u32, shift: u32) {
    *a = a.wrapping_sub(*c) ^ c.rotate_left(shift);
    *c = c.wrapping_add(*b);
}

fn finish(a: u32, b: u32, shift: u32) -> u32 {
    (a ^ b).wrapping_sub(b.rotate_left(shift))
}

pub(super) fn index(data: &[u8], string: bool) -> u32 { seeded(data, string, 0) }

pub(super) fn seeded(mut data: &[u8], string: bool, seed: u32) -> u32 {
    let mut a = 0xdeadbeefu32.wrapping_add(data.len() as u32).wrapping_add(seed);
    let (mut b, mut c) = (a, a);
    if data.is_empty() { return c }
    // Strings use hashlittle. Fixed-width keys use hashword on native
    // words. Keep the final complete block for the finalizer.
    let word = if string { u32::from_le_bytes } else { u32::from_ne_bytes };
    loop {
        let n = data.len().min(12);
        let mut block = [0; 12];
        block[..n].copy_from_slice(&data[..n]);
        a = a.wrapping_add(word(block[..4].try_into().unwrap()));
        b = b.wrapping_add(word(block[4..8].try_into().unwrap()));
        c = c.wrapping_add(word(block[8..].try_into().unwrap()));
        data = &data[n..];
        if data.is_empty() { break }
        mix(&mut a, &mut b, &mut c, 4);
        mix(&mut b, &mut c, &mut a, 6);
        mix(&mut c, &mut a, &mut b, 8);
        mix(&mut a, &mut b, &mut c, 16);
        mix(&mut b, &mut c, &mut a, 19);
        mix(&mut c, &mut a, &mut b, 4);
    }
    c = finish(c, b, 14);
    a = finish(a, c, 11);
    b = finish(b, a, 25);
    c = finish(c, b, 16);
    a = finish(a, c, 4);
    b = finish(b, a, 14);
    finish(c, b, 24)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reference_table_walk() {
        assert_eq!(super::index(b"", true), 0xdeadbeef);
        assert_eq!(super::index(b"Four score and seven years ago", true), 0x17770551);
    }
}
