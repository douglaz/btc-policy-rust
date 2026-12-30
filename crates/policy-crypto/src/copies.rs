//! Finds the copies of a secret in the memory of this process. The tests of the guardian use it too.

use std::fs::{read_to_string, File};
use std::os::unix::fs::FileExt;
use zeroize::Zeroizing;

/// The address of each copy, and whether its pages are locked and left out of a dump. The curve library
/// keeps a scalar in the opposite byte order, so a copy counts in both.
pub fn copies(secret: &[u8]) -> Vec<(usize, bool)> {
    const PAGE: usize = 4096;
    let open = |name| File::open(format!("/proc/self/{name}")).unwrap();
    let (memory, pages) = (open("mem"), open("pagemap"));
    let ends = [secret[0], secret[secret.len() - 1]];
    let mut read = Zeroizing::new(vec![0; PAGE + secret.len() - 1]);
    let own = read.as_ptr() as usize..read.as_ptr() as usize + read.len();
    let (mut found, mut area) = (Vec::new(), 0..0);
    for line in read_to_string("/proc/self/smaps").unwrap().lines() {
        let (name, rest) = line.split_once(' ').unwrap();
        if let Some((start, end)) = name.split_once('-') {
            let at = |digits| usize::from_str_radix(digits, 16).unwrap();
            area = if rest.starts_with("rw") {
                at(start)..at(end)
            } else {
                0..0
            };
        } else if name == "VmFlags:" {
            let kept = ["lo", "dd"]
                .iter()
                .all(|flag| rest.split(' ').any(|word| word == *flag));
            // Most of the address space was never written. The top two bits say that a page was.
            let mut states = vec![0; area.len() / PAGE * 8];
            let known = pages
                .read_at(&mut states, (area.start / PAGE * 8) as u64)
                .unwrap_or(0);
            let written = states[..known]
                .chunks(8)
                .enumerate()
                .filter(|(_, state)| state[7] >> 6 != 0);
            for page in written.map(|(index, _)| area.start + index * PAGE) {
                // Another thread can have given the page back since.
                let Ok(size) = memory.read_at(&mut read, page as u64) else {
                    continue;
                };
                for offset in 0..PAGE.min((size + 1).saturating_sub(secret.len())) {
                    if !ends.contains(&read[offset]) || own.contains(&(page + offset)) {
                        continue;
                    }
                    let window = &read[offset..offset + secret.len()];
                    if window == secret || window.iter().rev().eq(secret) {
                        found.push((page + offset, kept));
                    }
                }
            }
        }
    }
    found
}
