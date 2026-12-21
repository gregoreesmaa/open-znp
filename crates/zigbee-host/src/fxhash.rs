// SPDX-License-Identifier: MIT OR Apache-2.0

//! Small-table sorting helper for `#![no_std]` embedded targets.

/// Small-table stable insertion sort by key (`O(N^2)` worst case, `O(N)` nearly-sorted,
/// zero heap allocation, avoids pulling in `core::slice::sort` / `driftsort` stack scratch
/// buffers on embedded targets).
pub(crate) fn insertion_sort_by_key<T, K: Ord, F: FnMut(&T) -> K>(slice: &mut [T], mut key: F) {
    for i in 1..slice.len() {
        let mut j = i;
        while j > 0 && key(&slice[j - 1]) > key(&slice[j]) {
            slice.swap(j - 1, j);
            j -= 1;
        }
    }
}
