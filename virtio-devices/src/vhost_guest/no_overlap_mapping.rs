//! A mapping that checks that there are no overlaps,
//! and allows efficient lookups by range.
//!
//! Used by the vhost-guest device to validate incoming
//! messages from the frontend.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

#[derive(Default)]
pub(super) struct RangeMap {
    /// The length and value of each range, by start.
    data: BTreeMap<u64, (u64, u64)>,
}

impl RangeMap {
    /// Mark a given range as used.
    ///
    /// The range is `base..base+length`, but overflow is checked for.
    ///
    /// # Errors
    ///
    /// Fails if `length` is 0, if any of the given range is already used,
    /// or of `length + value` overflows `u64`.
    pub(super) fn insert(&mut self, base: u64, length: u64, value: u64) -> Result<(), ()> {
        length.checked_add(value).ok_or(())?;
        self.check_range_free(base, length)?;
        assert!(self.data.insert(base, (length, value)).is_none());
        Ok(())
    }

    fn get_end(base: u64, length: u64) -> Option<u64> {
        length.checked_sub(1)?.checked_add(base)
    }

    /// Check if a given range is free.
    ///
    /// The range is `base..base+length`, but overflow is checked for.
    ///
    /// # Errors
    ///
    /// Fails if any part of the range is already in use.
    pub(super) fn check_range_free(&self, base: u64, length: u64) -> Result<(), ()> {
        let end = Self::get_end(base, length).ok_or(())?;
        match self.data.range(..=end).next_back() {
            Some((&previous_slot_base, &(previous_slot_size, _)))
                if Self::get_end(previous_slot_base, previous_slot_size).unwrap() >= base =>
            {
                Err(())
            }
            _ => Ok(()),
        }
    }

    /// Returns the value of the entry containing a range of data, plus the
    /// offset of the range in the entry.
    ///
    /// # Errors
    ///
    /// Fails if there is no entry in the mapping that contains the provided range.
    pub(super) fn lookup(&self, base: u64, length: u64) -> Result<u64, ()> {
        let (&previous_slot_base, &(previous_slot_size, value)) =
            self.data.range(..=base).next_back().ok_or(())?;
        // BTreeMap guarantees no overflow here
        let offset = base.strict_sub(previous_slot_base);
        match previous_slot_size.checked_sub(length) {
            // previous_slot_size ≥ excess_length and excess_length ≥ offset,
            // so previous_slot_size ≥ offset.  Since previous_slot_size + value
            // was checked not to overflow at insertion time, value + offset
            // also won't overflow.
            Some(excess_length) if excess_length >= offset => Ok(value.strict_add(offset)),
            _ => Err(()),
        }
    }

    /// Remove the given range.
    ///
    /// # Errors
    ///
    /// Fails if there is no entry in the mapping that is exactly the provided range.
    pub(super) fn remove(&mut self, base: u64, length: u64) -> Result<(), ()> {
        match self.data.entry(base) {
            Entry::Occupied(occupied_entry) if occupied_entry.get().0 == length => {
                occupied_entry.remove();
                Ok(())
            }
            _ => Err(()),
        }
    }
}
