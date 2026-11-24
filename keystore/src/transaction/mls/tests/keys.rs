//! Converting openmls's keys to the raw bytes the schema stores.

use crate::connection::raw_bytes;

#[test]
fn converting_to_bytes_rejects_a_value_with_more_than_bytes() {
    assert!(raw_bytes(&(vec![1_u8, 2], 3_u8)).is_err());
}
