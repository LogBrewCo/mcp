//! Fuzzes the bounded JSON object parser that reads every request body.
//! Every object it accepts must re-encode to JSON that serde_json reads back.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::value::RawValue;

fuzz_target!(|data: &[u8]| {
    if let Ok(object) = logbrew_mcp::json::object(data, logbrew_mcp::REQUEST_BYTES) {
        assert!(
            serde_json::to_vec(&object)
                .is_ok_and(|bytes| serde_json::from_slice::<Box<RawValue>>(&bytes).is_ok()),
            "accepted object does not re-encode to readable JSON"
        );
    }
});
