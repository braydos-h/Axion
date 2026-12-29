#![no_main]

use std::io::Cursor;

use axion::packet::PcapReader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(mut capture) = PcapReader::new(Cursor::new(data)) else {
        return;
    };
    let mut records = 0;
    while let Ok(Some(record)) = capture.next_record() {
        records += 1;
        assert!(record.data.len() <= data.len());
        assert!(records <= data.len() / 12);
    }
});
