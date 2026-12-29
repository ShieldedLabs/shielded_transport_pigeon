#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    shielded_transport_pigeon::fuzz::datagram(data);
});
