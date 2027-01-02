#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    // Keep the KDF out of the structural fuzzer. A missing password stops at the unlock boundary.
    let _ = npv::open(bytes, b"");
    let _ = npv::share::links(bytes);
    let _ = npv::glass::transform(bytes, false, true, &[]);
    let _ = npv::glass::transform(bytes, false, false, &[]);
    for magic in [b"NPVO1\n".as_slice(), b"NPVS\x01", b"NPVS\x05"] {
        let _ = npv::open(&[magic, bytes].concat(), b"");
    }
    if let Ok(encoded) = npv::create(bytes, None, &[]) {
        assert!(npv::open(&encoded, b"").is_ok());
    }
});
