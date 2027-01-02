use npv::{Error, LIMIT, create, open};
use proptest::prelude::*;
use serde_json::{Value, json};

#[test]
fn explicit_errors() {
    for (input, error) in [
        (&b"NPVT1"[..], Error::LegacyKey),
        (b"NPVTSUB1", Error::LegacySubscriptionKey),
        (b"NPVS\x06", Error::Version),
        (b"NPVS\x01\xff\xff\xff\xff", Error::Damaged),
        (b"NPVO12", Error::Version),
        (b"NPVO1{}", Error::Profiles),
        (b"NPVO1{\"configs\":[null]}", Error::Profiles),
        (b"NPVO1{\"configs\":[{\"x\":1,\"x\":2}]}", Error::Json),
        (
            b"NPVO1{\"configs\":[{\"n\":18446744073709551617}]}",
            Error::Json,
        ),
        (
            b"NPVO1{\"configs\":[{\"n\":\"npvs1:%%\"}]}",
            Error::Encoding,
        ),
        (b"not an export", Error::Format),
    ] {
        assert_eq!(open(input, b"").err(), Some(error));
    }
    assert_eq!(open(&vec![0; LIMIT + 1], b"").err(), Some(Error::Size));
    assert_eq!(create(&vec![b'['; 10_000], None, &[]), Err(Error::Json));
    let doc = br#"{"configs":[{"x":1}]}"#;
    assert_eq!(create(doc, Some(b""), &[]), Err(Error::Password));
    assert_eq!(create(doc, Some(b"test"), &[]), Err(Error::Entropy));
}

#[test]
fn decodes_open_fields_once() {
    let opened = open(
        br#"NPVO1
    {"configs":[{"name":"npvs1:Y2FmZQ==","extra":[true,42]}]}"#,
        b"",
    )
    .unwrap();
    assert_eq!(opened.count, 1);
    assert_eq!(
        serde_json::from_str::<Value>(&opened.text).unwrap(),
        json!({"configs":[{"name":"cafe","extra":[true,42]}]})
    );
}

proptest! {
    #[test]
    fn lossless_open_export(name in ".{0,100}",number in any::<u64>(),padded in any::<bool>()){
        let doc=json!({"extra":padded,"configs":[{"name":name,"tag":format!("npvs1:{name}"),"id":number}]});
        let bytes=create(doc.to_string().as_bytes(),None,&[]).unwrap();
        let opened=open(&bytes,b"").unwrap();
        prop_assert_eq!(serde_json::from_str::<Value>(&opened.text).unwrap(),doc);
    }
    #[test]
    fn arbitrary_binary_lengths_do_not_panic(bytes in proptest::collection::vec(any::<u8>(),0..2048)) {
        for prefix in [b"NPVS\x00",b"NPVS\x01",b"NPVS\x05",b"NPVO1"] {
            let _=open(&[prefix.as_slice(),&bytes].concat(),b"");
        }
    }
}

#[test]
fn identify_unsupported_profiles_without_requesting_credentials() {
    fn envelope(version: u8, header: &[u8]) -> Vec<u8> {
        let mut bytes = b"NPVS".to_vec();
        bytes.push(version);
        bytes.extend((header.len() as u32).to_be_bytes());
        bytes.extend(header);
        bytes.extend([0; 12]);
        bytes.extend(16u32.to_be_bytes());
        bytes.extend([0; 16 + 64]);
        bytes
    }
    for (header, expected) in [
        (json!({"v":1, "appKey":{}}), Error::AppKey),
        (
            json!({"v":1, "passphrase":{}, "recipients":[{}]}),
            Error::MixedMode,
        ),
        (
            json!({"v":1, "passphrase":{"kdf":"unknown"}}),
            Error::UnsupportedKdf,
        ),
        (
            json!({"v":1, "passphrase":{"iters":null}}),
            Error::UnsupportedKdf,
        ),
        (
            json!({"v":1, "passphrase":{}, "recipients":0}),
            Error::Damaged,
        ),
        (json!({"v":2, "passphrase":{}}), Error::Version),
    ] {
        let bytes = envelope(1, header.to_string().as_bytes());
        assert_eq!(open(&bytes, b"").err(), Some(expected));
    }
    let old = envelope(0, br#"{"v":0,"recipients":[{}]}"#);
    assert_eq!(open(&old, b"").err(), Some(Error::RecipientV0));
    let mut compact = vec![0; 53 + 125];
    compact[0] = 1;
    compact[52] = 1;
    assert_eq!(
        open(&envelope(5, &compact), b"").err(),
        Some(Error::Damaged)
    );
    assert_eq!(
        create(br#"{"kind":"v2-issuer"}"#, None, &[]),
        Err(Error::Issuer)
    );
}

#[test]
fn legacy_plaintext_profiles_and_locked_tokens_remain_distinct() {
    let profile = json!({"configType":5,"server":"demo.invalid","name":"npvs1:literal"});
    for input in [
        profile.clone(),
        json!([profile]),
        json!({"configs":[profile]}),
    ] {
        let opened = open(input.to_string().as_bytes(), b"").unwrap();
        assert_eq!(opened.format, "Profile JSON");
        assert_eq!(
            serde_json::from_str::<Value>(&opened.text).unwrap()["configs"][0],
            profile
        );
    }
    for (bytes, expected) in [
        (" NPVT1opaque", Error::LegacyKey),
        ("NPVTSUB1opaque,NPVT1opaque", Error::LegacySubscriptionKey),
        ("TlBWVDE=", Error::LegacyKey),
        ("NPVT2", Error::Version),
        (r#"{"appKey":{},"configs":[{"name":"x"}]}"#, Error::Format),
        ("{}", Error::Format),
    ] {
        assert_eq!(open(bytes.as_bytes(), b"").err(), Some(expected));
    }
}
