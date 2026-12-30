use pure_discord::discord::{
    Attachment, MAX_ATTACHMENT_BYTES, MAX_TOTAL_ATTACHMENT_BYTES, build_multipart_body,
    build_send_payload_with_attachments, load_attachments,
};
use std::fs::{self, File};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir();
    let base = fs::canonicalize(&base).unwrap_or(base);
    let dir = base.join(format!(
        "pure-discord-w5-{label}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn total_attachment_cap_is_25_mib_and_enforced_cumulatively() {
    assert_eq!(MAX_TOTAL_ATTACHMENT_BYTES, 25 * 1024 * 1024);

    let dir = temp_dir("total-cap");
    let nine_mib = 9 * 1024 * 1024u64;
    let seven_mib = 7 * 1024 * 1024u64;

    let mut paths_over = Vec::new();
    for i in 0..3 {
        let p = dir.join(format!("over-{i}.bin"));
        let f = File::create(&p).unwrap();
        f.set_len(nine_mib).unwrap();
        paths_over.push(p);
    }
    assert!(
        load_attachments(&paths_over).is_err(),
        "3 x 9 MiB (27 MiB) must exceed 25 MiB cap"
    );

    // Exact 25 MiB boundary: 9 + 9 + 7 = 25 MiB
    let p_seven = dir.join("exact-7.bin");
    File::create(&p_seven).unwrap().set_len(seven_mib).unwrap();
    let paths_exact = vec![paths_over[0].clone(), paths_over[1].clone(), p_seven];
    let loaded = load_attachments(&paths_exact).expect("exact 25 MiB must be accepted");
    let total: u64 = loaded.iter().map(|a| a.bytes.len() as u64).sum();
    assert_eq!(total, MAX_TOTAL_ATTACHMENT_BYTES);

    // One byte over exact boundary rejected
    let p_over_one = dir.join("over-one.bin");
    File::create(&p_over_one)
        .unwrap()
        .set_len(seven_mib + 1)
        .unwrap();
    let paths_over_one = vec![paths_over[0].clone(), paths_over[1].clone(), p_over_one];
    assert!(
        load_attachments(&paths_over_one).is_err(),
        "25 MiB + 1 byte must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);

    // Direct API bypass check on build_multipart_body and build_send_payload_with_attachments
    let over_atts = vec![
        Attachment {
            filename: "a.bin".into(),
            mime_type: "application/octet-stream".into(),
            bytes: vec![0u8; 9 * 1024 * 1024],
        },
        Attachment {
            filename: "b.bin".into(),
            mime_type: "application/octet-stream".into(),
            bytes: vec![0u8; 9 * 1024 * 1024],
        },
        Attachment {
            filename: "c.bin".into(),
            mime_type: "application/octet-stream".into(),
            bytes: vec![0u8; 9 * 1024 * 1024],
        },
    ];
    assert!(build_send_payload_with_attachments("hi", None, &over_atts).is_err());
    assert!(build_multipart_body("PureDiscordTestBound99", "{\"content\":\"hi\"}", &over_atts).is_err());

    // Per-file cap also enforced in direct multipart builder
    let single_over = vec![Attachment {
        filename: "big.bin".into(),
        mime_type: "application/octet-stream".into(),
        bytes: vec![0u8; (MAX_ATTACHMENT_BYTES + 1) as usize],
    }];
    assert!(build_multipart_body("PureDiscordTestBound99", "{\"content\":\"hi\"}", &single_over).is_err());
}

#[test]
fn multipart_mime_header_strictly_validates_rfc_type_subtype() {
    let invalid_mimes = [
        "",
        "plain",
        "image/",
        "/png",
        "image/png/extra",
        "image/png; charset=utf-8",
        "image/png\r\nX-Injected: 1",
        "image/png\r\n",
        " image/png",
        "image/png ",
        "image /png",
        "image/ png",
        "text/plain\"foo",
        "text/(plain)",
        "text/plain,evil",
        "tëxt/plain",
        "text/pläin",
    ];
    for bad in invalid_mimes {
        let att = Attachment {
            filename: "f.bin".into(),
            mime_type: bad.into(),
            bytes: b"x".to_vec(),
        };
        let body = build_multipart_body("PureDiscordTestBound99", "{}", &[att]).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("Content-Type: application/octet-stream\r\n"),
            "invalid mime {bad:?} must fall back to application/octet-stream, got:\n{text}"
        );
    }

    let valid_mimes = [
        "image/png",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/ld+json",
        "text/x-rust",
        "audio/ogg",
    ];
    for good in valid_mimes {
        let att = Attachment {
            filename: "f.bin".into(),
            mime_type: good.into(),
            bytes: b"x".to_vec(),
        };
        let body = build_multipart_body("PureDiscordTestBound99", "{}", &[att]).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains(&format!("Content-Type: {good}\r\n")),
            "valid mime {good:?} must be preserved, got:\n{text}"
        );
    }
}

#[test]
fn multipart_mime_enforces_127_vs_128_byte_per_part_boundary() {
    let t127 = "a".repeat(127);
    let s127 = "b".repeat(127);
    let t128 = "a".repeat(128);
    let s128 = "b".repeat(128);

    for ok_mime in [
        format!("{t127}/png"),
        format!("image/{s127}"),
        format!("{t127}/{s127}"),
    ] {
        let att = Attachment {
            filename: "f.bin".into(),
            mime_type: ok_mime.clone(),
            bytes: b"x".to_vec(),
        };
        let body = build_multipart_body("PureDiscordTestBound99", "{}", &[att]).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains(&format!("Content-Type: {ok_mime}\r\n")),
            "127-byte MIME part must be accepted: len={}",
            ok_mime.len()
        );
    }

    for bad_mime in [
        format!("{t128}/png"),
        format!("image/{s128}"),
        format!("{t128}/{s128}"),
    ] {
        let att = Attachment {
            filename: "f.bin".into(),
            mime_type: bad_mime.clone(),
            bytes: b"x".to_vec(),
        };
        let body = build_multipart_body("PureDiscordTestBound99", "{}", &[att]).unwrap();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("Content-Type: application/octet-stream\r\n"),
            "128-byte MIME part must fall back to application/octet-stream: len={}",
            bad_mime.len()
        );
    }
}
