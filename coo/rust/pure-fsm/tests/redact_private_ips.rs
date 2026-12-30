use pure_fsm::redact_secrets;

#[test]
fn redact_private_ips_handles_trailing_punctuation_and_rejects_malformed() {
    let ip4 = |a: u8, b: u8, c: u8, d: u8| format!("{a}.{b}.{c}.{d}");
    let p10 = ip4(10, 0, 0, 1);
    let p192 = ip4(192, 168, 1, 50);
    let p100 = ip4(100, 64, 0, 1);
    let p172 = ip4(172, 16, 0, 5);
    let pub_ip = ip4(1, 2, 3, 4);

    // Positive: private/CGNAT IPv4 followed by trailing period, comma, paren, colon, or EOL.
    let cases = [
        (format!("host {p10}."), "host [REDACTED_IP]."),
        (format!("host {p10}. next"), "host [REDACTED_IP]. next"),
        (format!("ip={p192}."), "ip=[REDACTED_IP]."),
        (format!("{p100}."), "[REDACTED_IP]."),
        (format!("{p172}."), "[REDACTED_IP]."),
        (format!("addr {p10}, ok"), "addr [REDACTED_IP], ok"),
        (format!("({p192})"), "([REDACTED_IP])"),
        (format!("{p10}:8080"), "[REDACTED_IP]:8080"),
        (p100.clone(), "[REDACTED_IP]"),
    ];
    for (input, expected) in cases.iter().map(|(i, e)| (i.as_str(), *e)) {
        assert_eq!(redact_secrets(input), expected, "input={input:?}");
    }

    // Negative: malformed extra octets, trailing dot+label, ellipsis, and public IP stay untouched.
    let untouched = [
        format!("{p10}.2"),
        format!("{p10}.foo"),
        format!("{p10}.50."),
        format!("{p10}.."),
        format!("{pub_ip}."),
        format!("v{p10}."),
    ];
    for input in untouched.iter().map(String::as_str) {
        assert_eq!(redact_secrets(input), input, "must stay untouched: {input:?}");
    }
}
