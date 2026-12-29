use pure_slim::strip_ansi;

#[test]
fn strip_ansi_handles_multibyte_after_escape_without_panicking() {
    assert_eq!(strip_ansi("\x1b中"), "");
    assert_eq!(strip_ansi("\x1b(中"), "");
    assert_eq!(strip_ansi("\x1b(中hi\x1b中ok"), "hiok");
    assert_eq!(strip_ansi("\x1b(Bhello\x1bMworld"), "helloworld");
}
