use super::adapt_crlf;
use std::borrow::Cow;

#[test]
fn normalizes_mixed_line_endings_without_doubling_cr() {
    assert_eq!(
        adapt_crlf("a\r\nb\nc\r\n", true).as_ref(),
        "a\r\nb\r\nc\r\n"
    );
    assert_eq!(adapt_crlf("\na\r\n", true).as_ref(), "\r\na\r\n");
    assert!(matches!(
        adapt_crlf("a\r\nb\r\n", true),
        Cow::Borrowed("a\r\nb\r\n")
    ));
    assert!(matches!(
        adapt_crlf("a\nb\n", false),
        Cow::Borrowed("a\nb\n")
    ));
}
