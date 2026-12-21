use super::html_escape;

#[test]
fn escapes_html_metacharacters() {
    assert_eq!(
        html_escape("<a href=\"x&y\">"),
        "&lt;a href=&quot;x&amp;y&quot;&gt;"
    );
    assert_eq!(html_escape("plain"), "plain");
}
