//! Vault Law 19 (`LAWS.md`): what a server sends is hostile input. Checked as
//! property tests on the listing parsers of the WebDAV and S3 clients. SFTP
//! listings are parsed by `russh-sftp`; their names pass the same
//! [`is_single_name`] filter.

use super::s3::parse_list_objects_v2_xml;
use super::util::{RemoteEntry, is_single_name, percent_encode_aws};
use super::webdav::parse_propfind_xml;
use proptest::prelude::*;
use proptest::test_runner::Config;
use std::time::{Duration, Instant};

/// `default` cases, or `PYXIS_LAWS_CASES` when set.
fn config(default: u32) -> Config {
    let cases = std::env::var("PYXIS_LAWS_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default);
    Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    }
}

/// Pieces of a listing, whole or broken, biased towards what confuses a parser.
fn listing_piece() -> impl Strategy<Value = String> {
    let tags = vec![
        "response",
        "href",
        "resourcetype",
        "collection",
        "getcontentlength",
        "CommonPrefixes",
        "Contents",
        "Prefix",
        "Key",
        "Size",
        "IsTruncated",
        "NextContinuationToken",
    ];
    let text = vec![
        "/dav/v/",
        "/dav/v/roots/",
        "v/packs/",
        "https://evil.example/dav/v/x",
        "../../etc/passwd",
        "%2e%2e%2f",
        "%",
        "%0",
        "%00",
        "%zz",
        "&#0;",
        "&#x2f;",
        "&#x5c;",
        "&#xffffffffff;",
        "&#;",
        "&",
        "&amp",
        "&amp;",
        "<",
        ">",
        "</",
        "/>",
        "<!--",
        "-->",
        "<![CDATA[",
        "]]>",
        "\0",
        "\\",
        "\u{e9}",
        "\u{1F511}",
        "18446744073709551616",
        "true",
    ];
    prop_oneof![
        3 => (
            proptest::sample::select(vec!["", "d:", "D:", ":", "a:b:"]),
            proptest::sample::select(tags),
            proptest::sample::select(vec!["<{}>", "</{}>", "<{}/>", "<{} a='1'>", "< {}>", "</{} >"]),
        )
            .prop_map(|(ns, tag, form)| form.replace("{}", &format!("{ns}{tag}"))),
        3 => proptest::sample::select(text).prop_map(str::to_owned),
        1 => any::<String>(),
    ]
}

/// A listing with every tag in its place around hostile text.
fn whole_listing() -> impl Strategy<Value = String> {
    let entry = (
        proptest::sample::select(vec![
            "<response><href>{}</href><resourcetype/></response>",
            "<Contents><Key>{}</Key><Size>1</Size></Contents>",
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
        ]),
        proptest::sample::select(vec!["", "v/", "/dav/v/", "v/packs/"]),
        proptest::collection::vec(listing_piece(), 0..3),
        proptest::sample::select(vec!["", "/", "&#0;"]),
    )
        .prop_map(|(form, base, text, end)| {
            form.replace("{}", &format!("{base}{}{end}", text.concat()))
        });
    proptest::collection::vec(entry, 0..12).prop_map(|entries| entries.concat())
}

fn check_entries(entries: &[RemoteEntry]) -> Result<(), TestCaseError> {
    for e in entries {
        prop_assert!(is_single_name(&e.name), "{:?}", e.name);
        // Said again here, so that a weaker filter fails too.
        prop_assert!(!e.name.contains(['/', '\\', '\0']), "{:?}", e.name);
        prop_assert!(!matches!(e.name.as_str(), "" | "." | ".."));
    }
    Ok(())
}

/// A name as a server may have it: anything that is one part of a path.
fn file_name() -> impl Strategy<Value = String> {
    // No control characters: XML 1.0 cannot carry them.
    "[^/\\\\\\p{Cc}]{1,24}".prop_filter("one name", |s| is_single_name(s))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

proptest! {
    #![proptest_config(config(512))]

    /// Whatever a server sends as a listing, the parsers never panic, and a
    /// name they return is one plain name: it cannot leave its folder.
    #[test]
    fn law19_remote_listings_never_panic_or_escape(
        xml in prop_oneof![
            proptest::collection::vec(listing_piece(), 0..60).prop_map(|p| p.concat()),
            whole_listing(),
        ],
        base in proptest::sample::select(vec!["", "/", "/dav/v/", "v/", "v/packs/", "%2e%2e/"]),
    ) {
        check_entries(&parse_propfind_xml(&xml, base))?;
        check_entries(&parse_list_objects_v2_xml(&xml, base).entries)?;
    }

    /// Names come back as the server has them, also with characters that are
    /// special in XML or in a URL. Otherwise a vault there looks incomplete.
    #[test]
    fn law19_remote_listings_keep_every_name(
        files in proptest::collection::btree_map(file_name(), any::<u64>(), 0..12),
    ) {
        let want: Vec<RemoteEntry> = files
            .iter()
            .map(|(name, size)| RemoteEntry { name: name.clone(), size: *size, is_dir: false })
            .collect();

        let mut dav = String::from("<d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>/dav/v/</d:href></d:response>");
        let mut s3 = String::from("<ListBucketResult>");
        for (name, size) in &files {
            let href = percent_encode_aws(name, true);
            dav += &format!("<d:response><d:href>/dav/v/{href}</d:href><d:propstat><d:prop><d:getcontentlength>{size}</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response>");
            s3 += &format!("<Contents><Key>v/{}</Key><Size>{size}</Size></Contents>", xml_escape(name));
        }
        dav += "</d:multistatus>";
        s3 += "</ListBucketResult>";

        prop_assert_eq!(&parse_propfind_xml(&dav, "/dav/v/"), &want);
        prop_assert_eq!(&parse_list_objects_v2_xml(&s3, "v/").entries, &want);
    }
}

/// A listing is parsed in one go and can't be cancelled, so the time must grow
/// with its size only. It once grew with the square of it: then 64 KiB of open
/// tags took 22 s in a debug build, and a listing may have 4 MiB. Now each of
/// these takes about a second.
#[test]
fn law19_hostile_listings_are_parsed_quickly() {
    let fill = |piece: &str, len: usize| piece.repeat(len / piece.len());
    let tags = |piece: &str| fill(piece, 1 << 18);
    let text = |piece: &str| fill(piece, 1 << 20);
    let in_key = |text: String| format!("<Contents><Key>{text}</Key></Contents>");
    let in_href = |text: String| format!("<response><href>{text}</href></response>");
    let hostile = [
        tags("<response>"),
        tags("<Contents>"),
        tags("<response><href>"),
        tags("<response>") + &tags("</response>"),
        text("<"),
        in_key(text("&")),
        in_href(text("&")),
        in_href(text("%")),
        in_href(text("/")),
        (0..10_000)
            .map(|i| in_key(format!("v/{i}/")))
            .collect::<String>(),
    ];
    for (i, xml) in hostile.iter().enumerate() {
        let started = Instant::now();
        let _ = parse_propfind_xml(xml, "/dav/v/");
        let _ = parse_list_objects_v2_xml(xml, "v/");
        let took = started.elapsed();
        assert!(took < Duration::from_secs(20), "listing {i} took {took:?}");
    }
}
