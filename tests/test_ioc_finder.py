from ioc_finder import find_iocs as _find_iocs
from ioc_finder.ioc_finder import SUPPORTED_IOC_TYPES


def find_iocs(*args, **kwargs):
    kwargs.setdefault("included_ioc_types", SUPPORTED_IOC_TYPES)
    return _find_iocs(*args, **kwargs)


def test_tlp_labels():
    s = "tlp amber and TLP:RED"
    iocs = find_iocs(s)
    assert len(iocs["tlp_labels"]) == 2
    assert "TLP:RED" in iocs["tlp_labels"]
    assert "TLP:AMBER" in iocs["tlp_labels"]

    s = "tlp-Amber and TLPRED TlpGreen"
    iocs = find_iocs(s)
    assert len(iocs["tlp_labels"]) == 3
    assert "TLP:RED" in iocs["tlp_labels"]
    assert "TLP:AMBER" in iocs["tlp_labels"]
    assert "TLP:GREEN" in iocs["tlp_labels"]


def test_domain_parsing():
    s = "this is just a (google.com) test of example.com"
    iocs = find_iocs(s)
    assert len(iocs["domains"]) == 2
    assert "google.com" in iocs["domains"]


def test_domain_parsing_oversized_label_does_not_swallow_trailing_domain():
    # A label longer than 63 chars must not over-capture and hide an embedded
    # valid domain to its right. The candidate regex caps each label body at
    # 62 chars (max=63 total) to mirror ioc_grammars.label.
    long_label = "a" * 100
    s = f"{long_label}.bar.com"
    iocs = find_iocs(s)
    assert "bar.com" in iocs["domains"]


def test_ipv4_parsing():
    s = "this is just a (1.2.3.54) test of 255.255.1.255 255.256.344.1"
    iocs = find_iocs(s)
    assert len(iocs["ipv4s"]) == 2
    assert "1.2.3.54" in iocs["ipv4s"]
    assert "255.255.1.255" in iocs["ipv4s"]
    assert "255.256.344.1" not in iocs["ipv4s"]


def test_ipv6_parsing():
    s = "2001:0db8:0000:0000:0000:ff00:0042:8329 testing 2001:db8:0:0:0:ff00:42:8329 shfaldkafsdfa 2001:db8::ff00:42:8329 asdfadfas afkj;fl ::1 kljfkadf 1:1"
    iocs = find_iocs(s)
    assert len(iocs["ipv6s"]) == 4
    # TODO: the following 3 ipv6s addresses are the same representation of the same thing; I need to deduplicate these more thoroughly in the parsing function
    assert "2001:0db8:0000:0000:0000:ff00:0042:8329" in iocs["ipv6s"]
    assert "2001:db8:0:0:0:ff00:42:8329" in iocs["ipv6s"]
    assert "2001:db8::ff00:42:8329" in iocs["ipv6s"]
    assert "::1" in iocs["ipv6s"]
    assert "1:1" not in iocs["ipv6s"]


def test_email_address_parsing():
    s = "test@a.com bingo@en.wikipedia.com foo@a.com'.format('a'*63 bar@b.a.com'.format('a'*63, 'a'*63 bad@test-ing.com me@2600.com john.smith(comment)@example.com (comment)john.smith@example.com \"John..Doe\"@example.com' test@[192.168.0.1]"

    iocs = find_iocs(s)["email_addresses_complete"]
    print(iocs)
    assert len(iocs) == 10
    assert "test@a.com" in iocs
    assert "bingo@en.wikipedia.com" in iocs
    assert "foo@a.com" in iocs
    assert "bar@b.a.com" in iocs
    assert "bad@test-ing.com" in iocs
    assert "me@2600.com" in iocs
    assert "john.smith(comment)@example.com" in iocs
    assert "(comment)john.smith@example.com" in iocs
    assert '"John..Doe"@example.com' in iocs
    assert "test@[192.168.0.1]" in iocs

    iocs = find_iocs("a@example.com")
    assert iocs["email_addresses_complete"][0] == "a@example.com"


def test_complex_email_address_parsing():
    s = "john.smith(comment)@example.com"
    iocs = find_iocs(s)
    assert "john.smith(comment)@example.com" in iocs["email_addresses_complete"]


def test_simple_email_address_parsing():
    s = "test@a.com bingo@en.wikipedia.com foo@a.com'.format('a'*63 bar@b.a.com'.format('a'*63, 'a'*63 bad@test-ing.com me@2600.com john.smith(comment)@example.com (comment)john.smith@example.com \"John..Doe\"@example.com' test@[192.168.0.1]"

    iocs = find_iocs(s)
    assert len(iocs["email_addresses"]) == 8
    assert "test@a.com" in iocs["email_addresses"]
    assert "bingo@en.wikipedia.com" in iocs["email_addresses"]
    assert "foo@a.com" in iocs["email_addresses"]
    assert "bar@b.a.com" in iocs["email_addresses"]
    assert "bad@test-ing.com" in iocs["email_addresses"]
    assert "me@2600.com" in iocs["email_addresses"]
    assert "john.smith@example.com" in iocs["email_addresses"]
    assert "test@[192.168.0.1]" in iocs["email_addresses"]

    iocs = find_iocs("a@example.com")
    assert iocs["email_addresses"][0] == "a@example.com"


def test_url_parsing():
    invalid_urls = [
        "foo@{}.com".format("a" * 64),
        "!@.com",
        "foo@abc",
        "@@@@-hi-.com",
        "@_hi_.com",
        "me@*hi*.com",
        "foo{}.com".format("a" * 64),
        ".com",
        "abc",
        "-hi-.com",
        "_hi_.com",
        "*hi*.com",
    ]

    valid_urls = [
        "https://a.com",
        "https://en.wikipedia.com",
        "https://{}.com".format("a" * 63),
        "https://{}.{}.com".format("a" * 63, "a" * 63),
        "https://test-ing.com",
        "https://2600.com",
        "https://example.com",
        "http://example.com",
        "ftp://example.com",
    ]

    iocs = find_iocs(" ".join(valid_urls))
    assert len(iocs["urls"]) == 9
    # make sure domains are being parsed from the valid urls as well
    assert len(iocs["domains"]) == 7

    iocs = find_iocs(" ".join(invalid_urls))
    assert len(iocs["urls"]) == 0

    s = "http://8pretgdl.r.us-east-1.awstrack.me/L0/http:%2F%2Fwww.excelgoodies.com%2Fexcel-vba-training-in-virginia%23course-content/1/0100016ed23f4bef-b14931bd-26f6-4130-9c37-c4f9902a771d-000000/mHJBuJ8D1RcIDE3jrWkdw4I9im4=138"
    iocs = find_iocs(s)
    print(iocs["urls"])
    assert iocs["urls"] == [
        "http://8pretgdl.r.us-east-1.awstrack.me/L0/http:%2F%2Fwww.excelgoodies.com%2Fexcel-vba-training-in-virginia%23course-content/1/0100016ed23f4bef-b14931bd-26f6-4130-9c37-c4f9902a771d-000000/mHJBuJ8D1RcIDE3jrWkdw4I9im4=138"
    ]

    s = "https://www.virustotal.com/gui/file/2f3ec0e4998909bb0efab13c82d30708ca9f88679e42b75ef13ea0466951d862/detection"
    iocs = find_iocs(s)
    assert iocs["sha256s"] == ["2f3ec0e4998909bb0efab13c82d30708ca9f88679e42b75ef13ea0466951d862"]

    # this was implemented for https://github.com/fhightower/ioc-finder/issues/87
    s = "https://www.virustotal.com/gui/file/2f3ec0e4998909bb0efab13c82d30708ca9f88679e42b75ef13ea0466951d862/detection"
    iocs = find_iocs(s, parse_from_url_path=False)
    assert iocs["sha256s"] == []

    # this was implemented for https://github.com/fhightower/ioc-finder/issues/87
    s = "https://www.virustotal.com/gui/file/2f3ec0e4998909bb0efab13c82d30708ca9f88679e42b75ef13ea0466951d862/detection"
    iocs = find_iocs(s, parse_from_url_path=False, parse_urls_without_scheme=False)
    assert iocs["urls"] == [
        "https://www.virustotal.com/gui/file/2f3ec0e4998909bb0efab13c82d30708ca9f88679e42b75ef13ea0466951d862/detection"
    ]
    assert iocs["sha256s"] == []


def test_file_hash_parsing():
    s = "{} {} {} {} {}".format("A" * 32, "a" * 32, "b" * 40, "c" * 64, "d" * 128)
    iocs = find_iocs(s)
    assert len(iocs["md5s"]) == 1
    assert len(iocs["sha1s"]) == 1
    assert len(iocs["sha256s"]) == 1
    assert len(iocs["sha512s"]) == 1


def test_cve_parsing():
    s = "cve-2014-1000 cve 2014-1001 cve-1999-1002 CVE 2999-1003 CVE 1928-1004"
    iocs = find_iocs(s)
    assert len(iocs["cves"]) == 5
    assert "CVE-2014-1000" in iocs["cves"]
    assert "CVE-2014-1001" in iocs["cves"]
    assert "CVE-1999-1002" in iocs["cves"]
    assert "CVE-2999-1003" in iocs["cves"]
    assert "CVE-1928-1004" in iocs["cves"]


def test_socket_address_parsing_ipv4():
    """See https://github.com/fhightower/ioc-finder/issues/248."""
    valid = [
        "1.2.3.4:8080",
        "127.0.0.1:80",
        "255.255.255.255:65535",
        "0.0.0.0:1",
        "1.2.3.4:080",
        "001.002.003.004:80",
    ]
    iocs = find_iocs(" ".join(valid))
    assert sorted(iocs["socket_addresses"]) == sorted(valid)


def test_socket_address_parsing_ipv6_bracketed():
    valid = [
        "[2001:db8::1]:8080",
        "[::1]:443",
        "[::]:80",
        "[1::]:80",
        "[2001:0db8:0000:0000:0000:ff00:0042:8329]:443",
    ]
    iocs = find_iocs(" ".join(valid))
    assert sorted(iocs["socket_addresses"]) == sorted(valid)


def test_socket_address_parsing_punctuation_boundaries():
    iocs = find_iocs("attacker connected to 1.2.3.4:8080 last night")
    assert iocs["socket_addresses"] == ["1.2.3.4:8080"]
    iocs = find_iocs("(1.2.3.4:8080)")
    assert iocs["socket_addresses"] == ["1.2.3.4:8080"]
    iocs = find_iocs("1.2.3.4:8080.")
    assert iocs["socket_addresses"] == ["1.2.3.4:8080"]
    iocs = find_iocs("1.2.3.4:8080,")
    assert iocs["socket_addresses"] == ["1.2.3.4:8080"]


def test_socket_address_parsing_multiple_in_text():
    iocs = find_iocs("1.2.3.4:80 5.6.7.8:443")
    assert sorted(iocs["socket_addresses"]) == ["1.2.3.4:80", "5.6.7.8:443"]


def test_socket_address_parsing_rejects_invalid_ports():
    """Port 0 (reserved), out of range, non-numeric."""
    s = "1.2.3.4:0 1.2.3.4:65536 1.2.3.4:99999 1.2.3.4:abc"
    iocs = find_iocs(s)
    assert iocs["socket_addresses"] == []


def test_socket_address_parsing_rejects_missing_pieces():
    iocs = find_iocs("1.2.3.4: :8080")
    assert iocs["socket_addresses"] == []


def test_socket_address_parsing_rejects_invalid_ipv4_octet():
    iocs = find_iocs("999.1.1.1:80")
    assert iocs["socket_addresses"] == []


def test_socket_address_parsing_rejects_domain_port():
    iocs = find_iocs("example.com:8080")
    assert iocs["socket_addresses"] == []


def test_socket_address_parsing_rejects_unbracketed_ipv6():
    """Unbracketed IPv6 is ambiguous with one more group, so we require brackets."""
    iocs = find_iocs("2001:db8::1:8080")
    assert iocs["socket_addresses"] == []


def test_socket_address_parsing_rejects_ipv4_mapped_in_brackets():
    """`_is_valid_ipv6` does not support IPv4-mapped dotted-tail forms, so this
    bracketed host is rejected."""
    iocs = find_iocs("[::ffff:192.0.2.128]:443")
    assert iocs["socket_addresses"] == []


def test_socket_address_coexists_with_ipv4_in_url():
    """A scheme-ful URL with host:port still yields the URL, and the socket
    parser also extracts the host:port (matching existing ipv4-from-url
    behavior). The IPv4 half also surfaces in ipv4s."""
    iocs = find_iocs("https://1.2.3.4:8080/path")
    assert "https://1.2.3.4:8080/path" in iocs["urls"]
    assert "1.2.3.4:8080" in iocs["socket_addresses"]
    assert "1.2.3.4" in iocs["ipv4s"]


def test_socket_address_coexists_with_ipv4():
    iocs = find_iocs("1.2.3.4:8080")
    assert iocs["socket_addresses"] == ["1.2.3.4:8080"]
    assert iocs["ipv4s"] == ["1.2.3.4"]


def test_socket_address_does_not_match_ipv4_cidr():
    iocs = find_iocs("1.2.3.4/24")
    assert iocs["socket_addresses"] == []
    assert iocs["ipv4_cidrs"] == ["1.2.3.4/24"]


def test_socket_address_with_bracketed_ipv6_pin_ipv6_visibility():
    """Pin the current visibility behavior: a bracketed IPv6 socket address
    surfaces in socket_addresses while the inner host also appears in ipv6s
    because the candidate regex allows starting after `[`."""
    iocs = find_iocs("[2001:db8::1]:8080")
    assert iocs["socket_addresses"] == ["[2001:db8::1]:8080"]
    assert iocs["ipv6s"] == ["2001:db8::1"]


def test_ipv4_cidr_parsing():
    s = "1.2.3.4/0 1.2.3.4/10 1.2.3.4/20 1.2.3.4/32"
    iocs = find_iocs(s)
    assert len(iocs["ipv4_cidrs"]) == 4
    assert "1.2.3.4/0" in iocs["ipv4_cidrs"]
    assert "1.2.3.4/10" in iocs["ipv4_cidrs"]
    assert "1.2.3.4/20" in iocs["ipv4_cidrs"]
    assert "1.2.3.4/32" in iocs["ipv4_cidrs"]

    s = "1.2.3.4/0 1.2.3.4/10 1.2.3.4/20 1.2.3.4/32"
    iocs = find_iocs(s, parse_address_from_cidr=False)
    assert len(iocs["ipv4_cidrs"]) == 4
    assert len(iocs["ipv4s"]) == 0


def test_ipv6_cidr_parsing():
    """See https://github.com/fhightower/ioc-finder/issues/121."""
    valid = [
        "2001:db8::/32",
        "::/0",
        "1::/64",
        "::1/128",
        "fe80::/10",
        "FE80::/10",
        "fc00::/7",
        "fe80::1234:5678:9abc:def0/64",
        "2001:db8::/128",
        "2001:0db8:0000:0000:0000:ff00:0042:8329/128",
    ]
    iocs = find_iocs(" ".join(valid))
    assert sorted(iocs["ipv6_cidrs"]) == sorted(valid)


def test_ipv6_cidr_parsing_trailing_period_excluded():
    iocs = find_iocs("Block 2001:db8::/32 at the firewall.")
    assert iocs["ipv6_cidrs"] == ["2001:db8::/32"]


def test_ipv6_cidr_parsing_in_list():
    iocs = find_iocs("2001:db8::/32, fe80::/10")
    assert sorted(iocs["ipv6_cidrs"]) == ["2001:db8::/32", "fe80::/10"]


def test_ipv6_cidr_parsing_rejects_invalid():
    """Bit range out of bounds, missing/empty bits, malformed address shapes."""
    s = "2001:db8::/129 2001:db8::/256 2001:db8::/abc 2001:db8::/ 2001:db8::"
    iocs = find_iocs(s)
    assert iocs["ipv6_cidrs"] == []


def test_ipv6_cidr_parsing_rejects_extra_bit_digit():
    """`2001:db8::/1299` must not partial-match as `2001:db8::/129`."""
    iocs = find_iocs("2001:db8::/1299")
    assert iocs["ipv6_cidrs"] == []


def test_ipv6_cidr_parsing_rejects_triple_colon():
    iocs = find_iocs("2001:db8:::/64")
    assert iocs["ipv6_cidrs"] == []


def test_ipv6_cidr_parsing_rejects_dotted_tail_ipv4_mapped():
    """`_is_valid_ipv6` does not support IPv4-mapped dotted-tail forms, so the
    corresponding CIDR is rejected too."""
    iocs = find_iocs("::ffff:192.0.2.128/128")
    assert iocs["ipv6_cidrs"] == []


def test_ipv6_cidr_default_includes_address_half():
    iocs = find_iocs("2001:db8::/32")
    assert iocs["ipv6_cidrs"] == ["2001:db8::/32"]
    assert iocs["ipv6s"] == ["2001:db8::"]


def test_ipv6_cidr_parse_address_from_cidr_false():
    iocs = find_iocs("2001:db8::/32", parse_address_from_cidr=False)
    assert iocs["ipv6_cidrs"] == ["2001:db8::/32"]
    assert iocs["ipv6s"] == []


def test_ipv6_cidr_not_parsed_as_url():
    """See https://github.com/fhightower/ioc-finder/issues/91 for the IPv4
    counterpart that motivated this removal."""
    iocs = find_iocs("2001:db8::/32")
    assert iocs["urls"] == []


def test_mixed_ipv4_and_ipv6_cidrs():
    iocs = find_iocs("1.2.3.0/24 and 2001:db8::/32")
    assert iocs["ipv4_cidrs"] == ["1.2.3.0/24"]
    assert iocs["ipv6_cidrs"] == ["2001:db8::/32"]


def test_ipv6_cidr_address_half_when_overlaps_with_longer_ipv6():
    """A CIDR's address half must still surface in ipv6s even when it is a
    prefix substring of an unrelated longer IPv6 in the same text. Without the
    fix, the substring guard treated `2001:db8::` as already present (it is, as
    a prefix of `2001:db8::1234`) and skipped re-injecting it, so the CIDR base
    was lost from `ipv6s`. See PR #370 review thread."""
    iocs = find_iocs(
        "2001:db8::1234 is inside 2001:db8::/32",
        included_ioc_types=["ipv6s", "ipv6_cidrs"],
    )
    assert iocs["ipv6_cidrs"] == ["2001:db8::/32"]
    assert sorted(iocs["ipv6s"]) == ["2001:db8::", "2001:db8::1234"]


def test_defanged_ipv6_cidr_is_unreachable():
    """Defanged IPv6 CIDRs like `2001[:]db8[:][:]/32` are intentionally
    unreachable.

    `parse_ipv6_cidrs` runs against the pre-fang text to dodge a known
    `ioc_fanger.fang` quirk (`::/` -> `://`) that would otherwise destroy
    correctly-fanged CIDRs. The trade-off is that an already-defanged CIDR is
    seen by `parse_ipv6_cidrs` before fang has had a chance to refang the
    bracket-style `[:]` markers, so the candidate regex never matches. This
    test pins that behavior so a future change does not silently start
    accepting these without us thinking about it."""
    iocs = find_iocs("2001[:]db8[:][:]/32")
    assert iocs["ipv6_cidrs"] == []


def test_partially_defanged_ipv6_cidr_does_not_yield_truncated_match():
    """A partially-defanged input like `2001[:]db8::/32` must not yield a
    truncated `db8::/32` match. The CIDR candidate regex's lookbehind rejects
    starts immediately after `]` or `)`, the close-brackets used by `[:]` /
    `(:)` defang markers, so the partial host alone never anchors. See PR
    #370 review thread (TRUNCATED false-positive comment)."""
    iocs = find_iocs("2001[:]db8::/32")
    assert iocs["ipv6_cidrs"] == []

    iocs = find_iocs("2001(:)db8::/32")
    assert iocs["ipv6_cidrs"] == []


def test_registry_key_parsing():
    s = r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows HKLM\Software\Microsoft\Windows HKCC\Software\Microsoft\Windows"
    iocs = find_iocs(s)
    assert sorted(
        [
            r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows",
            r"HKLM\Software\Microsoft\Windows",
            r"HKCC\Software\Microsoft\Windows",
        ]
    ) == sorted(iocs["registry_key_paths"])


def test_adsense_publisher_id_parsing():
    s = "pub-1234567891234567"
    iocs = find_iocs(s)
    assert len(iocs["google_adsense_publisher_ids"]) == 1
    iocs["google_adsense_publisher_ids"][0] == "pub-1234567891234567"

    s = "pub-1234567891234567 pub-9383614236930773"
    iocs = find_iocs(s)
    assert len(iocs["google_adsense_publisher_ids"]) == 2
    assert "pub-1234567891234567" in iocs["google_adsense_publisher_ids"]
    assert "pub-9383614236930773" in iocs["google_adsense_publisher_ids"]


def test_analytics_publisher_id_parsing():
    s = "UA-000000-2"
    iocs = find_iocs(s)
    assert len(iocs["google_analytics_tracker_ids"]) == 1
    assert iocs["google_analytics_tracker_ids"][0] == "UA-000000-2"

    s = "UA-000000-2 UA-00000000-99"
    iocs = find_iocs(s)
    assert len(iocs["google_analytics_tracker_ids"]) == 2
    assert "UA-000000-2" in iocs["google_analytics_tracker_ids"]
    assert "UA-00000000-99" in iocs["google_analytics_tracker_ids"]


def test_bitcoin_parsing():
    s = """1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2.
P2SH type starting with the number 3, eg: 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy.
Bech32 type starting with bc1, eg: bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"""
    iocs = find_iocs(s)
    assert len(iocs["bitcoin_addresses"]) == 3
    assert "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2" in iocs["bitcoin_addresses"]
    assert "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy" in iocs["bitcoin_addresses"]
    assert "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" in iocs["bitcoin_addresses"]


def test_xmpp_address_parsing():
    s = """foo@swissjabber.de bar@jabber.zone bom@jabber.sow.as me@example.com"""
    iocs = find_iocs(s)
    assert len(iocs["xmpp_addresses"]) == 3
    assert "foo@swissjabber.de" in iocs["xmpp_addresses"]
    assert "bar@jabber.zone" in iocs["xmpp_addresses"]
    assert "bom@jabber.sow.as" in iocs["xmpp_addresses"]
    assert len(iocs["domains"]) == 4
    # make sure the xmpp addresses are not also parsed as email addresses
    assert len(iocs["email_addresses"]) == 1

    iocs = find_iocs(s, parse_domain_name_from_xmpp_address=False)
    assert len(iocs["xmpp_addresses"]) == 3
    assert "foo@swissjabber.de" in iocs["xmpp_addresses"]
    assert "bar@jabber.zone" in iocs["xmpp_addresses"]
    assert "bom@jabber.sow.as" in iocs["xmpp_addresses"]
    assert len(iocs["domains"]) == 1
    # make sure the xmpp addresses are not also parsed as email addresses
    assert len(iocs["email_addresses"]) == 1


def test_mac_address_parsing():
    s = "AA-F2-C9-A6-B3-4F AB:F2:C9:A6:B3:4F ACF2.C9A6.B34F"

    iocs = find_iocs(s)
    assert len(iocs["mac_addresses"]) == 3
    assert "AA-F2-C9-A6-B3-4F" in iocs["mac_addresses"]
    assert "AB:F2:C9:A6:B3:4F" in iocs["mac_addresses"]
    assert "ACF2.C9A6.B34F" in iocs["mac_addresses"]

    # same thing, just lower-case
    s = "aa-f2-c9-a6-b3-4f ab:f2:c9:a6:b3:4f acf2.c9a6.b34f"
    iocs = find_iocs(s)
    assert len(iocs["mac_addresses"]) == 3
    assert "aa-f2-c9-a6-b3-4f" in iocs["mac_addresses"]
    assert "ab:f2:c9:a6:b3:4f" in iocs["mac_addresses"]
    assert "acf2.c9a6.b34f" in iocs["mac_addresses"]


def test_ssdeep_parsing():
    s = "1536:yB+A8bMtMeRlbIzvDqZL4QzNxVDm+5gt+M2hDDDvNZ3YZ7sU:N4tMsbOGcyrV6BQvnoZ4U"
    iocs = find_iocs(s)
    assert len(iocs["ssdeeps"]) == 1
    assert iocs["ssdeeps"][0] == "1536:yB+A8bMtMeRlbIzvDqZL4QzNxVDm+5gt+M2hDDDvNZ3YZ7sU:N4tMsbOGcyrV6BQvnoZ4U"

    s = "ahdfadsfa 1536:yB+A8bMtMeRlbIzvDqZL4QzNxVDm+5gt+M2hDDDvNZ3YZ7sU:N4tMsbOGcyrV6BQvnoZ4U,000/000/000000001 adfasf"
    iocs = find_iocs(s)
    assert len(iocs["ssdeeps"]) == 1
    assert iocs["ssdeeps"][0] == "1536:yB+A8bMtMeRlbIzvDqZL4QzNxVDm+5gt+M2hDDDvNZ3YZ7sU:N4tMsbOGcyrV6BQvnoZ4U"

    s = """c2b257868686c861d43c6cf3de146b8812778c8283f7d
Threat  Zepakab/Zebrocy Downloader
ssdeep  12288:QYV6MorX7qzuC3QHO9FQVHPF51jgcSj2EtPo/V7I6R+Lqaw8i6hG0:vBXu9HGaVHh4Po/VU6RkqaQ6F"""
    iocs = find_iocs(s)
    assert len(iocs["ssdeeps"]) == 1
    assert iocs["ssdeeps"][0] == "12288:QYV6MorX7qzuC3QHO9FQVHPF51jgcSj2EtPo/V7I6R+Lqaw8i6hG0:vBXu9HGaVHh4Po/VU6RkqaQ6F"

    s = """393216:EW/eKCo9QgoHfHYebwoyC0QStQYEb+G8j3wfVOglnimQyCK+mteYREDWXKF2b:MKg3lbwoyCnCkNHlnimfCSQx8b,"000/000/000000001"
196608:AGSE26mYSK0iwH8HW9TDl0vnvCZwZEkzzeap7R:Ak28siwH8eRSn25k3eg,"000/000/000000002"
98304:O1OCzezOgr4XMP7Af0+Kh7MzplFKuu5XcS9QnCD/VWR6yf4OB6S/mwRTwjf0ih87:k/Y4XMT7YguEXqCD/VWR6yf4Ux/mwR0S,"000/000/000000003"
96:ukILJhn54RewghSib4xGEHVLFNs+4tihJW6jJenUQrsIvpMMjUg:uk0Jx54usxJHh4gJrJenUQrs2pvIg,"000/000/000000004"
196608:rNI4QlKQbWQobu0u3QRBBibfv+Z4Hjy5M+IjunAadLLtt42fAtQSqFhx:rNkK2obu0uBb3K4H28yAGc4RSax,"000/000/000000005"
1536:mFbhArcCMbR0S/kjzU6El4mUIR2JPmvY3lpKa38fTXcTns+b3tfZyCLtRs:obNCMbWpU6SzFAPV3lpCjCsQRZyQt6,"000/000/000000006"
48:CScrEd3jk5BsRSFCWfVsEWABbbpnWSgSX45dc6b5Qla9A+o5R6k7CyNRD5J:XcrEdzHRSFr9sE7XnsDe1CyNRNJ,"000/000/000000007"
24:N8Rw5AF4REesFtPP6k216xoWya1oxOKHHwa8peRK8FdigZY5tODrRRK8RfMfde8:N8Rw5AF4+XPyooa2EKnwaGeRJFYpfwzQ,"000/000/000000008"
1536:yB+A8bMtMeRlbIzvDqZL4QzNxVDm+5gt+M2hDDDvNZ3YZ7sU:N4tMsbOGcyrV6BQvnoZ4U,"000/000/000000009"""
    iocs = find_iocs(s)
    assert len(iocs["ssdeeps"]) == 9
    assert (
        "393216:EW/eKCo9QgoHfHYebwoyC0QStQYEb+G8j3wfVOglnimQyCK+mteYREDWXKF2b:MKg3lbwoyCnCkNHlnimfCSQx8b"
        in iocs["ssdeeps"]
    )
    assert "196608:AGSE26mYSK0iwH8HW9TDl0vnvCZwZEkzzeap7R:Ak28siwH8eRSn25k3eg" in iocs["ssdeeps"]
    assert (
        "98304:O1OCzezOgr4XMP7Af0+Kh7MzplFKuu5XcS9QnCD/VWR6yf4OB6S/mwRTwjf0ih87:k/Y4XMT7YguEXqCD/VWR6yf4Ux/mwR0S"
        in iocs["ssdeeps"]
    )
    assert "96:ukILJhn54RewghSib4xGEHVLFNs+4tihJW6jJenUQrsIvpMMjUg:uk0Jx54usxJHh4gJrJenUQrs2pvIg" in iocs["ssdeeps"]
    assert (
        "196608:rNI4QlKQbWQobu0u3QRBBibfv+Z4Hjy5M+IjunAadLLtt42fAtQSqFhx:rNkK2obu0uBb3K4H28yAGc4RSax" in iocs["ssdeeps"]
    )
    assert (
        "1536:mFbhArcCMbR0S/kjzU6El4mUIR2JPmvY3lpKa38fTXcTns+b3tfZyCLtRs:obNCMbWpU6SzFAPV3lpCjCsQRZyQt6"
        in iocs["ssdeeps"]
    )
    assert (
        "48:CScrEd3jk5BsRSFCWfVsEWABbbpnWSgSX45dc6b5Qla9A+o5R6k7CyNRD5J:XcrEdzHRSFr9sE7XnsDe1CyNRNJ" in iocs["ssdeeps"]
    )
    assert (
        "24:N8Rw5AF4REesFtPP6k216xoWya1oxOKHHwa8peRK8FdigZY5tODrRRK8RfMfde8:N8Rw5AF4+XPyooa2EKnwaGeRJFYpfwzQ"
        in iocs["ssdeeps"]
    )
    assert "1536:yB+A8bMtMeRlbIzvDqZL4QzNxVDm+5gt+M2hDDDvNZ3YZ7sU:N4tMsbOGcyrV6BQvnoZ4U" in iocs["ssdeeps"]


def test_imphash_parsing():
    names = ["imphash", "import hash"]
    templates = [
        """SHA-256 093e394933c4545ba7019f511961b9a5ab91156cf791f45de074acad03d1a44a
Dropper {}: 18ddf28a71089acdbab5038f58044c0a
C2 IP: 210.209.127.8:443""",
        "{}: 18ddf28a71089acdbab5038f58044c0a",
        "{} 18ddf28a71089acdbab5038f58044c0a",
        "{}  18ddf28a71089acdbab5038f58044c0a",
        "{}:     18ddf28a71089acdbab5038f58044c0a",
        "{}\t18ddf28a71089acdbab5038f58044c0a",
        "{}\n18ddf28a71089acdbab5038f58044c0a",
        "{} - 18ddf28a71089acdbab5038f58044c0a",
    ]

    for template in templates:
        for name in names:
            print(template)
            iocs = find_iocs(template.format(name))
            assert len(iocs["imphashes"]) == 1
            assert iocs["imphashes"] == ["18ddf28a71089acdbab5038f58044c0a"]
            assert len(iocs["md5s"]) == 0

            iocs = find_iocs(template.format(name.upper()))
            assert len(iocs["imphashes"]) == 1
            assert iocs["imphashes"] == ["18ddf28a71089acdbab5038f58044c0a"]
            assert len(iocs["md5s"]) == 0


def test_authentihash():
    names = ["authentihash"]
    templates = [
        "{} 3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{}   3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{}: 3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{}:     3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{} - 3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{}-3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{}\t3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
        "{}\n3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4",
    ]

    for template in templates:
        for name in names:
            print(template)
            iocs = find_iocs(template.format(name))
            assert len(iocs["authentihashes"]) == 1
            assert iocs["authentihashes"] == ["3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4"]
            assert len(iocs["sha256s"]) == 0

            iocs = find_iocs(template.format(name.upper()))
            assert len(iocs["authentihashes"]) == 1
            assert iocs["authentihashes"] == ["3f1b149d07e7e8636636b8b7f7043c40ed64a10b28986181fb046c498432c2d4"]
            assert len(iocs["sha256s"]) == 0


def test_user_agents():
    s = "Mozilla/4.0 (compatible; MSIE 7.0b; Windows NT 5.1; .NET CLR 1.1.4322; InfoPath.1)"
    iocs = find_iocs(s)
    assert len(iocs["user_agents"]) == 1
    assert iocs["user_agents"] == ["Mozilla/4.0 (compatible; MSIE 7.0b; Windows NT 5.1; .NET CLR 1.1.4322; InfoPath.1)"]

    s = "mozilla/5.0 (windows nt 6.1; wow64) applewebkit/535.11 (khtml, like gecko) chrome/17.0.963.56 safari/535.11 mozilla/5.0 (windows nt 6.1; wow64; rv:11.0) gecko firefox/11.0"
    iocs = find_iocs(s)
    assert len(iocs["user_agents"]) == 2
    assert (
        "mozilla/5.0 (windows nt 6.1; wow64) applewebkit/535.11 (khtml, like gecko) chrome/17.0.963.56 safari/535.11"
        in iocs["user_agents"]
    )
    assert "mozilla/5.0 (windows nt 6.1; wow64; rv:11.0) gecko firefox/11.0" in iocs["user_agents"]

    # test the same thing as above but with different casing to make sure the cases are matched and maintained properly
    s = "Mozilla/5.0 (Windows nt 6.1; wow64) Applewebkit/535.11 (khtml, like Gecko) Chrome/17.0.963.56 Safari/535.11 Mozilla/5.0 (Windows nt 6.1; wow64; rv:11.0) Gecko Firefox/11.0"
    iocs = find_iocs(s)
    assert len(iocs["user_agents"]) == 2
    assert (
        "Mozilla/5.0 (Windows nt 6.1; wow64) Applewebkit/535.11 (khtml, like Gecko) Chrome/17.0.963.56 Safari/535.11"
        in iocs["user_agents"]
    )
    assert "Mozilla/5.0 (Windows nt 6.1; wow64; rv:11.0) Gecko Firefox/11.0" in iocs["user_agents"]


def test_user_agent_does_not_swallow_trailing_tlp_label():
    """See https://github.com/fhightower/ioc-finder/issues/227."""
    s = "Mozilla/4.0 (compatible; MSIE 7.0b; Windows NT 5.1; .NET CLR 1.1.4322; InfoPath.1) TLP:RED"
    iocs = find_iocs(s)
    assert iocs["user_agents"] == ["Mozilla/4.0 (compatible; MSIE 7.0b; Windows NT 5.1; .NET CLR 1.1.4322; InfoPath.1)"]
    assert iocs["tlp_labels"] == ["TLP:RED"]


def test_user_agent_does_not_swallow_trailing_tlp_label_with_versioned_platform():
    s = "Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/89.0 TLP:AMBER"
    iocs = find_iocs(s)
    assert iocs["user_agents"] == ["Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/89.0"]
    assert iocs["tlp_labels"] == ["TLP:AMBER"]


def test_user_agent_drops_bare_platform_followed_by_colon():
    s = "Mozilla/5.0 (X11) Gecko Chrome HOST: example.com"
    iocs = find_iocs(s)
    assert iocs["user_agents"] == ["Mozilla/5.0 (X11) Gecko Chrome"]
    assert "example.com" in iocs["domains"]


def test_user_agent_keeps_versioned_platform_before_colon():
    """A platform that carries a numeric version is kept even when the next
    char is ':' (e.g. ':443' acting like a port number). The trailing ':443'
    is not a valid platform start, so the user_agent loop exits cleanly."""
    s = "Mozilla/5.0 (X11; Linux x86_64) Chrome/91.0:443/foo"
    iocs = find_iocs(s)
    assert iocs["user_agents"] == ["Mozilla/5.0 (X11; Linux x86_64) Chrome/91.0"]


def test_monero_addresses():
    result = find_iocs(
        "496aKKdqF1xQSSEzw7wNrkZkDUsCD5cSmNCfVhVgEps52WERBcLDGzdF5UugmFoHMm9xRJdewvK2TFfAJNwEV25rTcVF5Vp"
    )
    assert result["monero_addresses"] == [
        "496aKKdqF1xQSSEzw7wNrkZkDUsCD5cSmNCfVhVgEps52WERBcLDGzdF5UugmFoHMm9xRJdewvK2TFfAJNwEV25rTcVF5Vp"
    ]

    s = "49Bmp3SfddJRRGNW7GhHyAA2JgcYmZ4EGEix6p3eMNFCd15P2VsK9BHWcZWUNYF3nhf17MoRTRK4j5b7FUMA9zanSn9D3Nk 498s2XeKWYSEhQHGxdMULWdrpaKvSkDsq4855mCuksNL6ez2dk4mMQm8epbr9xvn5LgLPzD5uL9EGeRqWUdEZha1HmZqcyh"
    result = find_iocs(s)
    assert (
        "49Bmp3SfddJRRGNW7GhHyAA2JgcYmZ4EGEix6p3eMNFCd15P2VsK9BHWcZWUNYF3nhf17MoRTRK4j5b7FUMA9zanSn9D3Nk"
        in result["monero_addresses"]
    )
    assert (
        "498s2XeKWYSEhQHGxdMULWdrpaKvSkDsq4855mCuksNL6ez2dk4mMQm8epbr9xvn5LgLPzD5uL9EGeRqWUdEZha1HmZqcyh"
        in result["monero_addresses"]
    )


def test_nano_addresses():
    # The genesis account, the burn address and a legacy xrb_ address.
    s = (
        "pay nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3, "
        "burn nano_1111111111111111111111111111111111111111111111111111hifc8npp. "
        "old: xrb_1ipx847tk8o46pwxt5qjdbncjqcbwcc1rrmqnkztrfjy5k7z4imsrata9est"
    )
    result = find_iocs(s, included_ioc_types=["nano_addresses"])
    assert sorted(result["nano_addresses"]) == [
        "nano_1111111111111111111111111111111111111111111111111111hifc8npp",
        "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
        "xrb_1ipx847tk8o46pwxt5qjdbncjqcbwcc1rrmqnkztrfjy5k7z4imsrata9est",
    ]


def test_nano_addresses_rejects_malformed():
    s = " ".join(
        [
            # first character must be 1 or 3
            "nano_5t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            # '0' and 'v' are not in Nano's alphabet
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuoh0v",
            # one character too long, and glued to a word
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr33",
            "xnano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
            # right shape, but the last character is changed, so the blake2b checksum does not match
            "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr1",
            "xrb_1ipx847tk8o46pwxt5qjdbncjqcbwcc1rrmqnkztrfjy5k7z4imsrata9esa",
        ]
    )
    result = find_iocs(s, included_ioc_types=["nano_addresses"])
    assert result["nano_addresses"] == []


def test_included_ioc_types_none_uses_defaults():
    result = find_iocs("example.com", included_ioc_types=None)
    assert "domains" in result
    assert "example.com" in result["domains"]
