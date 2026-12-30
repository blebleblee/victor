"""Unit tests for BIND9 and ISC DHCP parsers."""

from __future__ import annotations

import random
import time

from victor.parsers.bind import parse_named_conf, parse_zone_file
from victor.parsers.dhcpd import normalize_mac, parse_dhcpd_conf, parse_dhcpd_leases


def test_parse_named_conf_with_includes_and_views() -> None:
    root_conf = """
    // SLES 15 named.conf
    options {
        directory "/var/lib/named";
        forwarders { 127.0.0.1 port 5353; };
        forward only;
        allow-transfer { 192.168.0.3; };
        also-notify { 192.168.0.3; };
        dnssec-validation auto;
    };
    # Include zones and missing optional file
    include "/etc/named.d/zones.conf";
    include "/etc/named.conf.include";
    """
    zones_conf = """
    /* Primary zones */
    key "dhcp-key" {
        algorithm hmac-sha256;
        secret "dGVzdA==";
    };
    zone "home.arpa" IN {
        type master;
        file "master/home.arpa.zone";
        allow-update { key "dhcp-key"; };
    };
    view "internal" {
        zone "lab.home.arpa" {
            type primary;
            file "master/lab.home.arpa.zone";
            allow-update { key "dhcp-key"; };
        };
    };
    """

    def loader(path: str) -> str | None:
        if path == "/etc/named.d/zones.conf":
            return zones_conf
        return None

    parsed = parse_named_conf(root_conf, file_loader=loader)
    assert parsed.directory == "/var/lib/named"
    assert parsed.forward_mode == "only"
    assert len(parsed.forwarders) == 1
    assert parsed.forwarders[0].address == "127.0.0.1"
    assert parsed.forwarders[0].port == 5353
    assert parsed.allow_transfer == ["192.168.0.3"]
    assert parsed.also_notify == ["192.168.0.3"]
    assert parsed.keys == ["dhcp-key"]
    assert parsed.included_files == ["/etc/named.d/zones.conf"]
    assert parsed.missing_includes == ["/etc/named.conf.include"]
    assert parsed.zones["home.arpa"].zone_type == "master"
    assert parsed.zones["home.arpa"].allow_update == ["key:dhcp-key"]
    assert parsed.zones["lab.home.arpa"].zone_type == "master"


def test_parse_zone_file_multiline_soa_and_inherited_owners() -> None:
    zone_text = """
$ORIGIN home.arpa.
$TTL 1D
@   IN SOA  ns1.home.arpa. hostmaster.home.arpa. (
                2026112401 ; serial
                3H         ; refresh
                15M        ; retry
                1W         ; expire
                1D )       ; minimum
    IN NS   ns1.home.arpa.
    IN NS   ns2.home.arpa.

ns1     IN A    192.168.0.2
ns2     A       192.168.0.3
laptop  300 IN A 192.168.0.50
        IN DHCID ( AAABBBCCC )
note    IN TXT  "hello; world" ; trailing comment
"""
    parsed = parse_zone_file(zone_text, origin="home.arpa")
    assert parsed.default_ttl == "1D"
    assert parsed.soa is not None
    assert parsed.soa.serial == 2026112401
    assert parsed.soa.mname == "ns1.home.arpa."

    ns_records = [r for r in parsed.records if r.rtype == "NS"]
    assert len(ns_records) == 2
    assert all(r.fqdn == "home.arpa" for r in ns_records)

    laptop_records = [r for r in parsed.records if r.fqdn == "laptop.home.arpa"]
    assert [r.rtype for r in laptop_records] == ["A", "DHCID"]
    assert laptop_records[0].ttl == "300"
    assert laptop_records[0].rdata == "192.168.0.50"

    txt_rec = next(r for r in parsed.records if r.rtype == "TXT")
    assert txt_rec.rdata == '"hello; world"'


def test_parse_dhcpd_conf_and_leases() -> None:
    dhcpd_conf = """
    authoritative;
    ddns-update-style interim;
    ddns-updates on;
    option domain-name "home.arpa";
    option domain-name-servers 192.168.0.2, 192.168.0.3;

    failover peer "homelab-dhcp" {
        primary;
        address 192.168.0.2;
        port 647;
        peer address 192.168.0.3;
        peer port 647;
        max-response-delay 60;
        max-unacked-updates 10;
        load balance max seconds 3;
        mclt 1800;
        split 128;
    }

    subnet 192.168.0.0 netmask 255.255.254.0 {
        option routers 192.168.0.1;
        pool {
            failover peer "homelab-dhcp";
            range 192.168.0.100 192.168.0.250;
        }
    }

    include "/etc/dhcpd.d/static.conf";

    zone home.arpa. {
        primary 192.168.0.2;
        key dhcp-key;
    }
    """
    static_conf = """
    group {
        host nas {
            hardware ethernet AA-BB-CC-DD-EE-01;
            fixed-address 192.168.0.10;
            option host-name "nas";
        }
    }
    """

    parsed = parse_dhcpd_conf(
        dhcpd_conf,
        file_loader=lambda p: static_conf if p == "/etc/dhcpd.d/static.conf" else None,
    )
    assert parsed.authoritative is True
    assert parsed.ddns_update_style == "interim"
    assert parsed.domain_name == "home.arpa"
    assert parsed.domain_name_servers == ["192.168.0.2", "192.168.0.3"]
    assert "homelab-dhcp" in parsed.failover_peers
    peer = parsed.failover_peers["homelab-dhcp"]
    assert peer.role == "primary"
    assert peer.mclt == 1800
    assert peer.split == 128
    assert len(parsed.subnets) == 1
    assert parsed.subnets[0].cidr == "192.168.0.0/23"
    assert parsed.subnets[0].pools[0].ranges == [("192.168.0.100", "192.168.0.250")]
    assert len(parsed.hosts) == 1
    assert parsed.hosts[0].mac == "aa:bb:cc:dd:ee:01"
    assert parsed.hosts[0].fixed_addresses == ["192.168.0.10"]
    assert parsed.zones[0].zone == "home.arpa"

    leases_text = """
    lease 192.168.0.120 {
        starts 2 2026/11/24 08:00:00;
        ends 2 2026/11/24 12:00:00;
        binding state active;
        hardware ethernet aa:bb:cc:dd:ee:99;
        client-hostname "old-phone";
    }
    lease 192.168.0.120 {
        starts 2 2026/11/24 12:00:00;
        ends 2 2026/11/24 20:00:00;
        binding state free;
        hardware ethernet aa:bb:cc:dd:ee:99;
        client-hostname "phone";
    }
    """
    leases = parse_dhcpd_leases(leases_text)
    assert leases["192.168.0.120"].binding_state == "free"
    assert leases["192.168.0.120"].client_hostname == "phone"
    assert normalize_mac("A-B-C-D-E-F") == "0a:0b:0c:0d:0e:0f"


def test_parse_named_conf_dnssec_policy_and_zone_options() -> None:
    conf = """
    dnssec-policy "example-no-rotate" {
        keys {
            ksk key-directory lifetime unlimited algorithm ecdsap256sha256;
            zsk key-directory lifetime unlimited algorithm ecdsap256sha256;
        };
        nsec3param;
    };
    options {
        directory "/var/lib/named";
    };
    zone "example.home" IN {
        type master;
        file "master/example.home.zone";
        dnssec-policy "example-no-rotate";
        key-directory "/var/lib/named";
        inline-signing yes;
    };
    """
    parsed = parse_named_conf(conf)
    assert "example-no-rotate" in parsed.dnssec_policies
    assert any(
        "ecdsap256sha256" in s for s in parsed.dnssec_policies["example-no-rotate"].statements
    )
    z = parsed.zones["example.home"]
    assert z.dnssec_policy == "example-no-rotate"
    assert z.key_directory == "/var/lib/named"
    assert z.inline_signing is True


def test_parse_named_conf_acl_logging_controls_stats_and_unmodeled() -> None:
    conf = """
    acl "trusted" { 192.168.0.0/23; localhost; !192.168.0.99; };
    logging {
        channel default_debug { file "data/named.run"; severity dynamic; };
        category default { default_debug; };
    };
    controls { inet 127.0.0.1 port 953 allow { localhost; } keys { "rndc-key"; }; };
    statistics-channels { inet 127.0.0.1 port 8053 allow { trusted; }; };
    managed-keys { "." initial-key 257 3 8 "AwEAAa=="; };
    server 192.168.0.3 { bogus yes; };
    options { directory "/var/lib/named"; };
    """
    parsed = parse_named_conf(conf)
    assert "trusted" in parsed.acls
    assert parsed.acls["trusted"].statements == [
        "192.168.0.0/23;",
        "localhost;",
        "!192.168.0.99;",
    ]
    assert parsed.logging is not None
    assert parsed.logging.statements == [
        'channel default_debug { file "data/named.run"; severity dynamic; };',
        "category default { default_debug; };",
    ]
    assert parsed.controls is not None
    assert parsed.controls.statements == [
        'inet 127.0.0.1 port 953 allow { localhost; } keys { "rndc-key"; };'
    ]
    assert parsed.statistics_channels is not None
    assert parsed.statistics_channels.statements == ["inet 127.0.0.1 port 8053 allow { trusted; };"]
    assert parsed.unmodeled_statements == ["managed-keys", "server"]

    empty_ctrl = parse_named_conf('controls {}; options { directory "/var/lib/named"; };')
    assert empty_ctrl.controls is not None
    assert empty_ctrl.controls.statements == []
    assert empty_ctrl.unmodeled_statements == []


def test_parse_dhcpd_nested_conditionals_do_not_hang() -> None:
    conf = """
    failover peer "homelab-dhcp" {
        primary;
        if exists agent.circuit-id { log(info, "relay"); }
        address 192.168.0.2;
        mclt 1800;
    }
    subnet 192.168.0.0 netmask 255.255.254.0 {
        pool {
            if substring (option vendor-class-identifier, 0, 9) = "PXEClient" {
                filename "pxelinux.0";
            } else {
                filename "ipxe.efi";
            }
            range 192.168.1.10 192.168.1.20;
        }
    }
    host pxe-box {
        if exists user-class and option user-class = "iPXE" {
            filename "http://boot.local/menu.ipxe";
        }
        hardware ethernet aa:bb:cc:dd:ee:44;
        fixed-address 192.168.0.44;
    }
    zone home.arpa. {
        if 1 = 1 { ignore client-updates; }
        primary 192.168.0.2;
        key dhcp-key;
    }
    } // stray closing brace
    """
    parsed = parse_dhcpd_conf(conf)
    assert parsed.failover_peers["homelab-dhcp"].address == "192.168.0.2"
    assert parsed.subnets[0].pools[0].ranges == [("192.168.1.10", "192.168.1.20")]
    assert parsed.hosts[0].mac == "aa:bb:cc:dd:ee:44"
    assert parsed.hosts[0].fixed_addresses == ["192.168.0.44"]
    assert parsed.zones[0].key == "dhcp-key"

    # ISC example style: bare `range` directly inside `subnet { ... }` (without `pool { ... }`).
    bare_range_cfg = parse_dhcpd_conf(
        """
        subnet 192.168.0.0 netmask 255.255.254.0 {
            range 192.168.1.100 192.168.1.200;
            option routers 192.168.0.1;
        }
        """
    )
    assert bare_range_cfg.subnets[0].pools[0].failover_peer is None
    assert bare_range_cfg.subnets[0].pools[0].ranges == [("192.168.1.100", "192.168.1.200")]

    leases = parse_dhcpd_leases(
        """
        lease 192.168.1.15 {
            starts 2 2026/11/25 10:00:00;
            on commit { set ddns-fwd-name = "foo.home.arpa"; }
            binding state active;
            hardware ethernet 00:11:22:33:44:55;
            client-hostname "foo";
        }
        """
    )
    assert leases["192.168.1.15"].mac == "00:11:22:33:44:55"
    assert leases["192.168.1.15"].client_hostname == "foo"


def test_parse_zone_file_ttl_unknown_rrtypes_and_directives() -> None:
    root_zone = """
$TTL 1D
@ IN SOA ns1 admin ( 2026112501 3H 15M 1W 1D )
  IN NS ns1
web     3600 SSHFP 1 1 abcdef
app     IN 1h HTTPS 1 . alpn=h2
tls     1d12h TLSA 3 1 1 01234567
sub     300 DS 12345 13 2 deadbeef
$INCLUDE "/var/lib/named/master/extra.inc"
$GENERATE 10-12 dyn-$ A 192.168.0.$
after   IN A 192.168.0.99
"""
    inc_zone = 'extra 600 IN TXT "included"\n'

    parsed = parse_zone_file(
        root_zone,
        origin="home.arpa",
        source_path="/var/lib/named/master/home.arpa.zone",
        file_loader=lambda p: inc_zone if p == "/var/lib/named/master/extra.inc" else None,
    )
    by_owner = {(r.owner, r.rtype): r for r in parsed.records}
    assert by_owner[("web", "SSHFP")].ttl == "3600"
    assert by_owner[("app", "HTTPS")].ttl == "1h"
    assert by_owner[("tls", "TLSA")].ttl == "1d12h"
    assert by_owner[("sub", "DS")].ttl == "300"
    assert ("extra", "TXT") in by_owner
    assert ("after", "A") in by_owner
    assert any("$GENERATE" in w for w in parsed.warnings)

    # Without file_loader, $INCLUDE emits a warning and records missing_includes.
    no_loader = parse_zone_file(root_zone, origin="home.arpa")
    assert any("$INCLUDE" in w for w in no_loader.warnings)
    assert no_loader.missing_includes == ["/var/lib/named/master/extra.inc"]

    # Repeated valid $INCLUDE with different origins expands all copies; true cycle warns.
    multi_root = """
$TTL 1D
@ IN SOA ns1 admin ( 2026112501 3H 15M 1W 1D )
  IN NS ns1
$INCLUDE "a.inc" sub1
$INCLUDE "a.inc" sub2
after IN A 192.168.0.50
"""
    files = {
        "/var/lib/named/a.inc": '$TTL 60\nx IN TXT "hi"\n',
        "/var/lib/named/loop_a.inc": '$INCLUDE "loop_b.inc"\n',
        "/var/lib/named/loop_b.inc": '$INCLUDE "loop_a.inc"\n',
    }
    multi_parsed = parse_zone_file(
        multi_root,
        origin="home.arpa",
        source_path="/var/lib/named/master/home.arpa.zone",
        directory="/var/lib/named",
        file_loader=lambda p: files.get(p),
    )
    assert multi_parsed.default_ttl == "1D"
    assert not any("cycle" in w.lower() for w in multi_parsed.warnings)
    txt_by_fqdn = {r.fqdn: r for r in multi_parsed.records if r.rtype == "TXT"}
    assert "x.sub1.home.arpa" in txt_by_fqdn
    assert "x.sub2.home.arpa" in txt_by_fqdn
    assert txt_by_fqdn["x.sub1.home.arpa"].ttl == "60"
    after_rec = next(r for r in multi_parsed.records if r.owner == "after")
    assert after_rec.ttl is None

    cycle_parsed = parse_zone_file(
        '$TTL 1D\n$INCLUDE "loop_a.inc"\n',
        origin="home.arpa",
        source_path="/var/lib/named/master/home.arpa.zone",
        directory="/var/lib/named",
        file_loader=lambda p: files.get(p),
    )
    assert any("cycle" in w.lower() for w in cycle_parsed.warnings)
    assert any("$GENERATE" in w for w in no_loader.warnings)


def test_parse_named_conf_case_views_and_escaped_quotes() -> None:
    conf = r"""
    dnssec-policy "quoted-pol" {
        keys { ksk lifetime unlimited algorithm "ecdsa\"256\\test"; };
    };
    view "internal" {
        zone "Home.Arpa" { type master; file "master/internal.home.arpa.zone"; };
    };
    view "external" {
        zone "HOME.ARPA." { type master; file "master/external.home.arpa.zone"; };
    };
    """
    parsed = parse_named_conf(conf)
    assert "home.arpa" in parsed.zones
    assert parsed.zones["home.arpa"].file == "master/internal.home.arpa.zone"
    assert parsed.view_zones["external"]["home.arpa"].file == "master/external.home.arpa.zone"
    assert parsed.duplicate_view_zones == ["home.arpa"]
    stmt = " ".join(parsed.dnssec_policies["quoted-pol"].statements)
    assert r'"ecdsa\"256\\test"' in stmt
    # Re-parsing the rendered dnssec-policy preserves validity and exact token value.
    reparsed = parse_named_conf(f'dnssec-policy "quoted-pol" {{ {stmt} }};')
    assert " ".join(reparsed.dnssec_policies["quoted-pol"].statements) == stmt


def test_parsers_fuzz_randomized_inputs_complete_quickly() -> None:
    rng = random.Random(20261125)
    dhcp_frags = [
        'host h{i} {{ if exists user-class {{ filename "a"; }} fixed-address 192.168.0.10; }}',
        (
            'pool {{ if substring(x,0,1) = "a" {{ deny members of "b"; }} '
            "range 192.168.1.1 192.168.1.2; }}"
        ),
        'failover peer "p" {{ primary; {{ nested {{ }} }} }}',
        "subnet 192.168.0.0 netmask 255.255.254.0 {{ option routers 192.168.0.1; }}",
        'include "/etc/missing.conf";',
        "{{ }}",
        "}}",
        ";",
    ]
    bind_frags = [
        'options {{ directory "/var/lib/named"; }};',
        'view "v{i}" {{ zone "Example.{i}" {{ type master; file "m"; }}; }};',
        'dnssec-policy "p{i}" {{ keys {{ ksk key-directory "a\\"b"; }}; }};',
        "{{ }}",
        "}}",
        ";",
    ]
    zone_frags = [
        "$TTL 1D",
        "$ORIGIN sub{i}",
        "$GENERATE 1-3 h-$ A 192.168.0.$",
        '$INCLUDE "inc{i}.zone"',
        "w{i} 3600 SSHFP 1 1 abcd",
        "x{i} IN 60 HTTPS 1 .",
        "@ IN SOA ns1 hostmaster ( 1 2 3 4 5 )",
        "; comment",
    ]

    start = time.monotonic()
    for seed_idx in range(40):
        rng.seed(seed_idx)
        dhcp_text = "\n".join(rng.choice(dhcp_frags).format(i=j) for j in range(12))
        named_text = "\n".join(rng.choice(bind_frags).format(i=j) for j in range(12))
        zone_text = "\n".join(rng.choice(zone_frags).format(i=j) for j in range(12))

        parse_dhcpd_conf(dhcp_text)
        parse_dhcpd_leases(f"lease 192.168.1.{seed_idx} {{\n{dhcp_text}\n}}")
        parse_named_conf(named_text)
        parse_zone_file(zone_text, origin="home.arpa")
    elapsed = time.monotonic() - start
    assert elapsed < 2.0


def test_parse_dhcpd_conf_global_option_routers() -> None:
    conf = """
    option routers 192.168.0.1;
    option domain-name-servers 192.168.0.2, 192.168.0.3;
    subnet 192.168.0.0 netmask 255.255.254.0 {
        range 192.168.1.100 192.168.1.200;
    }
    """
    parsed = parse_dhcpd_conf(conf)
    assert parsed.routers == ["192.168.0.1"]
    assert parsed.subnets[0].routers == []


def test_parse_dhcpd_switched_off_host_comment_lines() -> None:
    hosts_text = """#########################################
# Template:
# host \t\t\t{ hardware ethernet ; option host-name ""; fixed-address 192.168.2; }
#########################################
### room 192.168.0.50-59
host tv \t\t{ hardware ethernet aa:bb:cc:00:00:50; fixed-address 192.168.0.50; }   # owner
#OFF-20261216 host oldtv \t{ hardware ethernet AA:BB:CC:00:00:51; fixed-address 192.168.0.51;}
# host plain { hardware ethernet aa:bb:cc:00:00:52; fixed-address 192.168.0.52; }   # note
#OFF host nofixed { hardware ethernet aa:bb:cc:00:00:53; always-broadcast on; }
#OFF host open { hardware ethernet aa:bb:cc:00:00:54; fixed-address 192.168.0.54;
#OFF host twice { hardware ethernet aa:bb:cc:00:00:55; } host x { }
#OFFhost glued { hardware ethernet aa:bb:cc:00:00:56; }
# a comment that mentions host tv { nothing }
#OFF host nested { group { } hardware ethernet aa:bb:cc:00:00:57; }
"""
    parsed = parse_dhcpd_conf(
        'include "/etc/dhcpd.static";\n',
        file_loader=lambda path: hosts_text if path == "/etc/dhcpd.static" else None,
    )
    assert [h.name for h in parsed.hosts] == ["tv"]
    off = {h.name: h for h in parsed.disabled_hosts}
    # Not taken: the template (no name), an unclosed block, two statements, a tag glued to
    # `host`, prose, a nested block.
    assert list(off) == ["oldtv", "plain", "nofixed"]
    assert off["oldtv"].disabled_tag == "OFF-20261216"
    assert off["oldtv"].mac == "aa:bb:cc:00:00:51"
    assert off["oldtv"].fixed_addresses == ["192.168.0.51"]
    assert off["oldtv"].statements == []
    assert off["oldtv"].source_file == "/etc/dhcpd.static"
    assert off["plain"].disabled_tag == ""
    assert off["nofixed"].fixed_addresses == [] and off["nofixed"].disabled_tag == "OFF"
    assert off["nofixed"].statements == ["always-broadcast on"]


def test_parse_dhcpd_switched_off_look_alikes_are_reported() -> None:
    lines = [
        '# host \t\t\t{ hardware ethernet ; option host-name ""; fixed-address 192.168.2; }',
        "#OFF HOST upper { hardware ethernet aa:bb:cc:00:00:40; fixed-address 192.168.0.40; }",
        "# OFF host spaced { hardware ethernet aa:bb:cc:00:00:41; }",
        "#OFF host multi { hardware ethernet aa:bb:cc:00:00:42;",
        "#OFF host two { hardware ethernet aa:bb:cc:00:00:43; } host y { }",
        "#OFF host after { hardware ethernet aa:bb:cc:00:00:44; } fixed",
        '#OFF host "quoted" { hardware ethernet aa:bb:cc:00:00:45; }',
        "#OFF host nomac { fixed-address 192.168.0.46; }",
        "#OFF\u00a0host nbsp { hardware ethernet aa:bb:cc:00:00:47; }",
        '#OFF host semi { hardware ethernet aa:bb:cc:00:00:48; option x "a;b}"; }',
        "# host names below are free text",
    ]
    parsed = parse_dhcpd_conf("\n".join(lines) + "\n", source_path="/etc/dhcpd.static")
    assert [(h.name, h.disabled_tag) for h in parsed.disabled_hosts] == [("upper", "OFF")]
    assert parsed.skipped_disabled_hosts == [
        "/etc/dhcpd.static:3: not `#<tag> host NAME { ... }` (tag glued to `host` or not one word)",
        "/etc/dhcpd.static:4: not one complete single-line `{ ... }` block",
        "/etc/dhcpd.static:5: not one complete single-line `{ ... }` block",
        "/etc/dhcpd.static:6: text after the closing `}`",
        "/etc/dhcpd.static:7: no plain host name before `{`",
        "/etc/dhcpd.static:8: no valid `hardware ethernet` address",
        "/etc/dhcpd.static:9: not `#<tag> host NAME { ... }` (tag glued to `host` or not one word)",
        "/etc/dhcpd.static:10: a quoted string holds `;`, `{` or `}`",
    ]
