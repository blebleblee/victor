"""ISC DHCP dhcpd.conf and dhcpd.leases parsers."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass

from pydantic import BaseModel, Field

FileLoader = Callable[[str], str | None]


class DhcpFailoverPeer(BaseModel):
    """ISC DHCP failover peer configuration block."""

    name: str
    role: str = "unknown"  # "primary" or "secondary"
    address: str | None = None
    port: int | None = None
    peer_address: str | None = None
    peer_port: int | None = None
    max_response_delay: int | None = None
    max_unacked_updates: int | None = None
    load_balance_max_seconds: int | None = None
    mclt: int | None = None
    split: int | None = None
    hba: str | None = None


class DhcpPool(BaseModel):
    """Dynamic address pool inside an ISC DHCP subnet."""

    failover_peer: str | None = None
    ranges: list[tuple[str, str]] = Field(default_factory=list)
    statements: list[str] = Field(
        default_factory=list, description="Every statement except `failover peer` and `range`."
    )


class DhcpSubnet(BaseModel):
    """ISC DHCP subnet declaration."""

    network: str
    netmask: str
    cidr: str
    routers: list[str] = Field(default_factory=list)
    pools: list[DhcpPool] = Field(default_factory=list)
    statements: list[str] = Field(
        default_factory=list, description="Every statement except pools, ranges and hosts."
    )


class DhcpHostReservation(BaseModel):
    """Static `host` reservation parsed from dhcpd.conf."""

    name: str
    mac: str | None = None
    fixed_addresses: list[str] = Field(default_factory=list)
    hostname: str | None = None
    ddns_hostname: str | None = None
    source_file: str | None = None
    statements: list[str] = Field(
        default_factory=list,
        description="Every statement of the block except `hardware ethernet` and `fixed-address`, "
        "in order, as written (strings quoted).",
    )
    disabled_tag: str | None = Field(
        default=None,
        description="Set for a switched-off reservation written as a comment line "
        "`#<tag> host NAME { ... }`: the tag text right after `#` (may be empty).",
    )


class DhcpZoneUpdate(BaseModel):
    """DDNS `zone` declaration inside dhcpd.conf."""

    zone: str
    primary: str | None = None
    key: str | None = None


class DhcpConfig(BaseModel):
    """Structured representation of an ISC DHCP dhcpd.conf file."""

    ddns_update_style: str | None = None
    ddns_updates: str | None = None
    authoritative: bool = False
    domain_name: str | None = None
    domain_name_servers: list[str] = Field(default_factory=list)
    routers: list[str] = Field(default_factory=list)
    global_statements: list[str] = Field(
        default_factory=list,
        description="Top-level statements of dhcpd.conf itself that victor has no model for "
        "(options, `if`/`elsif`/`else` blocks, classes), in order, as written.",
    )
    main_includes: list[str] = Field(
        default_factory=list, description="Files that dhcpd.conf itself includes, in order."
    )
    unsupported_blocks: list[str] = Field(
        default_factory=list, description="Top-level `group`/`shared-network` blocks."
    )
    failover_peers: dict[str, DhcpFailoverPeer] = Field(default_factory=dict)
    subnets: list[DhcpSubnet] = Field(default_factory=list)
    hosts: list[DhcpHostReservation] = Field(default_factory=list)
    disabled_hosts: list[DhcpHostReservation] = Field(
        default_factory=list,
        description="Switched-off reservations: comment lines `#<tag> host NAME { ... }` that "
        "hold one complete host statement (ignored by dhcpd).",
    )
    skipped_disabled_hosts: list[str] = Field(
        default_factory=list,
        description="`<file>:<line>: <reason>` for comment lines that look like a host block "
        "but are not kept as switched-off reservations.",
    )
    zones: list[DhcpZoneUpdate] = Field(default_factory=list)
    keys: list[str] = Field(default_factory=list)
    key_includes: list[str] = Field(default_factory=list)
    included_files: list[str] = Field(default_factory=list)
    missing_includes: list[str] = Field(default_factory=list)


class DhcpLease(BaseModel):
    """Single lease entry from dhcpd.leases."""

    ip: str
    mac: str | None = None
    binding_state: str | None = None
    client_hostname: str | None = None
    starts: str | None = None
    ends: str | None = None


@dataclass(frozen=True)
class _Token:
    kind: str  # "word", "string", "lbrace", "rbrace", "semi", "comma"
    value: str


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lowercase colon-separated `aa:bb:cc:dd:ee:ff`."""
    cleaned = mac.strip().lower().replace("-", ":")
    parts = [p.zfill(2) for p in cleaned.split(":") if p]
    if len(parts) == 6:
        return ":".join(parts)
    return cleaned


def _tokenize_dhcpd(text: str) -> list[_Token]:
    """Tokenize ISC DHCP configuration or leases text."""
    tokens: list[_Token] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                nl = text.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if text[i + 1] == "*":
                end = text.find("*/", i + 2)
                i = n if end == -1 else end + 2
                continue
        if ch == "{":
            tokens.append(_Token("lbrace", "{"))
            i += 1
            continue
        if ch == "}":
            tokens.append(_Token("rbrace", "}"))
            i += 1
            continue
        if ch == ";":
            tokens.append(_Token("semi", ";"))
            i += 1
            continue
        if ch == ",":
            tokens.append(_Token("comma", ","))
            i += 1
            continue
        if ch == '"':
            i += 1
            buf: list[str] = []
            while i < n:
                cur = text[i]
                if cur == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                if cur == '"':
                    i += 1
                    break
                buf.append(cur)
                i += 1
            tokens.append(_Token("string", "".join(buf)))
            continue

        start = i
        while i < n and not text[i].isspace() and text[i] not in '{};,"#':
            if text[i] == "/" and i + 1 < n and text[i + 1] in ("/", "*"):
                break
            i += 1
        tokens.append(_Token("word", text[start:i]))
    return tokens


def _read_stmt(tokens: list[_Token], idx: int) -> tuple[list[_Token], int]:
    """Read tokens until semicolon or closing brace."""
    collected: list[_Token] = []
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok.kind == "semi":
            return collected, idx + 1
        if tok.kind in ("lbrace", "rbrace"):
            return collected, idx
        collected.append(tok)
        idx += 1
    return collected, idx


def _read_brace_block(tokens: list[_Token], idx: int) -> tuple[list[_Token], int]:
    """Read `{ ... }` block starting at `{` (optional trailing `;` consumed)."""
    if idx >= len(tokens) or tokens[idx].kind != "lbrace":
        return [], idx
    idx += 1
    depth = 1
    inner: list[_Token] = []
    n = len(tokens)
    while idx < n and depth > 0:
        tok = tokens[idx]
        if tok.kind == "lbrace":
            depth += 1
            inner.append(tok)
        elif tok.kind == "rbrace":
            depth -= 1
            if depth > 0:
                inner.append(tok)
        else:
            inner.append(tok)
        idx += 1
    if idx < n and tokens[idx].kind == "semi":
        idx += 1
    return inner, idx


def _next_block_stmt(tokens: list[_Token], idx: int) -> tuple[list[_Token], int]:
    """Read the next semicolon statement inside a block, skipping nested `{ ... }` blocks."""
    n = len(tokens)
    while idx < n and tokens[idx].kind in ("semi", "rbrace"):
        idx += 1
    if idx >= n:
        return [], idx
    if tokens[idx].kind == "lbrace":
        _, idx = _read_brace_block(tokens, idx)
        return [], idx
    stmt, next_idx = _read_stmt(tokens, idx)
    if next_idx < n and tokens[next_idx].kind == "lbrace":
        _, next_idx = _read_brace_block(tokens, next_idx)
        return [], next_idx
    if next_idx < n and tokens[next_idx].kind == "rbrace":
        next_idx += 1
    return stmt, next_idx


def _parse_int(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def _parse_failover_block(name: str, inner: list[_Token]) -> DhcpFailoverPeer:
    peer = DhcpFailoverPeer(name=name)
    i = 0
    n = len(inner)
    while i < n:
        stmt, i = _next_block_stmt(inner, i)
        if not stmt:
            continue
        words = [t.value for t in stmt]
        head = words[0].lower()
        if head in ("primary", "secondary"):
            peer.role = head
        elif head == "address" and len(words) >= 2:
            peer.address = words[1]
        elif head == "port" and len(words) >= 2:
            peer.port = _parse_int(words[1])
        elif head == "peer" and len(words) >= 3:
            sub = words[1].lower()
            if sub == "address":
                peer.peer_address = words[2]
            elif sub == "port":
                peer.peer_port = _parse_int(words[2])
        elif head == "max-response-delay" and len(words) >= 2:
            peer.max_response_delay = _parse_int(words[1])
        elif head == "max-unacked-updates" and len(words) >= 2:
            peer.max_unacked_updates = _parse_int(words[1])
        elif (
            head == "load"
            and len(words) >= 5
            and words[1].lower() == "balance"
            and words[2].lower() == "max"
            and words[3].lower() == "seconds"
        ):
            peer.load_balance_max_seconds = _parse_int(words[4])
        elif head == "mclt" and len(words) >= 2:
            peer.mclt = _parse_int(words[1])
        elif head == "split" and len(words) >= 2:
            peer.split = _parse_int(words[1])
        elif head == "hba" and len(words) >= 2:
            peer.hba = " ".join(words[1:])
    return peer


def _format_stmt(stmt: list[_Token]) -> str:
    """Re-render a statement's tokens (strings quoted, commas attached)."""
    parts: list[str] = []
    for tok in stmt:
        if tok.kind == "comma" and parts:
            parts[-1] += ","
        elif tok.kind == "string":
            parts.append(f'"{tok.value}"')
        else:
            parts.append(tok.value)
    return " ".join(parts)


def _format_statements(tokens: list[_Token], skip: frozenset[str] = frozenset()) -> list[str]:
    """Re-render statements and nested blocks, one string each, leaving out heads in `skip`."""
    out: list[str] = []
    i = 0
    while i < len(tokens):
        if tokens[i].kind in ("semi", "rbrace"):
            i += 1
            continue
        stmt, i = _read_stmt(tokens, i)
        if i < len(tokens) and tokens[i].kind == "lbrace":
            inner, i = _read_brace_block(tokens, i)
            text = f"{_format_stmt(stmt)} {{ {' '.join(_format_statements(inner))} }}"
        else:
            text = f"{_format_stmt(stmt)};"
        if stmt and stmt[0].value.lower() not in skip:
            out.append(text)
    return out


# Top-level parts of dhcpd.conf that the inventory models itself.
_MODELED_TOP_LEVEL = frozenset({"include", "failover", "zone", "subnet", "host", "key"})
_UNSUPPORTED_TOP_LEVEL = frozenset({"group", "shared-network"})


def _parse_host_block(name: str, inner: list[_Token], source_file: str) -> DhcpHostReservation:
    host = DhcpHostReservation(name=name, source_file=source_file)
    i = 0
    n = len(inner)
    while i < n:
        stmt, i = _next_block_stmt(inner, i)
        if not stmt:
            continue
        words = [t.value for t in stmt if t.kind != "comma"]
        head = words[0].lower()
        if head == "hardware" and len(words) >= 3 and words[1].lower() == "ethernet":
            host.mac = normalize_mac(words[2])
            continue
        if head == "fixed-address" and len(words) >= 2:
            host.fixed_addresses.extend(words[1:])
            continue
        host.statements.append(_format_stmt(stmt))
        if head == "ddns-hostname" and len(words) >= 2:
            host.ddns_hostname = words[1]
        elif head == "option" and len(words) >= 3 and words[1].lower() == "host-name":
            host.hostname = words[2]
    return host


# `#<tag> host ...` or `# host ...`: a comment line whose remainder is a host statement. A
# non-empty tag (non-space characters right after `#`) must be followed by spaces or tabs.
_DISABLED_HOST_LINE_RE = re.compile(
    r"^[ \t]*#(?:(?P<tag>\S+)[ \t]+|[ \t]*)(?P<body>(?i:host)[ \t].*)$"
)
# A comment line that looks like a host block (to warn when it is not kept).
_LOOKS_LIKE_HOST_RE = re.compile(r"(?i)^\s*#.*\bhost\s+[^\s{]+\s*\{")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


def _disabled_host_problem(
    match: re.Match[str] | None, source_file: str
) -> tuple[DhcpHostReservation | None, str]:
    """Parse one candidate line: the reservation, or None and why it is not kept."""
    if match is None:
        return None, "not `#<tag> host NAME { ... }` (tag glued to `host` or not one word)"
    tokens = _tokenize_dhcpd(match.group("body"))
    if len(tokens) < 3 or tokens[1].kind != "word" or tokens[2].kind != "lbrace":
        return None, "no plain host name before `{`"
    kinds = [tok.kind for tok in tokens]
    if kinds.count("lbrace") != 1 or kinds.count("rbrace") != 1:
        return None, "not one complete single-line `{ ... }` block"
    inner, end = _read_brace_block(tokens, 2)
    if end != len(tokens):
        return None, "text after the closing `}`"
    if any(tok.kind == "string" and any(c in tok.value for c in ";{}") for tok in inner):
        return None, "a quoted string holds `;`, `{` or `}`"
    host = _parse_host_block(tokens[1].value, inner, source_file)
    if host.mac is None or not _MAC_RE.match(host.mac):
        return None, "no valid `hardware ethernet` address"
    host.disabled_tag = match.group("tag") or ""
    return host, ""


def _scan_disabled_hosts(
    text: str, source_file: str
) -> tuple[list[DhcpHostReservation], list[str]]:
    """Find switched-off reservations: comment lines holding one complete `host` statement.

    The remainder of the line after `#` and an optional tag must be exactly one single-line
    `host NAME { ... }` block (a trailing `# comment` is allowed) with a valid `hardware
    ethernet` address. Returns the reservations and, for comment lines that look like a host
    block but are not kept, `<file>:<line>: <reason>` notes. Other comments are ignored.
    """
    found: list[DhcpHostReservation] = []
    skipped: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _DISABLED_HOST_LINE_RE.match(line)
        if match is None and not _LOOKS_LIKE_HOST_RE.match(line):
            continue
        host, reason = _disabled_host_problem(match, source_file)
        if host is not None:
            found.append(host)
        elif _LOOKS_LIKE_HOST_RE.match(line):
            skipped.append(f"{source_file}:{lineno}: {reason}")
    return found, skipped


def _parse_range_pair(words: list[str]) -> tuple[str, str] | None:
    """Parse a DHCP `range [dynamic-bootp] <start> [<end>]` statement into `(start, end)`."""
    if len(words) < 2:
        return None
    if words[1].lower() == "dynamic-bootp":
        if len(words) >= 4:
            return (words[2], words[3])
        if len(words) >= 3:
            return (words[2], words[2])
        return None
    if len(words) >= 3:
        return (words[1], words[2])
    return (words[1], words[1])


def _parse_pool_block(inner: list[_Token]) -> DhcpPool:
    pool = DhcpPool(statements=_format_statements(inner, frozenset({"failover", "range"})))
    i = 0
    n = len(inner)
    while i < n:
        stmt, i = _next_block_stmt(inner, i)
        if not stmt:
            continue
        words = [t.value for t in stmt]
        head = words[0].lower()
        if head == "failover" and len(words) >= 3 and words[1].lower() == "peer":
            pool.failover_peer = words[2]
        elif head == "range":
            parsed_range = _parse_range_pair(words)
            if parsed_range is not None:
                pool.ranges.append(parsed_range)
    return pool


def _parse_zone_update_block(zone_name: str, inner: list[_Token]) -> DhcpZoneUpdate:
    zone = DhcpZoneUpdate(zone=zone_name.rstrip("."))
    i = 0
    n = len(inner)
    while i < n:
        stmt, i = _next_block_stmt(inner, i)
        if not stmt:
            continue
        words = [t.value for t in stmt]
        head = words[0].lower()
        if head == "primary" and len(words) >= 2:
            zone.primary = words[1]
        elif head == "key" and len(words) >= 2:
            zone.key = words[1]
    return zone


def _compute_cidr(network: str, netmask: str) -> str:
    try:
        iface = ipaddress.IPv4Network(f"{network}/{netmask}", strict=False)
        return str(iface)
    except ValueError:
        return f"{network}/{netmask}"


def parse_dhcpd_conf(
    content: str,
    *,
    source_path: str = "/etc/dhcpd.conf",
    file_loader: FileLoader | None = None,
) -> DhcpConfig:
    """Parse ISC DHCP dhcpd.conf text and recursively follow `include` directives."""
    config = DhcpConfig()
    visited: set[str] = {posixpath.normpath(source_path)}

    def _parse_block_tokens(
        tokens: list[_Token],
        current_path: str,
        active_subnet: DhcpSubnet | None = None,
    ) -> None:
        i = 0
        n = len(tokens)
        while i < n:
            tok = tokens[i]
            if tok.kind in ("semi", "rbrace"):
                i += 1
                continue
            if tok.kind == "lbrace":
                _, i = _read_brace_block(tokens, i)
                continue
            kw = tok.value.lower()

            if kw == "include":
                stmt, i = _read_stmt(tokens, i + 1)
                if stmt:
                    inc_raw = stmt[0].value
                    inc_path = (
                        posixpath.normpath(inc_raw)
                        if inc_raw.startswith("/")
                        else posixpath.normpath(
                            posixpath.join(posixpath.dirname(current_path), inc_raw)
                        )
                    )
                    if current_path == source_path and inc_path not in config.main_includes:
                        config.main_includes.append(inc_path)
                    if inc_path not in visited:
                        visited.add(inc_path)
                        inc_name = posixpath.basename(inc_path).lower()
                        if inc_name.endswith(".key") or "tsig" in inc_name:
                            config.key_includes.append(inc_path)
                        loaded = file_loader(inc_path) if file_loader is not None else None
                        if loaded is None:
                            config.missing_includes.append(inc_path)
                        else:
                            config.included_files.append(inc_path)
                            off, off_skipped = _scan_disabled_hosts(loaded, inc_path)
                            config.disabled_hosts.extend(off)
                            config.skipped_disabled_hosts.extend(off_skipped)
                            _parse_block_tokens(
                                _tokenize_dhcpd(loaded), inc_path, active_subnet=active_subnet
                            )
                continue

            if kw == "failover" and i + 2 < n and tokens[i + 1].value.lower() == "peer":
                peer_name = tokens[i + 2].value
                j = i + 3
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                inner, i = _read_brace_block(tokens, j)
                peer = _parse_failover_block(peer_name, inner)
                config.failover_peers[peer.name] = peer
                continue

            if kw == "subnet" and i + 3 < n and tokens[i + 2].value.lower() == "netmask":
                network = tokens[i + 1].value
                netmask = tokens[i + 3].value
                j = i + 4
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                inner, i = _read_brace_block(tokens, j)
                subnet = DhcpSubnet(
                    network=network,
                    netmask=netmask,
                    cidr=_compute_cidr(network, netmask),
                    statements=_format_statements(inner, frozenset({"pool", "range", "host"})),
                )
                config.subnets.append(subnet)
                _parse_block_tokens(inner, current_path, active_subnet=subnet)
                continue

            if kw == "pool":
                j = i + 1
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                inner, i = _read_brace_block(tokens, j)
                pool = _parse_pool_block(inner)
                if active_subnet is not None:
                    active_subnet.pools.append(pool)
                continue

            if kw == "host" and i + 1 < n:
                host_name = tokens[i + 1].value
                j = i + 2
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                inner, i = _read_brace_block(tokens, j)
                config.hosts.append(_parse_host_block(host_name, inner, current_path))
                continue

            if kw == "zone" and i + 1 < n:
                zone_name = tokens[i + 1].value
                j = i + 2
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                inner, i = _read_brace_block(tokens, j)
                config.zones.append(_parse_zone_update_block(zone_name, inner))
                continue

            if kw == "key" and i + 1 < n:
                key_name = tokens[i + 1].value
                j = i + 2
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                _, i = _read_brace_block(tokens, j)
                if key_name not in config.keys:
                    config.keys.append(key_name)
                continue

            if kw in ("shared-network", "group", "class", "subclass"):
                j = i + 1
                while j < n and tokens[j].kind not in ("lbrace", "semi"):
                    j += 1
                if j < n and tokens[j].kind == "lbrace":
                    inner, i = _read_brace_block(tokens, j)
                    _parse_block_tokens(inner, current_path, active_subnet=active_subnet)
                else:
                    i = j + 1
                continue

            # Regular semicolon-terminated statement or unhandled braced block.
            stmt, next_idx = _read_stmt(tokens, i)
            if next_idx < n and tokens[next_idx].kind == "lbrace":
                _, i = _read_brace_block(tokens, next_idx)
                continue
            i = next_idx

            words = [t.value for t in stmt if t.kind != "comma"]
            if not words:
                continue
            head = words[0].lower()
            if head == "ddns-update-style" and len(words) >= 2:
                config.ddns_update_style = words[1].lower()
            elif head == "ddns-updates" and len(words) >= 2:
                config.ddns_updates = words[1].lower()
            elif head == "authoritative":
                config.authoritative = True
            elif head == "range" and active_subnet is not None:
                parsed_range = _parse_range_pair(words)
                if parsed_range is not None:
                    # ISC allows bare `range` directly inside `subnet { ... }`.
                    if active_subnet.pools and active_subnet.pools[-1].failover_peer is None:
                        active_subnet.pools[-1].ranges.append(parsed_range)
                    else:
                        active_subnet.pools.append(DhcpPool(ranges=[parsed_range]))
            elif head == "option" and len(words) >= 3:
                opt = words[1].lower()
                if opt == "domain-name":
                    config.domain_name = words[2].rstrip(".")
                elif opt == "domain-name-servers":
                    config.domain_name_servers = words[2:]
                elif opt == "routers":
                    if active_subnet is not None:
                        active_subnet.routers = words[2:]
                    else:
                        config.routers = words[2:]

    off, off_skipped = _scan_disabled_hosts(content, source_path)
    config.disabled_hosts.extend(off)
    config.skipped_disabled_hosts.extend(off_skipped)
    main_tokens = _tokenize_dhcpd(content)
    config.global_statements = _format_statements(
        main_tokens, _MODELED_TOP_LEVEL | _UNSUPPORTED_TOP_LEVEL
    )
    config.unsupported_blocks = [
        stmt.split(" {", 1)[0]
        for stmt in _format_statements(main_tokens, _MODELED_TOP_LEVEL)
        if stmt.split(" ", 1)[0].lower() in _UNSUPPORTED_TOP_LEVEL
    ]
    _parse_block_tokens(main_tokens, source_path)
    return config


def parse_dhcpd_leases(content: str) -> dict[str, DhcpLease]:
    """Parse ISC DHCP `dhcpd.leases` returning the latest lease entry per IP."""
    tokens = _tokenize_dhcpd(content)
    leases: dict[str, DhcpLease] = {}
    i = 0
    n = len(tokens)
    while i < n:
        if tokens[i].value.lower() == "lease" and i + 1 < n:
            ip = tokens[i + 1].value
            j = i + 2
            while j < n and tokens[j].kind != "lbrace":
                j += 1
            inner, i = _read_brace_block(tokens, j)
            lease = DhcpLease(ip=ip)
            k = 0
            while k < len(inner):
                stmt, k = _next_block_stmt(inner, k)
                if not stmt:
                    continue
                words = [t.value for t in stmt]
                head = words[0].lower()
                if head == "hardware" and len(words) >= 3 and words[1].lower() == "ethernet":
                    lease.mac = normalize_mac(words[2])
                elif head == "binding" and len(words) >= 3 and words[1].lower() == "state":
                    lease.binding_state = words[2].lower()
                elif head == "client-hostname" and len(words) >= 2:
                    lease.client_hostname = words[1]
                elif head == "starts" and len(words) >= 4:
                    lease.starts = f"{words[2]} {words[3]}"
                elif head == "ends" and len(words) >= 2:
                    if words[1].lower() in ("never", "epoch"):
                        lease.ends = " ".join(words[1:])
                    elif len(words) >= 4:
                        lease.ends = f"{words[2]} {words[3]}"
            leases[ip] = lease
        else:
            i += 1
    return leases
