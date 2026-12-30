"""BIND9 named.conf and RFC-1035 zone file parsers."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

FileLoader = Callable[[str], str | None]
CheckDs = Literal["yes", "no", "explicit"]
_CHECKDS: dict[str, CheckDs] = {"yes": "yes", "no": "no", "explicit": "explicit"}


class BindForwarder(BaseModel):
    """Upstream DNS forwarder configured in BIND9 options."""

    address: str
    port: int = 53


class BindZoneConfig(BaseModel):
    """Parsed zone statement from named.conf."""

    name: str
    zone_type: str = "unknown"
    file: str | None = None
    masters: list[str] = Field(default_factory=list)
    allow_transfer: list[str] = Field(default_factory=list)
    also_notify: list[str] = Field(default_factory=list)
    allow_update: list[str] = Field(default_factory=list)
    update_policy: list[str] = Field(default_factory=list)
    dnssec_policy: str | None = None
    key_directory: str | None = None
    inline_signing: bool | None = None
    checkds: CheckDs | None = None
    statements: list[str] = Field(
        default_factory=list, description="Every statement of the block, in order, as written."
    )
    source_file: str | None = None
    view: str | None = None


class BindDnssecPolicy(BaseModel):
    """Parsed `dnssec-policy` block from named.conf."""

    name: str
    statements: list[str] = Field(default_factory=list)


class BindNamedBlock(BaseModel):
    """Parsed brace-delimited block (`acl`, `logging`, `controls`, `statistics-channels`)."""

    statements: list[str] = Field(default_factory=list)


class NamedConfig(BaseModel):
    """Structured representation of a BIND9 named.conf (including includes)."""

    directory: str = "/var/lib/named"
    forwarders: list[BindForwarder] = Field(default_factory=list)
    forward_mode: str | None = None
    listen_on: list[str] = Field(default_factory=list)
    allow_query: list[str] = Field(default_factory=list)
    allow_recursion: list[str] = Field(default_factory=list)
    allow_transfer: list[str] = Field(default_factory=list)
    also_notify: list[str] = Field(default_factory=list)
    dnssec_validation: str | None = None
    option_statements: list[str] = Field(
        default_factory=list, description="Every statement of `options`, in order, as written."
    )
    main_includes: list[str] = Field(
        default_factory=list, description="Files that named.conf itself includes, in order."
    )
    dnssec_policies: dict[str, BindDnssecPolicy] = Field(default_factory=dict)
    acls: dict[str, BindNamedBlock] = Field(default_factory=dict)
    logging: BindNamedBlock | None = None
    controls: BindNamedBlock | None = None
    statistics_channels: BindNamedBlock | None = None
    keys: list[str] = Field(default_factory=list)
    key_includes: list[str] = Field(default_factory=list)
    zones: dict[str, BindZoneConfig] = Field(default_factory=dict)
    view_zones: dict[str, dict[str, BindZoneConfig]] = Field(default_factory=dict)
    duplicate_view_zones: list[str] = Field(default_factory=list)
    included_files: list[str] = Field(default_factory=list)
    missing_includes: list[str] = Field(default_factory=list)
    unmodeled_statements: list[str] = Field(default_factory=list)


class BindSoaRecord(BaseModel):
    """Parsed SOA record from a BIND9 zone file."""

    mname: str
    rname: str
    serial: int
    refresh: str
    retry: str
    expire: str
    minimum: str


class BindZoneRecord(BaseModel):
    """Single resource record inside a BIND9 zone file."""

    owner: str
    fqdn: str
    ttl: str | None = None
    record_class: str = "IN"
    rtype: str
    rdata: str


class BindZoneFile(BaseModel):
    """Parsed BIND9 zone file."""

    origin: str
    default_ttl: str | None = None
    soa: BindSoaRecord | None = None
    records: list[BindZoneRecord] = Field(default_factory=list)
    included_files: list[str] = Field(default_factory=list)
    missing_includes: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class _Token:
    kind: str  # "word", "string", "lbrace", "rbrace", "semi"
    value: str


def _tokenize_named_conf(text: str) -> list[_Token]:
    """Tokenize BIND9 configuration syntax, stripping //, #, and /* */ comments."""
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
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i)
                i = n if nl == -1 else nl + 1
                continue
            if nxt == "*":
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
        while i < n and not text[i].isspace() and text[i] not in '{};"':
            if text[i] == "#" or (text[i] == "/" and i + 1 < n and text[i + 1] in ("/", "*")):
                break
            i += 1
        tokens.append(_Token("word", text[start:i]))

    return tokens


def _read_until_semi(tokens: list[_Token], idx: int) -> tuple[list[_Token], int]:
    """Read tokens up to the next semicolon (skipping nested braces if any)."""
    collected: list[_Token] = []
    depth = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok.kind == "lbrace":
            depth += 1
            collected.append(tok)
        elif tok.kind == "rbrace":
            if depth == 0:
                return collected, idx
            depth -= 1
            collected.append(tok)
        elif tok.kind == "semi" and depth == 0:
            return collected, idx + 1
        else:
            collected.append(tok)
        idx += 1
    return collected, idx


def _read_block(tokens: list[_Token], idx: int) -> tuple[list[_Token], int]:
    """Read tokens inside `{ ... }` starting at `{`, returning inner tokens and next index."""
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


def _extract_brace_block(tokens: list[_Token], idx: int) -> tuple[list[_Token], int, bool]:
    """Scan from `idx` to `{ ... }`, returning `(inner_tokens, next_idx, found_brace)`."""
    n = len(tokens)
    j = idx
    while j < n and tokens[j].kind not in ("lbrace", "semi"):
        j += 1
    if j < n and tokens[j].kind == "lbrace":
        inner, nxt = _read_block(tokens, j)
        return inner, nxt, True
    if j < n and tokens[j].kind == "semi":
        return [], j + 1, False
    return [], j, False


def _extract_brace_items(stmt_tokens: list[_Token]) -> list[str]:
    """Split semicolon-delimited items inside a `{ item1; item2; }` argument."""
    inner = [t for t in stmt_tokens if t.kind not in ("lbrace", "rbrace")]
    items: list[str] = []
    current: list[str] = []
    for tok in inner:
        if tok.kind == "semi":
            if current:
                items.append(" ".join(current))
                current = []
        else:
            current.append(tok.value)
    if current:
        items.append(" ".join(current))
    return items


def _parse_forwarders(stmt_tokens: list[_Token]) -> list[BindForwarder]:
    forwarders: list[BindForwarder] = []
    for item in _extract_brace_items(stmt_tokens):
        parts = item.split()
        if not parts:
            continue
        address = parts[0]
        port = 53
        if len(parts) >= 3 and parts[1].lower() == "port":
            try:
                port = int(parts[2])
            except ValueError:
                port = 53
        forwarders.append(BindForwarder(address=address, port=port))
    return forwarders


def _extract_address_list(stmt_tokens: list[_Token]) -> list[str]:
    """Extract IP/ACL entries from `{ 192.168.0.3; key "tsig"; }` statements."""
    results: list[str] = []
    for item in _extract_brace_items(stmt_tokens):
        parts = item.split()
        if not parts:
            continue
        if parts[0].lower() == "key" and len(parts) >= 2:
            results.append(f"key:{parts[1]}")
        else:
            results.append(parts[0])
    return results


def _parse_options_block(inner: list[_Token], config: NamedConfig) -> None:
    i = 0
    n = len(inner)
    while i < n:
        key = inner[i].value.lower()
        stmt, i = _read_until_semi(inner, i + 1)
        if key == "directory" and stmt:
            config.directory = stmt[0].value
        elif key == "forwarders":
            config.forwarders = _parse_forwarders(stmt)
        elif key == "forward" and stmt:
            config.forward_mode = stmt[0].value.lower()
        elif key == "listen-on":
            config.listen_on = _extract_address_list(stmt)
        elif key == "allow-query":
            config.allow_query = _extract_address_list(stmt)
        elif key == "allow-recursion":
            config.allow_recursion = _extract_address_list(stmt)
        elif key == "allow-transfer":
            config.allow_transfer = _extract_address_list(stmt)
        elif key == "also-notify":
            config.also_notify = _extract_address_list(stmt)
        elif key == "dnssec-validation" and stmt:
            config.dnssec_validation = stmt[0].value.lower()


def _parse_zone_block(
    zone_name: str, inner: list[_Token], source_file: str, *, view: str | None = None
) -> BindZoneConfig:
    clean_name = zone_name.strip().lower().rstrip(".") or "."
    zone = BindZoneConfig(
        name=clean_name,
        source_file=source_file,
        view=view,
        statements=_format_block_statements(inner),
    )
    i = 0
    n = len(inner)
    while i < n:
        key = inner[i].value.lower()
        stmt, i = _read_until_semi(inner, i + 1)
        if key == "type" and stmt:
            ztype = stmt[0].value.lower()
            # Normalize BIND 9.10+ aliases for consistent auditing.
            if ztype == "primary":
                ztype = "master"
            elif ztype == "secondary":
                ztype = "slave"
            zone.zone_type = ztype
        elif key == "file" and stmt:
            zone.file = stmt[0].value
        elif key in ("masters", "primaries"):
            zone.masters = _extract_address_list(stmt)
        elif key == "allow-transfer":
            zone.allow_transfer = _extract_address_list(stmt)
        elif key == "also-notify":
            zone.also_notify = _extract_address_list(stmt)
        elif key == "allow-update":
            zone.allow_update = _extract_address_list(stmt)
        elif key == "update-policy":
            zone.update_policy = _extract_brace_items(stmt)
        elif key == "dnssec-policy" and stmt:
            zone.dnssec_policy = stmt[0].value
        elif key == "key-directory" and stmt:
            zone.key_directory = stmt[0].value
        elif key == "inline-signing" and stmt:
            zone.inline_signing = stmt[0].value.lower() == "yes"
        elif key == "checkds" and stmt:
            zone.checkds = _CHECKDS.get(stmt[0].value.lower())
    return zone


def _format_block_statements(tokens: list[_Token]) -> list[str]:
    """Render inner block tokens deterministically into semicolon-terminated statements."""
    statements: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        if tokens[i].kind in ("semi", "rbrace"):
            i += 1
            continue
        stmt, i = _read_until_semi(tokens, i)
        if not stmt:
            continue
        rendered: list[str] = []
        j = 0
        while j < len(stmt):
            t = stmt[j]
            if t.kind == "lbrace":
                inner, j = _read_block(stmt, j)
                sub = _format_block_statements(inner)
                rendered.append("{ " + " ".join(sub) + " }")
                continue
            if t.kind == "string":
                escaped = t.value.replace("\\", "\\\\").replace('"', '\\"')
                rendered.append(f'"{escaped}"')
            else:
                rendered.append(t.value)
            j += 1
        statements.append(" ".join(rendered) + ";")
    return statements


def make_snapshot_file_loader(files_root: Path) -> FileLoader:
    """Create a FileLoader mapping remote absolute paths into `<snapshot>/<server>/files/`."""

    def _load(remote_path: str) -> str | None:
        rel = remote_path.lstrip("/")
        candidate = files_root / rel
        if not candidate.is_file():
            return None
        return candidate.read_text(encoding="utf-8", errors="replace")

    return _load


def resolve_bind_zone_path(remote_file: str, directory: str = "/var/lib/named") -> str:
    """Resolve a BIND zone `file` directive against `options.directory`."""
    if remote_file.startswith("/"):
        return posixpath.normpath(remote_file)
    return posixpath.normpath(posixpath.join(directory, remote_file))


def named_zone_is_dynamic(decl: BindZoneConfig) -> bool:
    """True when named accepts dynamic updates for the zone (and so keeps a journal)."""
    if decl.update_policy:
        return True
    return any(item.lower() not in ("none", "!any") for item in decl.allow_update)


def parse_named_conf(
    content: str,
    *,
    source_path: str = "/etc/named.conf",
    file_loader: FileLoader | None = None,
) -> NamedConfig:
    """Parse BIND9 named.conf text and recursively follow `include` directives."""
    config = NamedConfig()
    visited: set[str] = set()

    def _parse_tokens(
        tokens: list[_Token], current_path: str, current_view: str | None = None
    ) -> None:
        i = 0
        n = len(tokens)
        while i < n:
            tok = tokens[i]
            if tok.kind == "semi":
                i += 1
                continue
            kw = tok.value.lower()

            if kw == "include":
                stmt, i = _read_until_semi(tokens, i + 1)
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
                            _parse_tokens(
                                _tokenize_named_conf(loaded),
                                inc_path,
                                current_view=current_view,
                            )
                continue

            if kw == "options":
                j = i + 1
                while j < n and tokens[j].kind != "lbrace":
                    j += 1
                inner, i = _read_block(tokens, j)
                _parse_options_block(inner, config)
                config.option_statements.extend(_format_block_statements(inner))
                continue

            if kw == "zone":
                j = i + 1
                zone_name: str | None = None
                while j < n and tokens[j].kind != "lbrace":
                    if zone_name is None and tokens[j].kind in ("string", "word"):
                        zone_name = tokens[j].value
                    j += 1
                inner, i = _read_block(tokens, j)
                if zone_name is not None:
                    parsed_zone = _parse_zone_block(
                        zone_name, inner, current_path, view=current_view
                    )
                    if current_view is not None:
                        config.view_zones.setdefault(current_view, {})[parsed_zone.name] = (
                            parsed_zone
                        )
                    if parsed_zone.name in config.zones:
                        if parsed_zone.name not in config.duplicate_view_zones:
                            config.duplicate_view_zones.append(parsed_zone.name)
                    else:
                        config.zones[parsed_zone.name] = parsed_zone
                continue

            if kw == "view":
                j = i + 1
                view_name: str | None = None
                while j < n and tokens[j].kind != "lbrace":
                    if view_name is None and tokens[j].kind in ("string", "word"):
                        view_name = tokens[j].value
                    j += 1
                inner, i = _read_block(tokens, j)
                _parse_tokens(inner, current_path, current_view=view_name or "default")
                continue

            if kw == "dnssec-policy" and i + 1 < n and tokens[i + 1].kind in ("word", "string"):
                pol_name = tokens[i + 1].value
                inner, i, found_brace = _extract_brace_block(tokens, i + 2)
                if found_brace:
                    config.dnssec_policies[pol_name] = BindDnssecPolicy(
                        name=pol_name,
                        statements=_format_block_statements(inner),
                    )
                continue

            if kw == "acl" and i + 1 < n and tokens[i + 1].kind in ("word", "string"):
                acl_name = tokens[i + 1].value
                inner, i, found_brace = _extract_brace_block(tokens, i + 2)
                if found_brace:
                    config.acls[acl_name] = BindNamedBlock(
                        statements=_format_block_statements(inner),
                    )
                continue

            if kw in ("logging", "controls", "statistics-channels"):
                inner, i, found_brace = _extract_brace_block(tokens, i + 1)
                if found_brace:
                    stmts = _format_block_statements(inner)
                    attr_name = kw.replace("-", "_")
                    existing_block: BindNamedBlock | None = getattr(config, attr_name)
                    if existing_block is None:
                        setattr(config, attr_name, BindNamedBlock(statements=stmts))
                    else:
                        existing_block.statements.extend(stmts)
                continue

            if kw == "key" and i + 1 < n:
                key_name = tokens[i + 1].value
                _, i, _ = _extract_brace_block(tokens, i + 2)
                if key_name not in config.keys:
                    config.keys.append(key_name)
                continue

            # Skip other top-level statements (`managed-keys`, `server`, `trust-anchors`, etc.).
            if kw not in config.unmodeled_statements:
                config.unmodeled_statements.append(kw)
            _, i, _ = _extract_brace_block(tokens, i + 1)

    visited.add(posixpath.normpath(source_path))
    _parse_tokens(_tokenize_named_conf(content), source_path)
    return config


def _strip_zone_comment(line: str) -> str:
    """Strip `;` comments outside quoted strings."""
    in_quotes = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if ch == ";" and not in_quotes:
            return line[:idx]
    return line


def _join_zone_logical_lines(content: str) -> list[str]:
    """Combine parenthesized multiline records (e.g. SOA) into logical lines."""
    logical: list[str] = []
    buffer: list[str] = []
    paren_depth = 0

    for raw_line in content.splitlines():
        cleaned = _strip_zone_comment(raw_line).rstrip()
        if not cleaned.strip() and paren_depth == 0:
            continue

        in_quotes = False
        escaped = False
        delta = 0
        for ch in cleaned:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quotes:
                escaped = True
                continue
            if ch == '"':
                in_quotes = not in_quotes
                continue
            if not in_quotes:
                if ch == "(":
                    delta += 1
                elif ch == ")":
                    delta -= 1

        if paren_depth == 0:
            buffer = [cleaned]
        else:
            buffer.append(cleaned)
        paren_depth = max(0, paren_depth + delta)

        if paren_depth == 0:
            joined = " ".join(buffer)
            logical.append(joined)
            buffer = []

    if buffer:
        logical.append(" ".join(buffer))
    return logical


def _tokenize_rr_line(line: str) -> list[str]:
    """Tokenize a logical zone record line, removing outer parentheses and keeping quotes."""
    tokens: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch.isspace() or ch in ("(", ")"):
            i += 1
            continue
        if ch == '"':
            i += 1
            buf: list[str] = ['"']
            while i < n:
                cur = line[i]
                if cur == "\\" and i + 1 < n:
                    buf.append(cur)
                    buf.append(line[i + 1])
                    i += 2
                    continue
                buf.append(cur)
                i += 1
                if cur == '"':
                    break
            tokens.append("".join(buf))
            continue
        start = i
        while i < n and not line[i].isspace() and line[i] not in ("(", ")"):
            i += 1
        tokens.append(line[start:i])
    return tokens


_TTL_TOKEN_RE = re.compile(r"^(?:\d+|(?:\d+[smhdw])+)$", re.IGNORECASE)


def _is_ttl_token(token: str) -> bool:
    return bool(_TTL_TOKEN_RE.match(token))


def _qualify_origin(raw: str, current_origin: str) -> str:
    clean = raw.strip()
    if clean == ".":
        return "."
    if clean.endswith("."):
        return clean
    base = current_origin.strip(".")
    return f"{clean}.{base}." if base else f"{clean}."


def _qualify_owner(owner: str, origin: str) -> str:
    clean_origin = origin.strip(".")
    if owner == "@":
        return clean_origin or "."
    if owner.endswith("."):
        return owner.rstrip(".") or "."
    return f"{owner}.{clean_origin}" if clean_origin else owner


def extract_zone_includes(content: str) -> list[str]:
    """Return `$INCLUDE` target paths referenced in BIND9 zone file content."""
    targets: list[str] = []
    for line in _join_zone_logical_lines(content):
        tokens = _tokenize_rr_line(line)
        if len(tokens) >= 2 and tokens[0].upper() == "$INCLUDE":
            targets.append(tokens[1].strip('"'))
    return targets


def resolve_zone_include_candidates(
    inc_raw: str,
    *,
    directory: str | None = None,
    source_path: str | None = None,
) -> list[str]:
    """Return candidate paths for a zone `$INCLUDE` target in BIND lookup order."""
    if inc_raw.startswith("/"):
        return [resolve_bind_zone_path(inc_raw, "/")]
    candidates: list[str] = []
    if directory:
        candidates.append(resolve_bind_zone_path(inc_raw, directory))
    if source_path:
        rel_candidate = resolve_bind_zone_path(inc_raw, posixpath.dirname(source_path))
        if rel_candidate not in candidates:
            candidates.append(rel_candidate)
    if not candidates:
        candidates.append(resolve_bind_zone_path(inc_raw, "/"))
    return candidates


def parse_zone_file(
    content: str,
    *,
    origin: str,
    source_path: str | None = None,
    directory: str | None = None,
    file_loader: FileLoader | None = None,
) -> BindZoneFile:
    """Parse an RFC-1035 BIND9 master zone file."""
    root_origin = origin.rstrip(".") + "." if origin != "." else "."
    zone_file = BindZoneFile(origin=root_origin.rstrip(".") or ".")
    classes = {"IN", "CH", "HS"}
    include_stack: set[str] = (
        {posixpath.normpath(source_path)} if source_path is not None else set()
    )

    def _parse_zone_content(
        text: str,
        initial_origin: str,
        cur_source: str | None,
        *,
        is_root: bool,
        inherited_ttl: str | None = None,
    ) -> None:
        current_origin = initial_origin
        last_owner = "@"
        local_ttl = inherited_ttl

        for line in _join_zone_logical_lines(text):
            stripped = line.lstrip()
            if not stripped:
                continue
            has_leading_ws = len(line) != len(stripped)
            tokens = _tokenize_rr_line(line)
            if not tokens:
                continue

            head = tokens[0].upper()
            if head == "$ORIGIN" and len(tokens) >= 2:
                current_origin = _qualify_origin(tokens[1], current_origin)
                continue
            if head == "$TTL" and len(tokens) >= 2:
                local_ttl = tokens[1]
                if is_root and zone_file.default_ttl is None:
                    zone_file.default_ttl = tokens[1]
                continue
            if head == "$INCLUDE" and len(tokens) >= 2:
                inc_raw = tokens[1].strip('"')
                candidates = resolve_zone_include_candidates(
                    inc_raw, directory=directory, source_path=cur_source
                )
                inc_path = candidates[0]
                inc_origin = (
                    _qualify_origin(tokens[2], current_origin)
                    if len(tokens) >= 3
                    else current_origin
                )
                if any(cand in include_stack for cand in candidates):
                    zone_file.warnings.append(f"Recursive zone $INCLUDE cycle skipped: {inc_path}")
                elif file_loader is None:
                    if inc_path not in zone_file.missing_includes:
                        zone_file.missing_includes.append(inc_path)
                    zone_file.warnings.append(
                        f"Zone $INCLUDE '{inc_raw}' ignored (no file loader available)."
                    )
                else:
                    loaded: str | None = None
                    for cand in candidates:
                        loaded = file_loader(cand)
                        if loaded is not None:
                            inc_path = cand
                            break
                    if loaded is None:
                        if inc_path not in zone_file.missing_includes:
                            zone_file.missing_includes.append(inc_path)
                        zone_file.warnings.append(f"Missing zone $INCLUDE file: {inc_path}")
                    else:
                        if inc_path not in zone_file.included_files:
                            zone_file.included_files.append(inc_path)
                        include_stack.add(inc_path)
                        try:
                            _parse_zone_content(
                                loaded,
                                inc_origin,
                                inc_path,
                                is_root=False,
                                inherited_ttl=local_ttl,
                            )
                        finally:
                            include_stack.discard(inc_path)
                continue
            if head.startswith("$"):
                src_label = cur_source or zone_file.origin
                zone_file.warnings.append(
                    f"Unsupported zone directive '{head}' ignored in {src_label}: {line.strip()}"
                )
                continue

            idx = 0
            if has_leading_ws:
                owner = last_owner
            else:
                owner = tokens[0]
                last_owner = owner
                idx = 1

            ttl: str | None = None
            record_class = "IN"

            while idx < len(tokens):
                tok_upper = tokens[idx].upper()
                if tok_upper in classes:
                    record_class = tok_upper
                    idx += 1
                elif ttl is None and _is_ttl_token(tokens[idx]) and idx + 1 < len(tokens):
                    ttl = tokens[idx]
                    idx += 1
                else:
                    break

            if idx >= len(tokens):
                zone_file.warnings.append(f"Unrecognized zone line: {line.strip()}")
                continue

            if ttl is None and local_ttl is not None and local_ttl != zone_file.default_ttl:
                ttl = local_ttl

            rtype = tokens[idx].upper()
            rdata_tokens = tokens[idx + 1 :]
            rdata = " ".join(rdata_tokens)
            fqdn = _qualify_owner(owner, current_origin)

            if rtype == "SOA":
                if len(rdata_tokens) >= 7:
                    try:
                        serial = int(rdata_tokens[2])
                        zone_file.soa = BindSoaRecord(
                            mname=rdata_tokens[0],
                            rname=rdata_tokens[1],
                            serial=serial,
                            refresh=rdata_tokens[3],
                            retry=rdata_tokens[4],
                            expire=rdata_tokens[5],
                            minimum=rdata_tokens[6],
                        )
                    except ValueError:
                        zone_file.warnings.append(f"Non-integer SOA serial in line: {line.strip()}")
                else:
                    zone_file.warnings.append(f"Malformed SOA record: {line.strip()}")

            zone_file.records.append(
                BindZoneRecord(
                    owner=owner,
                    fqdn=fqdn,
                    ttl=ttl,
                    record_class=record_class,
                    rtype=rtype,
                    rdata=rdata,
                )
            )

    _parse_zone_content(content, root_origin, source_path, is_root=True)
    return zone_file
