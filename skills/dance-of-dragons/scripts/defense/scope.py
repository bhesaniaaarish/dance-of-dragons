#!/usr/bin/env python3
"""Scope enforcement for dance-of-dragons-defense.

Parses a scope file, decides whether a target is allowed, and explains why.
Deny always wins. No match means denied. Every decision is machine readable.

Usage:
  scope.py --scope FILE validate
  scope.py --scope FILE check TARGET [TARGET ...]
  scope.py --scope FILE explain TARGET
  scope.py --scope FILE filter          # read targets from stdin

Exit codes:
  0   allowed (check/explain/filter), or valid (validate)
  2   usage error
  10  at least one target denied
  11  scope file invalid
  12  scope file missing or unreadable

The YAML parser is built in so the script runs with the standard library only.
PyYAML is used when it is importable. Handled shapes: nested mappings, block
lists, lists of mappings, inline lists and maps, quoted scalars, comments,
multi-document markers, and block scalars (| and >).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys

__version__ = "1.0.0"

SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
# Characters that cannot appear in a hostname or glob and make an entry unmatchable.
HOST_FORBIDDEN_RE = re.compile(r"[\s!,;@#\\/'\"()\[\]{}|<>$&=+~`]")


def host_is_matchable(host: str) -> bool:
    """False when an entry can never match a host, so a deny would be silently lost."""
    if not host:
        return False
    if host == "*":
        return True
    bare = host[2:] if host.startswith("*.") else host
    if not bare:
        return False
    if HOST_FORBIDDEN_RE.search(host):
        return False
    for label in bare.split("."):
        if not label:
            return False
        if "*" in label or "?" in label:
            continue
        if not HOST_LABEL_RE.match(label):
            return False
    return True


class ScopeError(Exception):
    """Raised when the scope file cannot be understood."""


# --------------------------------------------------------------------------
# minimal YAML
# --------------------------------------------------------------------------


def _strip_comment(line: str) -> str:
    out = []
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            out.append(ch)
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out).rstrip()


def _split_top(text: str) -> list:
    """Split on commas that are not inside quotes or brackets."""
    parts, buf, depth, quote = [], [], 0, None
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _scalar(value: str):
    v = value.strip()
    if v == "":
        return None
    if v in ("~", "null", "Null", "NULL"):
        return None
    if v in ("true", "True", "TRUE", "yes", "Yes", "on"):
        return True
    if v in ("false", "False", "FALSE", "no", "No", "off"):
        return False
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [_scalar(x) for x in _split_top(v[1:-1])]
    if v.startswith("{") and v.endswith("}"):
        mapping = {}
        for part in _split_top(v[1:-1]):
            key, sep, val = part.partition(":")
            if sep:
                mapping[str(_scalar(key))] = _scalar(val)
        return mapping
    try:
        return int(v)
    except ValueError:
        pass
    try:
        return float(v)
    except ValueError:
        pass
    return v


def _looks_like_key(text: str) -> bool:
    if not text or text.startswith(("-", "[", "{", '"', "'")):
        return False
    return ": " in text + " " or text.endswith(":")


def _parse_block(lines, i, indent):
    if i >= len(lines):
        return None, i
    if lines[i][1].startswith("-"):
        return _parse_list(lines, i, indent)
    return _parse_map(lines, i, indent)


def _parse_list(lines, i, indent):
    out = []
    while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("-"):
        rest = lines[i][1][1:].strip()
        i += 1
        if rest == "":
            if i < len(lines) and lines[i][0] > indent:
                val, i = _parse_block(lines, i, lines[i][0])
            else:
                val = None
            out.append(val)
        elif _looks_like_key(rest):
            sub = [(indent + 2, rest)]
            while i < len(lines) and lines[i][0] > indent:
                sub.append(lines[i])
                i += 1
            val, _ = _parse_map(sub, 0, indent + 2)
            out.append(val)
        else:
            out.append(_scalar(rest))
    return out, i


def _parse_map(lines, i, indent):
    out = {}
    while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("-"):
        key, sep, rest = lines[i][1].partition(":")
        if not sep:
            i += 1
            continue
        key = str(_scalar(key))
        rest = rest.strip()
        i += 1
        if rest in ("|", "|-", ">", ">-"):
            block, i = _block_scalar(lines, i, indent)
            out[key] = block
        elif rest == "":
            if i < len(lines) and lines[i][0] > indent:
                out[key], i = _parse_block(lines, i, lines[i][0])
            elif i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("-"):
                out[key], i = _parse_list(lines, i, indent)
            else:
                out[key] = None
        else:
            out[key] = _scalar(rest)
    return out, i


def _block_scalar(lines, i, indent):
    body = []
    while i < len(lines) and lines[i][0] > indent:
        body.append(lines[i])
        i += 1
    if not body:
        return "", i
    pad = min(b[0] for b in body)
    return "\n".join(" " * (b[0] - pad) + b[1] for b in body), i


def parse_yaml(text: str):
    """Parse the YAML subset this skill uses. Raises ScopeError on garbage."""
    yaml = None
    if not os.environ.get("SCOPE_NO_YAML"):
        try:
            import yaml  # type: ignore  # noqa: F401
        except Exception:  # noqa: BLE001 - optional dependency
            yaml = None
    if yaml is not None:
        try:
            return yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001
            raise ScopeError(f"YAML error: {exc}") from exc

    lines = []
    for raw in text.splitlines():
        if raw.strip() in ("---", "..."):
            continue
        stripped = _strip_comment(raw)
        if not stripped.strip():
            continue
        if "\t" in stripped[: len(stripped) - len(stripped.lstrip())]:
            raise ScopeError("tabs are not allowed for indentation")
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((indent, stripped.strip()))
    if not lines:
        return None
    value, _ = _parse_block(lines, 0, lines[0][0])
    return value


# --------------------------------------------------------------------------
# targets
# --------------------------------------------------------------------------


def _port(value: str):
    value = value.strip()
    if not value:
        return None
    return int(value) if value.isdigit() else None


def split_target(raw: str) -> dict:
    """Normalise a target into {host, port, scheme, cidr, raw}."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("empty target")
    scheme = ""
    rest = text
    if SCHEME_RE.match(rest):
        scheme, _, rest = rest.partition("://")
        scheme = scheme.lower()
        for sep in "/?#":
            cut = rest.find(sep)
            if cut >= 0:
                rest = rest[:cut]
    if "@" in rest:
        rest = rest.rsplit("@", 1)[1]

    cidr = None
    if "/" in rest and not rest.startswith("["):
        network_part = rest.split("/", 1)[0]
        if IPV4_RE.match(network_part) or ":" in network_part:
            cidr = rest
            return {"raw": raw, "host": rest, "port": None, "scheme": scheme, "cidr": cidr}

    port = None
    if rest.startswith("["):
        end = rest.find("]")
        if end < 0:
            raise ValueError(f"unterminated IPv6 literal: {raw}")
        host = rest[1:end]
        tail = rest[end + 1:]
        if tail.startswith(":"):
            port = _port(tail[1:])
    elif rest.count(":") == 1:
        host, _, port_text = rest.partition(":")
        port = _port(port_text)
    else:
        host = rest

    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"no host in {raw!r}")
    if scheme and port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
    return {"raw": raw, "host": host, "port": port, "scheme": scheme, "cidr": None}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _resolve(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    out = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


def _port_range(spec):
    """Accept 443, '443', '8000-8100' or a list of those. None means any."""
    if spec is None:
        return None
    if isinstance(spec, (int, float)):
        return [(int(spec), int(spec))]
    if isinstance(spec, str):
        spec = [p.strip() for p in spec.split(",") if p.strip()]
    if not isinstance(spec, list):
        raise ScopeError(f"bad ports value: {spec!r}")
    ranges = []
    for item in spec:
        text = str(item).strip()
        if "-" in text:
            low, _, high = text.partition("-")
            if not (low.strip().isdigit() and high.strip().isdigit()):
                raise ScopeError(f"bad port range: {item!r}")
            ranges.append((int(low), int(high)))
        elif text.isdigit():
            ranges.append((int(text), int(text)))
        else:
            raise ScopeError(f"bad port: {item!r}")
    return ranges


class Rule:
    """One allow or deny entry."""

    def __init__(self, spec):
        self.note = ""
        self.host = None
        self.cidr = None
        self.url = None
        self.ports = None
        self.source = spec
        if isinstance(spec, str):
            self._from_string(spec)
        elif isinstance(spec, dict):
            self._from_map(spec)
        else:
            raise ScopeError(f"scope entry must be a string or a mapping: {spec!r}")

    def _from_string(self, text: str) -> None:
        value = text.strip()
        if not value:
            raise ScopeError("empty scope entry")
        if value.startswith(("http://", "https://")):
            self.url = value.rstrip("/")
            self.host = split_target(value)["host"]
        elif "/" in value and (IPV4_RE.match(value.split("/")[0]) or ":" in value.split("/")[0]):
            self.cidr = value
        elif value.startswith("["):
            parsed = split_target(value)
            self.host = parsed["host"]
            self.ports = _port_range(parsed["port"])
        elif value.count(":") == 1 and not IPV4_RE.match(value.split(":")[0]):
            host, _, port_text = value.partition(":")
            self.host = host.strip().rstrip(".").lower()
            self.ports = _port_range(port_text)
        else:
            self.host = value.rstrip(".").lower()

    def _from_map(self, data: dict) -> None:
        self.note = str(data.get("note") or "")
        if data.get("host"):
            self.host = str(data["host"]).rstrip(".").lower()
        if data.get("cidr"):
            self.cidr = str(data["cidr"])
        if data.get("url"):
            self.url = str(data["url"]).rstrip("/")
            self.host = split_target(str(data["url"]))["host"]
        if "ports" in data:
            self.ports = _port_range(data["ports"])
        if not (self.host or self.cidr or self.url):
            raise ScopeError(f"scope entry needs host, cidr or url: {data!r}")

    # -- matching ---------------------------------------------------------

    def describe(self) -> str:
        bits = []
        if self.url:
            bits.append(self.url)
        elif self.cidr:
            bits.append(self.cidr)
        else:
            bits.append(str(self.host))
        if self.ports:
            bits.append("ports=" + ",".join(
                f"{a}" if a == b else f"{a}-{b}" for a, b in self.ports))
        return " ".join(bits)

    def _port_ok(self, port):
        if self.ports is None:
            return True, "any port"
        if port is None:
            return False, "port not asserted and the rule limits ports"
        for low, high in self.ports:
            if low <= port <= high:
                return True, f"port {port} in rule"
        return False, f"port {port} outside rule"

    def match(self, host: str, port):
        """Return (matched, reason) for one normalised host."""
        host = (host or "").rstrip(".").lower()
        if not host:
            return False, "empty host"
        if self.cidr:
            try:
                network = ipaddress.ip_network(self.cidr, strict=False)
            except ValueError as exc:
                raise ScopeError(f"bad cidr {self.cidr!r}: {exc}") from exc
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                return False, "target is a name, not an address"
            if address.version != network.version:
                return False, "address family differs from cidr"
            if address not in network:
                return False, f"{address} outside {network}"
            return self._port_ok(port)
        if self.host is None:
            return False, "rule has no host"
        if self.host.startswith("*."):
            suffix = self.host[2:]
            if host == suffix:
                return False, "wildcard does not match the apex"
            if not host.endswith("." + suffix):
                return False, f"{host} is not under {suffix}"
            return self._port_ok(port)
        if host != self.host:
            return False, f"{host} is not {self.host}"
        return self._port_ok(port)


def _rules(spec, label: str) -> list:
    if spec is None:
        return []
    if isinstance(spec, (str, dict)):
        spec = [spec]
    if not isinstance(spec, list):
        raise ScopeError(f"{label} must be a list")
    return [Rule(item) for item in spec]


class Scope:
    """A parsed scope file."""

    def __init__(self, data, path: str = "<memory>"):
        if not isinstance(data, dict):
            raise ScopeError("scope file must be a mapping at the top level")
        self.path = path
        self.data = data
        self.engagement = str(data.get("engagement") or data.get("name") or "")
        self.client = str(data.get("client") or "")
        self.internal = bool(data.get("internal"))
        self.allow = _rules(data.get("allow"), "allow")
        self.deny = _rules(data.get("deny"), "deny")
        self.limits = data.get("limits") or {}
        self.windows = data.get("windows") or []

    # -- decisions --------------------------------------------------------

    def decide(self, target: str, resolve: bool = False) -> dict:
        parsed = split_target(target)
        hosts = [parsed["host"]]
        if resolve and not _is_ip(parsed["host"]) and not parsed["cidr"]:
            resolved = _resolve(parsed["host"])
            if resolved:
                hosts = resolved
        if parsed["cidr"]:
            hosts = [parsed["cidr"].split("/", 1)[0]]
        result = {
            "target": target,
            "host": parsed["host"],
            "port": parsed["port"],
            "resolved": hosts if hosts != [parsed["host"]] else [],
        }
        for rule in self.deny:
            for host in hosts:
                matched, why = rule.match(host, parsed["port"])
                if matched:
                    result.update(
                        allowed=False,
                        rule=rule.describe(),
                        note=rule.note,
                        reason=f"deny rule matched ({why})",
                    )
                    return result
        hint = ""
        for rule in self.allow:
            for host in hosts:
                matched, why = rule.match(host, parsed["port"])
                if matched:
                    result.update(
                        allowed=True,
                        rule=rule.describe(),
                        note=rule.note,
                        reason=f"allow rule matched ({why})",
                    )
                    return result
                # A rule whose host matched but whose port did not is the most useful
                # explanation an operator can get: name it rather than saying "no match".
                if not hint and why.startswith("port"):
                    hint = f"{why} for {rule.describe()}"
        result.update(allowed=False, rule=None, note="",
                      reason=hint or "no allow rule matched")
        return result

    # -- validation -------------------------------------------------------

    def validate(self):
        errors, warnings = [], []
        if not self.engagement:
            errors.append("missing 'engagement' (or 'name')")
        if not self.client:
            warnings.append("missing 'client'")
        if not self.allow:
            errors.append("'allow' is empty; nothing is in scope")
        if not self.deny:
            warnings.append("'deny' is empty; consider listing exclusions explicitly")
        if not self.windows:
            warnings.append("no 'windows'; test timing is unconstrained")
        if not self.data.get("contacts"):
            warnings.append("no 'contacts'; nobody to call when something breaks")
        if not self.data.get("limits"):
            warnings.append("no 'limits'; rate is unconstrained")

        for rule in self.allow:
            if rule.host == "*":
                errors.append("allow '*' is not a scope, it is a waiver")
            if rule.cidr:
                try:
                    network = ipaddress.ip_network(rule.cidr, strict=False)
                except ValueError as exc:
                    errors.append(f"bad cidr {rule.cidr!r}: {exc}")
                    continue
                if network.prefixlen == 0:
                    errors.append(f"allow {rule.cidr} covers the whole internet")
                elif network.is_private and not self.internal:
                    warnings.append(
                        f"allow {rule.cidr} is a private range; set 'internal: true' if intended")
            if rule.host and rule.host.startswith("*.") and "." not in rule.host[2:]:
                warnings.append(f"allow {rule.host} is very broad")

        # Deny is the fail-closed half: an entry that can never match is a dropped
        # exclusion, so it is an error here rather than a silent no-op.
        for rule in self.deny:
            if rule.cidr:
                try:
                    network = ipaddress.ip_network(rule.cidr, strict=False)
                except ValueError as exc:
                    errors.append(
                        f"deny {rule.cidr!r} can never match: {exc}; a dropped deny is a fail-open")
                    continue
                if network.prefixlen == 0:
                    errors.append(
                        f"deny {rule.cidr} covers the whole internet; that is a stop, not a scope")
            if rule.host:
                if rule.host == "*":
                    errors.append("deny '*' denies everything; that is a stop, not a scope")
                elif not host_is_matchable(rule.host):
                    errors.append(
                        f"deny {rule.host!r} is not a hostname or glob and can never match; "
                        "fix the entry — a dropped deny is a fail-open")

        if self.allow and all(r.host and r.host.startswith("*.") for r in self.allow):
            warnings.append("every allow entry is a wildcard; enumerate the hosts instead")
        return errors, warnings


def load_scope(path: str) -> Scope:
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except FileNotFoundError as exc:
        raise ScopeError(f"scope file not found: {path}") from exc
    except OSError as exc:
        raise ScopeError(f"cannot read scope file: {exc}") from exc
    data = parse_yaml(text)
    if data is None:
        raise ScopeError("scope file is empty")
    return Scope(data, path)


# --------------------------------------------------------------------------
# cli
# --------------------------------------------------------------------------


def _emit(obj, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, sort_keys=True))
    else:
        if "allowed" in obj:
            mark = "ALLOW" if obj["allowed"] else "DENY "
            print(f"{mark} {obj['target']}  [{obj.get('rule') or '-'}] {obj.get('reason', '')}")
        else:
            print(json.dumps(obj, indent=2, sort_keys=True))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="scope.py",
        description="Enforce a scope file. Deny wins; no match means denied.",
    )
    parser.add_argument("--scope", default="scope.yaml", help="scope file (default scope.yaml)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--resolve", action="store_true",
                        help="resolve names and match addresses against CIDR rules")
    parser.add_argument("--version", action="version", version=f"scope.py {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="check the scope file")
    check = sub.add_parser("check", help="decide on one or more targets")
    check.add_argument("targets", nargs="+")
    explain = sub.add_parser("explain", help="show the decision and the matching rule")
    explain.add_argument("target")
    sub.add_parser("filter", help="read targets on stdin, print the allowed ones")
    args = parser.parse_args(argv)

    try:
        scope = load_scope(args.scope)
    except ScopeError as exc:
        print(f"scope.py: {exc}", file=sys.stderr)
        return 12 if "not found" in str(exc) or "cannot read" in str(exc) else 11

    if args.command == "validate":
        errors, warnings = scope.validate()
        payload = {"ok": not errors, "errors": errors, "warnings": warnings,
                   "engagement": scope.engagement, "allow": len(scope.allow),
                   "deny": len(scope.deny)}
        _emit(payload, args.json)
        for warning in warnings:
            print(f"warn: {warning}", file=sys.stderr)
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 0 if not errors else 11

    if args.command == "filter":
        denied = 0
        allowed = 0
        for line in sys.stdin:
            target = line.strip()
            if not target or target.startswith("#"):
                continue
            try:
                decision = scope.decide(target, resolve=args.resolve)
            except ValueError as exc:
                print(f"skip {target}: {exc}", file=sys.stderr)
                continue
            if decision["allowed"]:
                allowed += 1
                print(target)
            else:
                denied += 1
                print(f"drop {target}: {decision['reason']}", file=sys.stderr)
        if denied:
            return 10
        return 0

    if args.command == "explain":
        try:
            decision = scope.decide(args.target, resolve=args.resolve)
        except ValueError as exc:
            print(f"scope.py: {exc}", file=sys.stderr)
            return 2
        _emit(decision, args.json)
        if not args.json:
            print(f"       reason: {decision['reason']}")
            print(f"       note:   {decision.get('note') or '-'}")
        return 0 if decision["allowed"] else 10

    decisions, denied = [], 0
    for target in args.targets:
        try:
            decision = scope.decide(target, resolve=args.resolve)
        except ValueError as exc:
            print(f"scope.py: {exc}", file=sys.stderr)
            return 2
        decisions.append(decision)
        if not decision["allowed"]:
            denied += 1
        _emit(decision, args.json)
    if args.json:
        print(json.dumps({"allowed": denied == 0, "denied": denied,
                          "decisions": decisions}, sort_keys=True))
    return 0 if denied == 0 else 10


if __name__ == "__main__":
    sys.exit(main())
