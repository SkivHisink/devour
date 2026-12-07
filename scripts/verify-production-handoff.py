#!/usr/bin/env python3
"""Read-only public-configuration/agent-binding preflight; not an attestation."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PureWindowsPath
import re
import stat
from urllib.parse import urlsplit


METADATA_NAME = "Devour.client-public-configuration.json"
MAX_METADATA_BYTES = 64 * 1024
REPORT_SCHEMA = "devour.production-handoff-preflight.v1"
SCOPE = "PUBLIC_CONFIGURATION_AND_AGENT_BINDING_NOT_SIGNED_OR_LIVE_ACCEPTED"
METADATA_FIELDS = frozenset({
    "schema", "applicationVersion", "platform", "architecture", "verdict",
    "localAgentProtocol", "CLIENT_LIFECYCLE", "PRODUCTION_RUNTIME", "apiOrigins",
    "trustedSigningKeys", "agentExpectedSha256", "agentRelativePath", "customCaSha256",
})
TRANSPORT_FIELDS = frozenset({"kind", "helperRelativePath", "helperSha256"})
TRUST_FIELDS = frozenset({"tlsTrustMode", "tlsLeafSha256"})
WINDOWS_AGENT_FIELDS = frozenset({"adapterGuid", "expectedServiceSid", "pipeName"})
WINDOWS_SERVICE_SID = "S-1-5-18"
WINDOWS_PIPE_NAME = r"\\.\pipe\Devour.VpnAgent.v1"
ADAPTER_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
FIXTURE_GUIDS = frozenset({"12345678-1234-4234-8234-123456789abc",
                         "11111111-1111-4111-8111-111111111111"})
UDP_HELPER_PATH = "bin/engines/client-api-udp/devour-client-api-udp.exe"
KEY_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z", re.ASCII)
HEX_KEY = re.compile(r"[0-9A-Fa-f]{64}\Z", re.ASCII)
LOWER_HASH = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
FIXTURE_ID = re.compile(r"(?:^|[._-])(?:test|fixture|example|demo|verification|contract)(?:[._-]|$)")
# Public test-vector keys, never secret material. RFC 8032 sections 7.1-7.3:
# https://www.rfc-editor.org/rfc/rfc8032#section-7.1
FIXTURE_KEYS = frozenset({
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    "0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772",
    # SigningTrustConfigurationTests.cpp deterministic public test key.
    "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
})
RESERVED_HOST_LABELS = frozenset({
    "example", "test", "localhost", "invalid", "local", "internal", "onion", "placeholder",
})
SPECIAL_IPV4 = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
))


class PreflightError(Exception):
    """Carries a fixed error code, never untrusted content or an OS error."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def require(condition, code):
    if not condition:
        raise PreflightError(code)


def validate_origins(origins, ipv4_only=False):
    require(type(origins) is list and 1 <= len(origins) <= 4, "ORIGINS_INVALID")
    require(all(type(value) is str for value in origins), "ORIGINS_INVALID")
    require(len(set(origins)) == len(origins), "ORIGINS_DUPLICATE")
    for origin in origins:
        require(0 < len(origin) <= 512 and origin.isascii() and
                not any(character.isspace() for character in origin), "ORIGIN_INVALID")
        require(origin.startswith("https://") and not any(value in origin for value in
                ("@", "%", "\\", "?", "#")), "ORIGIN_INVALID")
        try:
            parsed = urlsplit(origin)
            port = parsed.port
        except ValueError:
            raise PreflightError("ORIGIN_INVALID") from None
        require(parsed.scheme == "https" and parsed.netloc and not parsed.path and
                not parsed.query and not parsed.fragment and parsed.hostname and
                not parsed.netloc.endswith(":"), "ORIGIN_INVALID")
        require(re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?",
                             parsed.netloc), "ORIGIN_INVALID")
        require(port is None or 1 <= port <= 65535, "ORIGIN_INVALID")
        host = parsed.hostname.lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            require(not ipv4_only, "UDP_ORIGIN_REQUIRES_GLOBAL_IPV4")
            labels = host.split(".")
            require(1 < len(labels) and len(host) <= 253 and
                    all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                        for label in labels), "ORIGIN_INVALID")
            require(not any(label in RESERVED_HOST_LABELS or
                    any(token in {"example", "test", "localhost"} for token in label.split("-"))
                    for label in labels) and labels[-1] != "arpa", "ORIGIN_PLACEHOLDER")
            # Noncanonical numerical IPv4 spellings must not be treated as DNS.
            require(any(character.isalpha() for character in labels[-1]), "ORIGIN_INVALID")
        else:
            require(not ipv4_only or address.version == 4, "UDP_ORIGIN_REQUIRES_GLOBAL_IPV4")
            require(address.is_global and not address.is_multicast and
                    not address.is_reserved and not address.is_unspecified and
                    not (address.version == 4 and any(address in network for network in SPECIAL_IPV4)),
                    "ORIGIN_PLACEHOLDER")
    return origins


def validate_pin(key_id, public_hex):
    require(type(key_id) is str and KEY_ID.fullmatch(key_id), "SIGNING_KEY_ID_INVALID")
    require(not FIXTURE_ID.search(key_id) and key_id not in {"catalog-2026-07"},
            "SIGNING_KEY_ID_PLACEHOLDER")
    require(type(public_hex) is str and HEX_KEY.fullmatch(public_hex), "SIGNING_KEY_HEX_INVALID")
    normalized = public_hex.lower()
    require(len(set(bytes.fromhex(normalized))) > 1 and normalized not in FIXTURE_KEYS,
            "SIGNING_KEY_PLACEHOLDER")
    return {"id": key_id, "publicKeyHex": normalized}


def validate_tls_pin(value, pin_type):
    require(type(value) is str and LOWER_HASH.fullmatch(value), f"TLS_{pin_type}_PIN_INVALID")
    require(len(set(bytes.fromhex(value))) > 1 and value != hashlib.sha256(b"").hexdigest(),
            f"TLS_{pin_type}_PIN_PLACEHOLDER")
    return value


def validate_adapter_guid(value):
    require(type(value) is str and ADAPTER_GUID.fullmatch(value), "ADAPTER_GUID_INVALID")
    require(value not in FIXTURE_GUIDS, "ADAPTER_GUID_PLACEHOLDER")
    return value


def validate_ring(keys):
    require(type(keys) is list and len(keys) in (1, 2), "SIGNING_RING_INVALID")
    normalized = []
    for key in keys:
        require(type(key) is dict and set(key) == {"id", "publicKeyHex"}, "SIGNING_RING_INVALID")
        normalized.append(validate_pin(key["id"], key["publicKeyHex"]))
    require(len({key["id"] for key in normalized}) == len(normalized) and
            len({key["publicKeyHex"] for key in normalized}) == len(normalized),
            "SIGNING_RING_DUPLICATE")
    return normalized


def _sensitive_component(value):
    folded = value.lower()
    return (folded == "secrets" or folded.startswith(".env") or
            folded.endswith((".key", ".pem", ".pfx")))


def _linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _check_directory_chain(directory):
    chain = list(reversed(directory.parents)) + [directory]
    for part in chain:
        require(not _sensitive_component(part.name), "SENSITIVE_PATH_REJECTED")
        info = part.lstat()
        require(not _linked(info), "PATH_LINK_REJECTED")
        require(stat.S_ISDIR(info.st_mode), "PACKAGE_DIRECTORY_INVALID")


def package_root(value):
    require(type(value) is str and 0 < len(value) <= 4096 and "\0" not in value,
            "PACKAGE_ROOT_INVALID")
    require(PureWindowsPath(value).drive.lower() != "w:", "FORBIDDEN_DRIVE")
    # UNC/device/extended namespaces can hide remote files or a forbidden
    # drive behind an alternate spelling. Only ordinary local paths are used.
    require(not PureWindowsPath(value).drive.startswith("\\\\") and
            not value.startswith(("//", "\\\\")), "PACKAGE_ROOT_INVALID")
    if os.name != "nt":
        require(not PureWindowsPath(value).drive and "\\" not in value, "PACKAGE_ROOT_INVALID")
    root = Path(os.path.abspath(value))
    require(root.drive.lower() != "w:", "FORBIDDEN_DRIVE")
    _check_directory_chain(root)
    return root


def safe_child(root, relative, path_error):
    require(type(relative) is str and 0 < len(relative) <= 1024 and relative.isascii(),
            path_error)
    require(not PureWindowsPath(relative).drive and "\\" not in relative and
            not relative.startswith("/"), path_error)
    components = relative.split("/")
    require(len(components) <= 32 and all(
        re.fullmatch(r"[A-Za-z0-9._-]{1,128}", component) and
        component not in (".", "..") and not component.endswith(".") and
        not re.fullmatch(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", component, re.I)
        for component in components), path_error)
    require(not any(_sensitive_component(component) for component in components),
            "SENSITIVE_PATH_REJECTED")
    candidate = root.joinpath(*components)
    require(os.path.commonpath((str(root), str(candidate))) == str(root), path_error)
    _check_directory_chain(candidate.parent)
    info = candidate.lstat()
    require(not _linked(info), "PATH_LINK_REJECTED")
    require(stat.S_ISREG(info.st_mode), "FILE_NOT_REGULAR")
    return candidate, info


def _file_identity(info):
    # Windows Python 3.12 exposes creation consistently through birthtime,
    # while path stat and descriptor fstat can disagree on ctime semantics.
    # Preserve the descriptor's change-time check separately below.
    stable_time = (getattr(info, "st_birthtime_ns", info.st_ctime_ns)
                   if os.name == "nt" else info.st_ctime_ns)
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, stable_time)


@contextmanager
def regular_file(root, relative, executable=False, *, path_error="AGENT_PATH_INVALID"):
    path, before = safe_child(root, relative, path_error)
    require(not executable or before.st_size > 0, "AGENT_FILE_EMPTY")
    if executable and os.name != "nt":
        require(bool(before.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)),
                "AGENT_NOT_EXECUTABLE")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and not _linked(opened) and
                _file_identity(before) == _file_identity(opened), "PACKAGE_CHANGED_DURING_CHECK")
        _, after_open = safe_child(root, relative, path_error)
        require(_file_identity(opened) == _file_identity(after_open), "PACKAGE_CHANGED_DURING_CHECK")
        yield stream
        _, after_read = safe_child(root, relative, path_error)
        after_descriptor = os.fstat(stream.fileno())
        require(_file_identity(opened) == _file_identity(after_descriptor) ==
                _file_identity(after_read) and opened.st_ctime_ns == after_descriptor.st_ctime_ns,
                "PACKAGE_CHANGED_DURING_CHECK")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "METADATA_DUPLICATE_FIELD")
        result[key] = value
    return result


def _reject_constant(_value):
    raise PreflightError("METADATA_INVALID_JSON")


def load_metadata(root, relative=METADATA_NAME):
    require(relative.split("/")[-1] == METADATA_NAME, "METADATA_PATH_INVALID")
    with regular_file(root, relative, path_error="METADATA_PATH_INVALID") as stream:
        require(os.fstat(stream.fileno()).st_size <= MAX_METADATA_BYTES, "METADATA_TOO_LARGE")
        raw = stream.read(MAX_METADATA_BYTES + 1)
        require(len(raw) <= MAX_METADATA_BYTES, "METADATA_TOO_LARGE")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise PreflightError("METADATA_INVALID_JSON") from None


def metadata_transport(metadata, expected_transport):
    require(type(metadata) is dict, "METADATA_SHAPE_INVALID")
    schema = metadata.get("schema")
    require(schema in ("devour.client-public-configuration.v1",
                       "devour.client-public-configuration.v2",
                       "devour.client-public-configuration.v3",
                       "devour.client-public-configuration.v4"), "METADATA_SCHEMA_UNSUPPORTED")
    legacy = schema == "devour.client-public-configuration.v1"
    key_discovery = schema == "devour.client-public-configuration.v4"
    explicit_trust = schema in ("devour.client-public-configuration.v3",
                                "devour.client-public-configuration.v4")
    fields = METADATA_FIELDS if legacy else METADATA_FIELDS | {"apiTransport"}
    if explicit_trust:
        fields |= {"windowsAgent"}
    if key_discovery:
        fields |= {"apiDiscovery"}
    require(set(metadata) == fields,
            "METADATA_SHAPE_INVALID")
    transport = ({"kind": "https-tcp", "helperRelativePath": "", "helperSha256": ""}
                 if legacy else metadata["apiTransport"])
    transport_fields = TRANSPORT_FIELDS | TRUST_FIELDS if explicit_trust else TRANSPORT_FIELDS
    if key_discovery and type(transport) is dict and "tlsSpkiSha256" in transport:
        transport_fields |= {"tlsSpkiSha256"}
    require(type(transport) is dict and set(transport) == transport_fields,
            "API_TRANSPORT_SHAPE_INVALID")
    if "tlsSpkiSha256" in transport:
        validate_tls_pin(transport["tlsSpkiSha256"], "SPKI")
    if not explicit_trust:
        transport = {**transport, "tlsTrustMode": "ca", "tlsLeafSha256": ""}
    require(type(transport["kind"]) is str and transport["kind"] in ("https-tcp", "http3-udp"),
            "API_TRANSPORT_INVALID")
    require(transport["kind"] == expected_transport, "EXPECTED_API_TRANSPORT_MISMATCH")
    trust_mode = transport["tlsTrustMode"]
    modes = ("ca", "leaf-sha256", "spki-sha256") if key_discovery else ("ca", "leaf-sha256")
    require(type(trust_mode) is str and trust_mode in modes, "TLS_TRUST_MODE_INVALID")
    if trust_mode == "ca":
        require(transport["tlsLeafSha256"] == "", "CA_LEAF_PIN_UNEXPECTED")
    elif trust_mode == "leaf-sha256":
        require(transport["kind"] == "http3-udp", "TLS_LEAF_REQUIRES_UDP")
        validate_tls_pin(transport["tlsLeafSha256"], "LEAF")
    else:
        require(transport["kind"] == "https-tcp", "TLS_SPKI_REQUIRES_TCP")
        require("tlsSpkiSha256" in transport, "TLS_SPKI_PIN_REQUIRED")
        require(transport["tlsLeafSha256"] == "", "TLS_MIXED_TRUST_REJECTED")
    if transport["kind"] == "https-tcp":
        require(transport["helperRelativePath"] == "" and transport["helperSha256"] == "",
                "TCP_HELPER_CONFIGURATION_INVALID")
    else:
        require(metadata["platform"] == "windows", "UDP_PLATFORM_UNSUPPORTED")
        require(transport["helperRelativePath"] == UDP_HELPER_PATH, "UDP_HELPER_PATH_INVALID")
        require(type(transport["helperSha256"]) is str and
                LOWER_HASH.fullmatch(transport["helperSha256"]), "UDP_HELPER_PIN_INVALID")
    return transport


def validate_metadata(metadata, expected_transport="https-tcp"):
    transport = metadata_transport(metadata, expected_transport)
    version = metadata["applicationVersion"]
    if metadata["schema"] == "devour.client-public-configuration.v4":
        # Current metadata carries the project's canonical major.minor.patch.
        component = r"(?:0|[1-9][0-9]{0,9})"
        supported_version = (type(version) is str and
                             re.fullmatch(rf"{component}(?:\.{component}){{2}}", version) and
                             all(int(part) <= 0xFFFFFFFF for part in version.split(".")))
    else:
        supported_version = type(version) is str and re.fullmatch(r"0\.3\.(?:0|[1-9][0-9]*)", version)
    require(supported_version, "APPLICATION_VERSION_UNSUPPORTED")
    require(type(metadata["localAgentProtocol"]) is int and metadata["localAgentProtocol"] == 6,
            "AGENT_PROTOCOL_UNSUPPORTED")
    require(metadata["platform"] in ("windows", "linux"), "PLATFORM_UNSUPPORTED")
    require(type(metadata["architecture"]) is str and
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", metadata["architecture"]),
            "ARCHITECTURE_INVALID")
    require(metadata["verdict"] == "PUBLIC_CONFIGURATION_ONLY_NOT_SIGNED_OR_LIVE_ACCEPTED",
            "METADATA_VERDICT_INVALID")
    require(metadata["CLIENT_LIFECYCLE"] is True and metadata["PRODUCTION_RUNTIME"] is True,
            "PRODUCTION_CONFIGURATION_DISABLED")
    if metadata["schema"] == "devour.client-public-configuration.v4":
        require(metadata["apiOrigins"] == [] and type(metadata["apiOrigins"]) is list,
                "COMPILED_API_ORIGINS_FORBIDDEN")
        require(metadata["apiDiscovery"] == "access-key-v2", "API_DISCOVERY_INVALID")
    else:
        validate_origins(metadata["apiOrigins"], ipv4_only=transport["kind"] == "http3-udp")
    ring = validate_ring(metadata["trustedSigningKeys"])
    require(type(metadata["agentExpectedSha256"]) is str and
            LOWER_HASH.fullmatch(metadata["agentExpectedSha256"]), "AGENT_PIN_INVALID")
    ca_hash = metadata["customCaSha256"]
    require(type(ca_hash) is str and (ca_hash == "" or LOWER_HASH.fullmatch(ca_hash)),
            "CA_HASH_INVALID")
    if transport["tlsTrustMode"] in ("leaf-sha256", "spki-sha256"):
        require(ca_hash == "", "TLS_MIXED_TRUST_REJECTED")
    else:
        require(transport["kind"] != "http3-udp" or ca_hash != "", "UDP_CA_PIN_REQUIRED")
    if metadata["schema"] in ("devour.client-public-configuration.v3",
                              "devour.client-public-configuration.v4"):
        windows = metadata["windowsAgent"]
        require(type(windows) is dict, "WINDOWS_AGENT_SHAPE_INVALID")
        if metadata["platform"] == "windows":
            require(set(windows) == WINDOWS_AGENT_FIELDS, "WINDOWS_AGENT_SHAPE_INVALID")
            validate_adapter_guid(windows["adapterGuid"])
            require(windows["expectedServiceSid"] == WINDOWS_SERVICE_SID and
                    windows["pipeName"] == WINDOWS_PIPE_NAME, "WINDOWS_AGENT_IDENTITY_INVALID")
        else:
            require(windows == {}, "WINDOWS_AGENT_UNEXPECTED")
    path = metadata["agentRelativePath"]
    expected_name = "devour-vpn-agent.exe" if metadata["platform"] == "windows" else "devour-vpn-agent"
    require(type(path) is str and path.split("/")[-1] == expected_name, "AGENT_FILENAME_INVALID")
    return ring


def verify(arguments):
    expected_transport = arguments.expected_api_transport
    require(expected_transport in ("https-tcp", "http3-udp"), "EXPECTED_API_TRANSPORT_INVALID")
    expected_trust = arguments.expected_tls_trust_mode
    require(expected_trust in ("ca", "leaf-sha256", "spki-sha256"), "EXPECTED_TLS_TRUST_MODE_INVALID")
    expected_leaf = arguments.expected_tls_leaf_sha256
    expected_spki = arguments.expected_tls_spki_sha256
    if expected_trust == "leaf-sha256":
        require(expected_transport == "http3-udp", "TLS_LEAF_REQUIRES_UDP")
        validate_tls_pin(expected_leaf, "LEAF")
    else:
        require(expected_leaf is None, "EXPECTED_TLS_LEAF_PIN_UNEXPECTED")
    if expected_trust == "spki-sha256":
        require(expected_transport == "https-tcp", "TLS_SPKI_REQUIRES_TCP")
        require(expected_spki is not None, "EXPECTED_TLS_SPKI_PIN_REQUIRED")
    if expected_spki is not None:
        validate_tls_pin(expected_spki, "SPKI")
    expected_helper_hash = arguments.expected_udp_helper_sha256
    if expected_transport == "http3-udp":
        require(type(expected_helper_hash) is str and HEX_KEY.fullmatch(expected_helper_hash),
                "EXPECTED_UDP_HELPER_PIN_REQUIRED")
        expected_helper_hash = expected_helper_hash.lower()
    else:
        require(expected_helper_hash is None, "EXPECTED_UDP_HELPER_PIN_UNEXPECTED")
    current = validate_pin(arguments.expected_current_key_id, arguments.expected_current_public_key_hex)
    expected_keys = [current]
    next_id = arguments.expected_next_key_id
    next_hex = arguments.expected_next_public_key_hex
    require((next_id is None) == (next_hex is None), "EXPECTED_NEXT_PAIR_INCOMPLETE")
    if next_id is not None:
        expected_keys.append(validate_pin(next_id, next_hex))
    validate_ring(expected_keys)
    root = package_root(arguments.package_root)
    metadata = load_metadata(root, arguments.metadata_relative_path)
    actual_keys = validate_metadata(metadata, expected_transport)
    if metadata["schema"] == "devour.client-public-configuration.v4":
        require(arguments.expected_origin is None, "COMPILED_API_ORIGINS_FORBIDDEN")
        expected_origins = []
    else:
        expected_origins = validate_origins(arguments.expected_origin,
                                            ipv4_only=expected_transport == "http3-udp")
    transport = metadata_transport(metadata, expected_transport)
    require(transport["tlsTrustMode"] == expected_trust, "EXPECTED_TLS_TRUST_MODE_MISMATCH")
    if expected_trust == "leaf-sha256":
        require(transport["tlsLeafSha256"] == expected_leaf, "EXPECTED_TLS_LEAF_PIN_MISMATCH")
    actual_spki = transport.get("tlsSpkiSha256")
    if actual_spki is not None:
        require(expected_spki is not None, "EXPECTED_TLS_SPKI_PIN_REQUIRED")
    require(actual_spki == expected_spki, "EXPECTED_TLS_SPKI_PIN_MISMATCH")
    expected_guid = arguments.expected_adapter_guid
    if metadata["schema"] in ("devour.client-public-configuration.v3",
                              "devour.client-public-configuration.v4") and metadata["platform"] == "windows":
        require(expected_guid is not None, "EXPECTED_ADAPTER_GUID_REQUIRED")
        validate_adapter_guid(expected_guid)
        require(metadata["windowsAgent"]["adapterGuid"] == expected_guid,
                "EXPECTED_ADAPTER_GUID_MISMATCH")
        require(arguments.expected_service_sid == WINDOWS_SERVICE_SID and
                arguments.expected_pipe_name == WINDOWS_PIPE_NAME,
                "EXPECTED_WINDOWS_AGENT_IDENTITY_INVALID")
    else:
        require(expected_guid is None, "EXPECTED_ADAPTER_GUID_UNSUPPORTED")
    require(metadata["apiOrigins"] == expected_origins, "EXPECTED_ORIGINS_MISMATCH")
    require(actual_keys == expected_keys, "EXPECTED_SIGNING_KEYS_MISMATCH")
    helper_hash = ""
    if expected_transport == "http3-udp":
        require(transport["helperSha256"] == expected_helper_hash,
                "EXPECTED_UDP_HELPER_PIN_MISMATCH")
        helper_digest = hashlib.sha256()
        with regular_file(root, transport["helperRelativePath"]) as stream:
            require(os.fstat(stream.fileno()).st_size > 0, "UDP_HELPER_FILE_EMPTY")
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                helper_digest.update(chunk)
        helper_hash = helper_digest.hexdigest()
        require(helper_hash == expected_helper_hash, "UDP_HELPER_SHA256_MISMATCH")
    digest = hashlib.sha256()
    with regular_file(root, metadata["agentRelativePath"], executable=metadata["platform"] == "linux") as stream:
        require(os.fstat(stream.fileno()).st_size > 0, "AGENT_FILE_EMPTY")
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    require(digest.hexdigest() == metadata["agentExpectedSha256"], "AGENT_SHA256_MISMATCH")
    checks = {
        "platform": metadata["platform"], "applicationVersion": metadata["applicationVersion"], "localAgentProtocol": 6,
        "originCount": len(expected_origins), "signingKeyCount": len(expected_keys),
        "apiDiscovery": metadata.get("apiDiscovery", "legacy-compiled-origins"),
        "agentSha256": digest.hexdigest(),
        "apiTransport": expected_transport, "udpHelperSha256": helper_hash,
        "tlsTrustMode": expected_trust, "tlsLeafSha256": expected_leaf or "",
    }
    if expected_spki is not None:
        checks["tlsSpkiSha256"] = expected_spki
    return checks


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise PreflightError("CLI_ARGUMENTS_INVALID")


def main(argv=None):
    parser = SafeArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--package-root", required=True)
    parser.add_argument("--metadata-relative-path", default=METADATA_NAME,
                        help="public configuration path relative to the extracted install prefix")
    parser.add_argument("--expected-origin", action="append", help=argparse.SUPPRESS)
    parser.add_argument("--expected-current-key-id", required=True)
    parser.add_argument("--expected-current-public-key-hex", required=True)
    parser.add_argument("--expected-next-key-id")
    parser.add_argument("--expected-next-public-key-hex")
    parser.add_argument("--expected-api-transport", default="https-tcp")
    parser.add_argument("--expected-udp-helper-sha256")
    parser.add_argument("--expected-tls-trust-mode", default="ca")
    parser.add_argument("--expected-tls-leaf-sha256")
    parser.add_argument("--expected-tls-spki-sha256")
    parser.add_argument("--expected-adapter-guid")
    parser.add_argument("--expected-service-sid", default=WINDOWS_SERVICE_SID)
    parser.add_argument("--expected-pipe-name", default=WINDOWS_PIPE_NAME)
    report = {
        "schema": REPORT_SCHEMA, "scope": SCOPE, "status": "FAIL",
        "binaryAttestation": False, "networkAccessed": False, "filesModified": False,
        "limitation": "Unsigned metadata must come from a trusted verified build; this does not prove binary compiled pins or authorship.",
    }
    try:
        report["checks"] = verify(parser.parse_args(argv))
        report["status"] = "PASS"
    except PreflightError as error:
        report["errorCode"] = error.code
    except OSError:
        report["errorCode"] = "PACKAGE_UNREADABLE"
    except (ValueError, TypeError, OverflowError, RecursionError):
        report["errorCode"] = "INPUT_INVALID"
    except Exception:
        report["errorCode"] = "PREFLIGHT_INTERNAL_ERROR"
    print(json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
