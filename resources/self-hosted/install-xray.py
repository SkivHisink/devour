#!/usr/bin/env python3
"""Fixed remote installer. Importing this module never performs system operations.

The client sends this resource to the explicitly approved SSH connection. Only
main() may run it. stdout is one bounded JSON reply; command output stays private.
No command, package name, download URL or filesystem path comes from the plan.
"""

import base64
import copy
import hashlib
import io
import ipaddress
import json
import os
import platform
import re
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
import zipfile


# Official release assets, checked 2026-10-23. Pins change only in a reviewed app
# update, never by downloading a checksum next to an untrusted archive.
# https://github.com/XTLS/Xray-core/releases/tag/v26.10.21
# https://github.com/XTLS/Xray-core/releases/expanded_assets/v26.10.21
XRAY_VERSION = "26.10.21"
BUNDLES = {
    "x86_64": ("Xray-linux-64.zip",
               "0eec3ed4163c273d8c8bf821f7d219e257921cf584aa3fb970715e458e631978"),
    "aarch64": ("Xray-linux-arm64-v8a.zip",
                "d1304946c486d98e6b886e9b931eaaaebb23835b30e217638037b7f2721d4e9c"),
}
CONFIG_DIR = "/etc/devour-self-hosted"
BINARY_DIR = "/usr/local/lib/devour-self-hosted"
BINARY = BINARY_DIR + "/xray"
CONFIG = CONFIG_DIR + "/config.json"
UNIT_NAME = "devour-self-hosted-xray.service"
UNIT = "/etc/systemd/system/" + UNIT_NAME
RENEW_HOOK = "/etc/letsencrypt/renewal-hooks/deploy/devour-self-hosted-xray"
CONFLICT_PATHS = (
    CONFIG_DIR, BINARY_DIR, UNIT,
    "/etc/xray", "/usr/local/etc/xray", "/usr/local/bin/xray", "/usr/bin/xray",
    "/etc/systemd/system/xray.service", "/lib/systemd/system/xray.service",
    "/usr/lib/systemd/system/xray.service",
)
REALITY_SERVER_NAME = "www.microsoft.com"
MAX_REPLY = 32768
MAX_ARCHIVE = 40 * 1024 * 1024
MAX_BINARY = 64 * 1024 * 1024


class InstallFailure(Exception):
    """Only fixed codes are allowed across the SSH reply boundary."""

    def __init__(self, code):
        self.code = code


def compact_json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def parse_plan(encoded):
    try:
        if not isinstance(encoded, str) or len(encoded) > 8192:
            raise ValueError()
        raw = base64.b64decode(encoded, validate=True)
        if base64.b64encode(raw).decode("ascii") != encoded:
            raise ValueError()

        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError()
                result[key] = value
            return result

        plan = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(plan, dict) or set(plan) != {
                "schema", "ipv4", "sshPort", "domain", "selections"}:
            raise ValueError()
        if type(plan["schema"]) is not int or plan["schema"] != 1:
            raise ValueError()
        address = ipaddress.IPv4Address(plan["ipv4"])
        # Match the client policy, including documentation ranges for offline
        # tests. Do not use is_global: its reserved-range policy varies by Python.
        denied = ("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "100.64.0.0/10",
                  "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                  "198.18.0.0/15", "224.0.0.0/3")
        if str(address) != plan["ipv4"] or any(
                address in ipaddress.IPv4Network(net) for net in denied):
            raise ValueError()
        if type(plan["sshPort"]) is not int or not 1 <= plan["sshPort"] <= 65535:
            raise ValueError()
        domain = plan["domain"]
        if not isinstance(domain, str) or (domain and (
                len(domain) > 253 or domain != domain.lower() or "." not in domain or
                any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in domain.split(".")) or
                re.fullmatch(r"[0-9.]+", domain))):
            raise ValueError()
        selections = plan["selections"]
        if not isinstance(selections, list) or not 1 <= len(selections) <= 4:
            raise ValueError()
        protocols, ports = set(), {plan["sshPort"]}
        for selection in selections:
            if not isinstance(selection, dict) or set(selection) != {"protocol", "port"}:
                raise ValueError()
            protocol, port = selection["protocol"], selection["port"]
            if (type(protocol) is not int or protocol not in (1, 2, 3, 4) or
                    protocol in protocols or type(port) is not int or
                    not 1 <= port <= 65535 or port in ports or
                    (protocol in (1, 2) and not domain)):
                raise ValueError()
            protocols.add(protocol)
            ports.add(port)
        # HTTP-01 must remain free for unattended future renewals as well.
        if protocols.intersection((1, 2)) and (80 in ports):
            raise ValueError()
        return plan
    except (ValueError, TypeError, UnicodeError, KeyError):
        raise InstallFailure("invalid_plan") from None


class Host:
    """All system effects live here, so tests substitute an entirely fake host."""

    def __init__(self):
        self.deadline = time.monotonic() + 540

    def remaining(self, limit):
        value = min(limit, self.deadline - time.monotonic())
        if value <= 0:
            raise InstallFailure("timeout")
        return value

    def read(self, path):
        with open(path, "r", encoding="utf-8") as stream:
            return stream.read(32768)

    def exists(self, path):
        return os.path.lexists(path)

    def supported(self):
        values = {}
        for line in self.read("/etc/os-release").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip('"')
        return (platform.system() == "Linux" and self.architecture() in BUNDLES and
                (values.get("ID"), values.get("VERSION_ID")) in (
                    ("debian", "12"), ("debian", "13"),
                    ("ubuntu", "22.04"), ("ubuntu", "24.04")) and
                self.exists("/run/systemd/system") and
                self.exists("/usr/bin/apt-get") and self.exists("/usr/bin/systemctl"))

    def architecture(self):
        return platform.machine().lower()

    def administrative(self):
        return os.geteuid() == 0

    def port_free(self, port, udp=False):
        held = []
        try:
            for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
                try:
                    listener = socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
                except OSError:
                    if family == socket.AF_INET6:
                        continue
                    return False
                held.append(listener)
                if family == socket.AF_INET6:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                listener.bind((address, port))
            return True
        except OSError:
            return False
        finally:
            for listener in held:
                listener.close()

    def run(self, args, timeout=30, capture=False):
        # No shell and no inherited input. Only the fixed x25519 command captures
        # a small response; apt/certbot/Xray logs cannot escape to stdout/stderr.
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", LC_ALL="C")
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        try:
            output, _ = process.communicate(timeout=self.remaining(timeout))
            if process.returncode != 0:
                raise InstallFailure("command_failed")
            if capture and len(output) > 4096:
                raise InstallFailure("invalid_key_material")
            return output.decode("ascii") if capture else ""
        except subprocess.TimeoutExpired:
            raise InstallFailure("timeout") from None
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)

    def download(self, url):
        with urllib.request.urlopen(url, timeout=self.remaining(40)) as response:
            # GitHub redirects to its release-asset CDN. TLS verification remains
            # on, and the independent embedded SHA256 is mandatory afterwards.
            if not response.geturl().startswith("https://"):
                raise InstallFailure("download_failed")
            data = response.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise InstallFailure("download_failed")
        return data

    def mkdir(self, path, mode=0o700):
        # All directories passed here are fixed installer paths. mkdir never
        # adopts an existing directory, including a competing install's path.
        os.mkdir(path, mode)
        # An SSH user's restrictive umask must not make the verified executable
        # inaccessible to the DynamicUser service.
        os.chmod(path, mode)

    def write(self, path, data, mode=0o600):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags, mode)
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data if isinstance(data, bytes) else data.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())

    def remove(self, path):
        os.unlink(path)

    def random(self, size):
        return os.urandom(size)

    def healthy(self, selections):
        # Verify listening sockets belong to this unit's MainPID, rather than
        # accepting a competing process that won the port race after preflight.
        try:
            self.run(["/usr/bin/systemctl", "is-active", "--quiet", UNIT_NAME], 10)
        except InstallFailure as failure:
            if failure.code == "command_failed":
                return False
            raise
        text = self.run(["/usr/bin/systemctl", "show", "--property=MainPID", "--value", UNIT_NAME],
                        10, capture=True).strip()
        if not text.isdecimal() or int(text) <= 1:
            return False
        inodes = set()
        for name in os.listdir("/proc/" + text + "/fd"):
            try:
                target = os.readlink("/proc/" + text + "/fd/" + name)
                match = re.fullmatch(r"socket:\[(\d+)\]", target)
                if match:
                    inodes.add(match.group(1))
            except OSError:
                continue
        wanted = {(item["port"], "tcp") for item in selections}
        wanted.update((item["port"], "udp") for item in selections if item["protocol"] == 4)
        found = set()
        for protocol in ("tcp", "udp"):
            for suffix in ("", "6"):
                path = "/proc/net/" + protocol + suffix
                if not self.exists(path):
                    continue
                for line in self.read(path).splitlines()[1:]:
                    fields = line.split()
                    if len(fields) > 9 and fields[9] in inodes:
                        if protocol == "tcp" and fields[3] != "0A":
                            continue
                        port = int(fields[1].rsplit(":", 1)[1], 16)
                        found.add((port, protocol))
        return wanted <= found

    def pause(self):
        time.sleep(min(0.25, self.remaining(0.25)))


def tls_needed(plan):
    return any(item["protocol"] in (1, 2) for item in plan["selections"])


def preflight(plan, host):
    conflicts = list(CONFLICT_PATHS)
    if tls_needed(plan):
        conflicts.extend((RENEW_HOOK, "/etc/letsencrypt/live/" + plan["domain"],
                          "/etc/letsencrypt/renewal/" + plan["domain"] + ".conf"))
    return {
        "schema": 1,
        "supportedPlatform": host.supported(),
        "administrativeAccess": host.administrative(),
        "cleanTarget": not any(host.exists(path) for path in conflicts),
        "portsAvailable": all(host.port_free(item["port"]) and
                              (item["protocol"] != 4 or host.port_free(item["port"], True))
                              for item in plan["selections"]) and
                          (not tls_needed(plan) or host.port_free(80)),
        "approvedBundleAvailable": host.architecture() in BUNDLES,
    }


def verified_binary(archive, expected):
    if len(archive) > MAX_ARCHIVE or hashlib.sha256(archive).hexdigest() != expected:
        raise InstallFailure("bundle_hash_mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            matches = [item for item in bundle.infolist() if item.filename == "xray"]
            if (len(matches) != 1 or not 1 <= matches[0].file_size <= MAX_BINARY or
                    stat.S_ISLNK(matches[0].external_attr >> 16)):
                raise InstallFailure("invalid_bundle")
            binary = bundle.read(matches[0])
            if not binary.startswith(b"\x7fELF"):
                raise InstallFailure("invalid_bundle")
            return binary
    except (ValueError, OSError, zipfile.BadZipFile, RuntimeError):
        raise InstallFailure("invalid_bundle") from None


def encoded_url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def render_configuration(plan, host):
    inbounds, keys = [], []
    for item in plan["selections"]:
        protocol, port = item["protocol"], item["port"]
        endpoint = plan["ipv4"] + ":" + str(port)
        inbound = {"tag": "devour-" + str(protocol), "listen": "0.0.0.0", "port": port}
        if protocol == 4:
            method = "2022-blake3-aes-256-gcm"
            password = base64.b64encode(host.random(32)).decode("ascii")
            inbound.update(protocol="shadowsocks", settings={
                "method": method, "password": password, "network": "tcp,udp"})
            # SIP022 requires the 2022 method to remain plain. The client
            # intentionally rejects SIP002's whole-userinfo base64 for SS2022.
            link = "ss://" + method + ":" + urllib.parse.quote(password, safe="") + "@" + endpoint
        else:
            user_id = str(uuid.UUID(bytes=host.random(16), version=4))
            inbound["streamSettings"] = {"network": "tcp", "security": "tls"}
            if protocol == 3:
                material = host.run([BINARY, "x25519"], 10, capture=True)
                private = re.search(r"(?m)^PrivateKey: ([A-Za-z0-9_-]{43})$", material)
                public = re.search(r"(?m)^Password \(PublicKey\): ([A-Za-z0-9_-]{43})$", material)
                if not private or not public:
                    raise InstallFailure("invalid_key_material")
                short_id = host.random(8).hex()
                inbound.update(protocol="vless", settings={"clients": [
                    {"id": user_id, "flow": "xtls-rprx-vision"}], "decryption": "none"})
                inbound["streamSettings"] = {"network": "tcp", "security": "reality",
                    "realitySettings": {"show": False,
                        "target": REALITY_SERVER_NAME + ":443", "xver": 0,
                        "serverNames": [REALITY_SERVER_NAME], "privateKey": private.group(1),
                        "shortIds": [short_id]}}
                link = ("vless://" + user_id + "@" + endpoint +
                        "?type=tcp&security=reality&encryption=none&fp=chrome&pbk=" +
                        public.group(1) + "&sid=" + short_id +
                        "&flow=xtls-rprx-vision&sni=" + REALITY_SERVER_NAME)
            else:
                credentials = "/run/credentials/" + UNIT_NAME
                inbound["streamSettings"]["tlsSettings"] = {"minVersion": "1.2", "certificates": [{
                    "certificateFile": credentials + "/fullchain.pem",
                    "keyFile": credentials + "/privkey.pem"}]}
                if protocol == 1:
                    inbound.update(protocol="vmess", settings={"clients": [{"id": user_id}]})
                    vmess = {"v": "2", "ps": "Self-hosted VMess", "add": plan["ipv4"],
                             "port": str(port), "id": user_id, "aid": "0", "scy": "auto",
                             "net": "tcp", "type": "none", "tls": "tls", "sni": plan["domain"]}
                    link = "vmess://" + base64.b64encode(compact_json(vmess).encode("ascii")).decode("ascii")
                else:
                    password = encoded_url(host.random(32))
                    inbound.update(protocol="trojan", settings={"clients": [{"password": password}]})
                    link = "trojan://" + password + "@" + endpoint + "?type=tcp&security=tls&sni=" + plan["domain"]
        inbounds.append(inbound)
        keys.append({"protocol": protocol, "shareLink": link})
    return {"log": {"loglevel": "none"}, "inbounds": inbounds,
            "outbounds": [{"protocol": "freedom", "tag": "direct"}]}, keys


def service_unit(plan):
    credentials = "LoadCredential=config.json:" + CONFIG + "\n"
    if tls_needed(plan):
        root = "/etc/letsencrypt/live/" + plan["domain"]
        credentials += ("LoadCredential=fullchain.pem:" + root + "/fullchain.pem\n" +
                        "LoadCredential=privkey.pem:" + root + "/privkey.pem\n")
    return ("[Unit]\nDescription=Devour self-hosted Xray\nAfter=network-online.target\n"
            "Wants=network-online.target\n[Service]\nType=simple\nDynamicUser=yes\n"
            "User=devour-self-hosted\n" + credentials +
            "ExecStart=" + BINARY + " run -config %d/config.json\nRestart=on-failure\n"
            "RestartSec=3\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\n"
            "ProtectHome=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\n"
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\nStandardOutput=null\nStandardError=null\n"
            "[Install]\nWantedBy=multi-user.target\n")


def install(plan, host):
    changed = False
    try:
        checks = preflight(plan, host)
        if not all(value for name, value in checks.items() if name != "schema"):
            raise InstallFailure("preflight_rejected")
        # From this point even a killed apt process can have modified the host.
        changed = True
        host.run(["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=15", "update"], 90)
        packages = ["ca-certificates"] + (["certbot"] if tls_needed(plan) else [])
        host.run(["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=15", "install", "-y",
                  "--no-install-recommends"] + packages, 150)
        filename, digest = BUNDLES[host.architecture()]
        url = "https://github.com/XTLS/Xray-core/releases/download/v" + XRAY_VERSION + "/" + filename
        binary = verified_binary(host.download(url), digest)
        host.mkdir(BINARY_DIR, 0o755)
        host.write(BINARY, binary, 0o755)
        host.mkdir(CONFIG_DIR)
        if tls_needed(plan):
            host.run(["/usr/bin/certbot", "certonly", "--standalone", "--preferred-challenges", "http",
                      "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
                      "--cert-name", plan["domain"], "-d", plan["domain"]], 150)
            # This global hook has only a fixed service name. Renewal credentials
            # are reloaded by systemd on restart; no private key copy is world-readable.
            host.write(RENEW_HOOK, "#!/bin/sh\n/usr/bin/systemctl try-restart " + UNIT_NAME + "\n", 0o700)
            host.run(["/usr/bin/systemctl", "enable", "--now", "certbot.timer"], 20)
        config, keys = render_configuration(plan, host)
        host.write(CONFIG, compact_json(config))
        validation = copy.deepcopy(config)
        if tls_needed(plan):
            for inbound in validation["inbounds"]:
                if inbound["protocol"] in ("vmess", "trojan"):
                    certificate = inbound["streamSettings"]["tlsSettings"]["certificates"][0]
                    root = "/etc/letsencrypt/live/" + plan["domain"]
                    certificate.update(certificateFile=root + "/fullchain.pem", keyFile=root + "/privkey.pem")
        validation_path = CONFIG_DIR + "/validation.json"
        host.write(validation_path, compact_json(validation))
        host.run([BINARY, "run", "-test", "-config", validation_path], 15)
        host.remove(validation_path)
        host.write(UNIT, service_unit(plan), 0o644)
        host.run(["/usr/bin/systemctl", "daemon-reload"], 15)
        host.run(["/usr/bin/systemctl", "enable", "--now", UNIT_NAME], 20)
        for attempt in range(40):
            if host.healthy(plan["selections"]):
                # Preserve a root-only manual recovery record on this own server
                # if the SSH response is lost after successful provisioning.
                host.write(CONFIG_DIR + "/keys.json", compact_json({"schema": 1, "keys": keys}))
                return {"schema": 1, "completed": True, "keys": keys}
            host.pause()
        raise InstallFailure("health_check_failed")
    except InstallFailure as failure:
        return {"schema": 1, "completed": False, "error": failure.code, "changed": changed}
    except Exception:
        # Never include exception repr, apt logs, certificate details or links.
        return {"schema": 1, "completed": False, "error": "installation_failed", "changed": changed}


def main(argv=None, host=None, output=None):
    args = sys.argv[1:] if argv is None else argv
    destination = sys.stdout if output is None else output
    watchdog_armed = False
    previous_alarm = None
    try:
        if len(args) != 2 or args[0] not in ("preflight", "install"):
            raise InstallFailure("invalid_request")
        plan = parse_plan(args[1])
        if host is None:
            # urllib's socket timeout applies to individual reads; a peer that
            # slowly drips bytes must not extend the whole installer indefinitely.
            def timed_out(_number, _frame):
                raise InstallFailure("timeout")

            previous_alarm = signal.signal(signal.SIGALRM, timed_out)
            signal.alarm(540)
            watchdog_armed = True
        machine = Host() if host is None else host
        reply = preflight(plan, machine) if args[0] == "preflight" else install(plan, machine)
    except InstallFailure as failure:
        reply = {"schema": 1, "completed": False, "error": failure.code, "changed": False}
    except Exception:
        reply = {"schema": 1, "completed": False, "error": "preflight_failed", "changed": False}
    finally:
        if watchdog_armed:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous_alarm)
    payload = compact_json(reply)
    if len(payload.encode("utf-8")) + 1 > MAX_REPLY:
        payload = compact_json({"schema": 1, "completed": False, "error": "reply_too_large", "changed": True})
    destination.write(payload + "\n")
    destination.flush()


if __name__ == "__main__":
    def interrupted(_number, _frame):
        raise InstallFailure("cancelled")

    for handled_signal in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(handled_signal, interrupted)
    main()
