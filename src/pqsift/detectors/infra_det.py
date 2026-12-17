"""Infrastructure detector: where deployed cryptography is actually configured.

Covers Kubernetes and other YAML/JSON, Terraform and CloudFormation, SSH and
IPsec configuration, Java properties, Dockerfiles, CI workflows and shell
scripts. Two mechanisms, both anchored so that prose never matches:

- **settings**: a key whose name is about cryptography (``KexAlgorithms``,
  ``ssl-ciphers``, ``signing_algorithm``, ``KeySpec``), whose value is split
  and parsed strictly by the shared name parser;
- **commands**: ``openssl``, ``ssh-keygen`` and ``keytool`` invocations.

MEDIUM confidence: the setting is real, but whether it is deployed is unknown.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePath

from pqsift.core.models import CryptoAsset, Family
from pqsift.detectors.base import MAX_LINE, Detector, Reporter, tame
from pqsift.rules.names import Parsed, parse, suite_name

_EXTENSIONS = frozenset(
    {
        ".yaml", ".yml", ".json", ".tf", ".tfvars", ".hcl", ".toml", ".properties", ".env",
        ".conf", ".cnf", ".cfg", ".ini", ".config", ".xml", ".sh", ".bash", ".zsh", ".mk",
        ".caddyfile", ".policy", ".security", ".cf", ".ovpn", ".repo", ".service", ".nix", ".bicep",
    }
)  # fmt: skip
_NAMES = frozenset(
    {
        "dockerfile", "containerfile", "makefile", "jenkinsfile", "caddyfile", "sshd_config",
        "ssh_config", "java.security", ".env", "krb5.conf",
    }
)  # fmt: skip
#: generated files: full of hashes, none of them a cryptographic choice
_SKIPPED = frozenset(
    {
        "package-lock.json", "npm-shrinkwrap.json", "composer.lock", "pipfile.lock",
        "pnpm-lock.yaml",
        "pqsift.toml", "packages.lock.json", "cbom.json", "package.json",
    }
)  # fmt: skip

_SETTING = re.compile(
    r"^\s*(?:-\s+)?(?:(?:set|export|ENV|ARG)\s+)?[\"']?(?P<key>[A-Za-z_][\w./-]*)[\"']?"
    r"\s*(?P<sep>[:=]|\s)\s*(?P<value>.*?)\s*,?\s*$"
)
_XML_SETTING = re.compile(
    r"<(?P<key>[\w.:-]+)[^>]*>(?P<value>[^<]+)</|"
    r"\b(?P<key2>[\w.-]*(?:[Aa]lgorithm(?:Type)?|[Cc]iphers?|[Pp]rotocols?|validation|decryption))\s*=\s*\"(?P<value2>[^\"]+)\""
)
#: key names that configure cryptography; matched on separators-removed lowercase
_CRYPTO_KEY = re.compile(
    r"(?:algorithms?|algo|algos|alg|ciphers?|ciphersuites?|ciphersuite|cipherstring|kex"
    r"|kexalgorithms|macs|mac|curves?|ecdhcurves?|ecdhecurve|ellipticcurve|namedcurve|groups|namedgroups"
    r"|sslecdhcurve|digest|digestalgorithm|hashfunction|hashalgorithm|hash|keytype|keyspec"
    r"|customermasterkeyspec|keyalgorithm|signaturealgorithms?|signingalgorithm|signaturescheme"
    r"|encryptionalgorithm|sslprotocols?|tlsprotocols?|enabledprotocols?|protocols|minprotocol"
    r"|maxprotocol|mintlsversion|tlsminversion|minimumtlsversion|minimumprotocolversion"
    r"|tlsversion|sslpolicy|minversion|tlsminimumprotocolversion|tlsminimumversion|ike|esp|ah"
    r"|proposals|keyexchange|curvepreferences|ecdsacurve|defaultmd|defaultalgorithm|disabledalgorithms"
    r"|signaturekeyalgorithms|minprotocolversion|maxprotocolversion|tlsversionmin|tlsversionmax|sslminver"
    r"|sslmaxver|cipherlist|enctypes?|passwordencryption|encryptionmode|encryption|decryption|validation"
    r"|hashalgorithmtype|dataciphers|tlscipher|tlsgroups|dhparambits|keyalgo|keyspecs?|keyusagespec)$"
)
#: keys that often hold an algorithm name, but also much else: the whole value
#: has to be one, not just a word in it
_LOOSE_KEY = re.compile(
    r"(?:signature|signer|scheme|parameterset|paramset|tree|ots|fallback|primary|secondary|primitive"
    r"|crypto|group|kem|sig|suite|auth|prf|integrity|transform|jwsalg|padding|keyexchangemethod)$"
)
_DISABLING_KEY = re.compile(r"disable|excluded?|denied|denylist|forbid|blocked", re.I)
_SIZE_KEY = re.compile(
    r"(?:rsabits|keysize|keybits|keylength|modulus|modulusbits|bits|size|defaultbits)$"
)
#: wrappers whose argument is itself a setting: ``SSLOpenSSLConfCmd Curves P-256``
_WRAPPER = re.compile(r"^\s*(?:SSLOpenSSLConfCmd|ssl_conf_command)\s+", re.I)
#: option words inside a longer directive: ``bind :443 ssl ssl-min-ver TLSv1.0 curves P-384``
_INLINE = re.compile(
    r"(?<![\w.-])(ssl-min-ver|ssl-max-ver|ciphersuites|ciphers|curves|ecdhe|algorithm|alg|key_spec"
    r"|KeySpec)\s+[\"']?([\w:+.@/-]+)"
)
_DH_SIZE = re.compile(r"(?:default-dh-param|dh-param-size|dhparam-bits)\s+[\"']?(\d{3,5})\b")
_STATEMENTS = re.compile(r"(\"[^\"]*\"|'[^']*')|([;{}])")
_JSON_TEXT = re.compile(r"\"(?:[^\"\\]|\\.)*\",?")
_WIREGUARD = re.compile(r"^\s*\[(?:Interface|WireGuardPeer|WireGuard)\]\s*$", re.I)
_SPLIT = re.compile(r"[\s,:;\"'\[\](){}|]+")
#: SBOM and CBOM documents describe other software, with a checksum per file
_BILL_OF_MATERIALS = re.compile(r"\"(?:bomFormat|spdxVersion)\"\s*:")
#: a digest or checksum value (``sha256:ab12...``) is data, not configuration
_CHECKSUM = re.compile(r"\b(?:sha\d+|md5)[:=-][A-Fa-f0-9]{16,}|\b[A-Fa-f0-9]{32,}\b")

_AWS_POLICY = re.compile(r"\bELBSecurityPolicy-([\w-]+)")
_AWS_LEGACY = ("2015-05", "2016-08", "TLS-1-0", "FS-2018-06")
_CLOUD_TLS = re.compile(r"^(?:TLS|TLSv|VersionTLS|TLS_V|TLSV)_?(1)[._]?([0-3])(?:_\d{4})?$", re.I)

#: ``AES128-SHA``: inside a cipher list this is a whole suite with RSA key exchange
_OPENSSL_SUITE = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)*-(?:SHA|SHA256|SHA384|MD5)$")

_OPENSSL = re.compile(r"\bopenssl\s+(\w[\w-]*)\s+([^\n|;&]*)")
_SSH_KEYGEN = re.compile(r"\bssh-keygen\b([^\n|;&]*)")
_KEYTOOL = re.compile(r"\bkeytool\b([^\n|;&]*)")
_KEY_EXCHANGE_KEYS = re.compile(r"kex|ecdh|curves?$|groups$|keyexchange|curvepreferences")
_LOOKAROUND = 8


def _is_prose(value: str) -> bool:
    """Whether a value is a sentence, where ``des`` is French and not a cipher."""
    words = value.strip("\"' ").split()
    plain = [w for w in words if re.fullmatch(r"[^\W\d_]*[^\W\d_A-Z][^\W\d_]*[.,;:!?)]*", w)]
    return len([w for w in plain if not parse(w)]) >= 2 and 2 * len(plain) > len(words)


def _flag(arguments: str, *names: str) -> str | None:
    for name in names:
        m = re.search(rf"(?:^|\s){name}[\s=]+[\"']?([\w:.-]+)", arguments)
        if m:
            return m.group(1)
    return None


def _has(arguments: str, flag: str) -> bool:
    return re.search(rf"(?:^|\s)-{re.escape(flag)}(?:\s|$)", arguments) is not None


class InfraDetector(Detector):
    """Detector for infrastructure-as-code, service configuration and scripts."""

    name = "infra"

    def applies_to(self, path: PurePath) -> bool:
        name = path.name.lower()
        if name in _SKIPPED or name.endswith((".lock", ".min.json", ".cdx.json")):
            return False
        return (
            path.suffix.lower() in _EXTENSIONS
            or name in _NAMES
            or name.startswith(("dockerfile.", "ipsec.", ".env.", "sshd_config", "ssh_config"))
            or path.parts[-2:] == (".ssh", "config")
        )

    def detect(self, path: PurePath, content: str) -> Iterable[CryptoAsset]:
        if not content or _BILL_OF_MATERIALS.search(content[:2000]):
            return []
        lines = [line if len(line) <= MAX_LINE else "" for line in tame(content).splitlines()]
        out = Reporter(path, lines, self.name)
        code = [self._strip_comment(path, line) for line in lines]
        if path.suffix.lower() == ".json":  # a list item with spaces is text, not a setting
            code = ["" if " " in x and _JSON_TEXT.fullmatch(x.strip()) else x for x in code]
        self._settings(code, out)
        self._wireguard(code, out)
        for number, line in enumerate(code, start=1):
            self._commands(number, self._joined(code, number), line, out)
            for m in _AWS_POLICY.finditer(line):
                self._aws_policy(number, m.group(1), out)
        return out.assets

    @staticmethod
    def _strip_comment(path: PurePath, line: str) -> str:
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", "<!--", ";")):
            return ""
        return re.sub(r"\s+(?:#|//)\s.*$", "", line)

    @staticmethod
    def _joined(lines: list[str], number: int) -> str:
        """A shell line with its backslash continuations."""
        text, i = lines[number - 1], number
        while text.rstrip().endswith("\\") and i < len(lines):
            text = text.rstrip()[:-1] + " " + lines[i].strip()
            i += 1
        return text

    # -- settings -------------------------------------------------------------

    def _settings(self, lines: list[str], out: Reporter) -> None:
        listing: tuple[str, int] | None = None  # (key, indent) of an open list
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            for m in _XML_SETTING.finditer(line) if "<" in line else []:
                self._value(
                    number, m.group("key") or m.group("key2"), m.group("value") or m.group("value2"),
                    lines, out,
                )  # fmt: skip
            if listing is not None:
                item = re.match(r"^\s*(?:-\s*)?[\"']?([\w@.+/-]+)[\"']?\s*,?\s*$", line)
                if item and (indent > listing[1] or line.lstrip().startswith("-")):
                    self._value(number, listing[0], item.group(1), lines, out)
                    continue
                listing = None
            statements = self._statements(line)
            if statements != [line]:
                for statement in statements:
                    inner = _SETTING.match(statement)
                    if inner and inner.group("value"):
                        key, value = inner.group("key"), inner.group("value")
                        near = [*statements, line]
                        self._value(number, key, value, near, out, near.index(statement) + 1)
                    self._inline(number, statement, out)
                continue
            line = _WRAPPER.sub("", line)
            self._inline(number, line, out)
            setting = _SETTING.match(line)
            if not setting:
                continue
            key, value = setting.group("key"), setting.group("value")
            if value in ("", "[", "{", "|", ">", "|-", ">-", "\\"):
                listing = (key, indent)
                continue
            if value.endswith("[") or (value.startswith("[") and "]" not in value):
                listing = (key, indent)
            self._value(number, key, value, lines, out)

    @staticmethod
    def _statements(line: str) -> list[str]:
        """``a { b = 1; c: 2 }`` as separate settings; one item if there is nothing to split."""
        if not re.search(r";\s*\S|\{\s*\S|\S\s*\}", line):
            return [line]
        marked = _STATEMENTS.sub(lambda m: m.group(1) or "\n", line)
        parts: list[str] = []
        for part in marked.split("\n"):
            # inline YAML or JSON: {algorithm: ECDSA, size: 384}
            pairs = re.split(r",\s*(?=[\"']?[\w.-]+[\"']?\s*:)", part)
            parts.extend(p.strip() for p in pairs if p.strip())
        return parts or [line]

    def _inline(self, number: int, line: str, out: Reporter) -> None:
        for m in _INLINE.finditer(line):
            if m.start() and line[: m.start()].strip():
                self._value(number, m.group(1), m.group(2), [line], out, 1)
        size = _DH_SIZE.search(line)
        if size:
            out.add(number, "DH", family=Family.KEY_EXCHANGE, key_size=int(size.group(1)))

    @staticmethod
    def _wireguard(lines: list[str], out: Reporter) -> None:
        """WireGuard has fixed algorithms; its configuration only names the keys."""
        for number, line in enumerate(lines, start=1):
            if _WIREGUARD.match(line) and any(
                re.match(r"\s*(?:Private|Public)Key", text) for text in lines[number : number + 12]
            ):
                note = "WireGuard uses this algorithm by design"
                out.add(number, "ECDH", family=Family.KEY_EXCHANGE, curve="X25519", note=note)
                out.add(number, "CHACHA20", key_size=256, note=note)
                return

    def _value(
        self,
        number: int,
        key: str,
        value: str,
        lines: list[str],
        out: Reporter,
        position: int | None = None,
    ) -> None:
        """Report the algorithms in one setting; ``position`` is its place in ``lines``."""
        compact = re.sub(r"[^a-z0-9]", "", key.rsplit("/", 1)[-1].lower())
        if _DISABLING_KEY.search(key):
            return
        if compact == "defaultbits" and value.strip("\"' ").isdigit():
            out.add(number, "RSA", key_size=int(value.strip("\"' ")), note=f"configured by '{key}'")
            return
        position = position or number
        if not _CRYPTO_KEY.search(compact):
            whole = [v for v in re.split(r"[\s,;\"'\[\]]+", value) if v]
            if not _LOOSE_KEY.search(compact) or not whole or not all(map(parse, whole)):
                return
        if _is_prose(value):
            return
        value = _CHECKSUM.sub(" ", value)
        key_exchange = bool(_KEY_EXCHANGE_KEYS.search(compact))

        def signs(parsed: Parsed) -> bool:
            """``curve: secp256k1``, or a curve beside the word ECDSA, is for signatures."""
            if not compact.endswith("curve") or "ecdh" in compact:
                return False
            near = " ".join(self._siblings(lines, position))
            return parsed.curve == "secp256k1" or "ecdsa" in (compact + near).lower()

        for token in _SPLIT.split(value):
            if len(token) < 2 or token.startswith(("!", "-", "$", "%")):
                continue
            for parsed in self._parse(token.lstrip("+^"), compact):
                if "cipher" in compact and re.match(r"(?:SSL|TLS)-\d", parsed.algorithm):
                    continue  # in a cipher list, SSLv3 names suites, not the protocol
                if parsed.algorithm == "ECDSA" and key_exchange and not signs(parsed):
                    parsed = Parsed("ECDH", Family.KEY_EXCHANGE, curve=parsed.curve)
                size = None
                if parsed.algorithm in ("RSA", "DSA", "DH", "AES") and not parsed.key_size:
                    size = self._nearby_size(lines, position)
                if parsed.algorithm == "AES" and size in (128, 192, 256):
                    parsed = Parsed(f"AES-{size}", mode=parsed.mode)
                curve = None
                if parsed.algorithm == "ECDSA" and not parsed.curve:
                    curve = self._nearby_curve(lines, position)
                out.add(number, parsed, key_size=size, curve=curve, note=f"configured by '{key}'")

    @staticmethod
    def _parse(token: str, key: str) -> list[Parsed]:
        if "cipher" in key and _OPENSSL_SUITE.match(token):
            suite = suite_name(token)
            if suite:
                return [Parsed(suite, Family.PROTOCOL)]
        version = _CLOUD_TLS.match(token)
        if version:
            return [Parsed(f"TLS-1.{version.group(2)}", Family.PROTOCOL)]
        if "@" in token:
            token = re.sub(r"@SECLEVEL=\d$", "", token)
        if "+" in token:  # OpenSSL signature algorithms: RSA+SHA256
            return parse(token.replace("+", "-"))
        if key.endswith("validation") and parse(token) == parse("sha1"):
            return [Parsed("HMAC", Family.MAC, digest="SHA-1")]  # ASP.NET machineKey
        if "tls" in key and "version" in key and re.fullmatch(r"1\.[0-3]", token):
            return [Parsed(f"TLS-{token}", Family.PROTOCOL)]
        ipsec = re.fullmatch(r"(?i)(aes\d+|3des|aes\d+gcm\d+|chacha20poly1305)(?:-\w+)+!?", token)
        if ipsec:
            return [p for part in token.rstrip("!").split("-") for p in InfraDetector._ipsec(part)]
        return parse(token)

    @staticmethod
    def _ipsec(part: str) -> list[Parsed]:
        """One component of a strongSwan proposal such as ``aes256-sha256-modp2048``."""
        part = re.sub(r"^ecp(\d+)(?:bp)?$", r"ecp\1", part.lower())
        part = re.sub(r"^(aes\d+)gcm\d*$", r"\1-gcm", part)
        part = re.sub(r"^ke\d_", "", part)
        found = parse(part)
        if found and found[0].algorithm == "ECDSA":
            return [Parsed("ECDH", Family.KEY_EXCHANGE, curve=found[0].curve)]
        if found and found[0].family == Family.HASH:
            return [Parsed("HMAC", Family.MAC, digest=found[0].algorithm)]
        return found

    @staticmethod
    def _siblings(lines: list[str], number: int) -> list[str]:
        """Settings near line ``number`` in the same block, nearest first."""
        origin = lines[number - 1]
        indent = len(origin) - len(origin.lstrip())
        found = []
        for step in (1, -1):
            i = number - 1 + step
            while 0 <= i < len(lines) and abs(i - number + 1) <= _LOOKAROUND:
                line = lines[i]
                if line.strip() and (
                    len(line) - len(line.lstrip()) < indent or line.strip() in ("}", "---")
                ):
                    break
                found.append(line)
                i += step
        return found

    def _nearby_size(self, lines: list[str], number: int) -> int | None:
        for line in self._siblings(lines, number):
            m = _SETTING.match(line)
            if m and _SIZE_KEY.search(re.sub(r"[^a-z0-9]", "", m.group("key").lower())):
                digits = re.fullmatch(r"[\"']?(\d{3,5})[\"']?", m.group("value"))
                if digits:
                    return int(digits.group(1))
        return None

    def _nearby_curve(self, lines: list[str], number: int) -> str | None:
        for line in self._siblings(lines, number):
            m = _SETTING.match(line)
            if not m:
                continue
            compact = re.sub(r"[^a-z0-9]", "", m.group("key").lower())
            if compact.endswith("curve"):
                for parsed in parse(m.group("value").strip("\"'")):
                    return parsed.curve
            if compact == "size" and m.group("value") in ("256", "384", "521"):
                return f"P-{m.group('value')}"
        return None

    def _aws_policy(self, number: int, policy: str, out: Reporter) -> None:
        note = f"allowed by AWS load balancer policy ELBSecurityPolicy-{policy}"
        if any(tag in policy for tag in _AWS_LEGACY):
            for version in ("TLS-1.0", "TLS-1.1"):
                out.add(number, version, family=Family.PROTOCOL, note=note)
        if "PQ" in policy:
            out.add(
                number,
                "X25519MLKEM768",
                family=Family.KEY_EXCHANGE,
                parameter_set="ML-KEM-768",
                note=note,
            )

    # -- commands ---------------------------------------------------------------

    def _commands(self, number: int, line: str, first_line: str, out: Reporter) -> None:
        if "openssl" in first_line:
            for m in _OPENSSL.finditer(line):
                self._openssl(number, m.group(1), m.group(2), out)
        if "ssh-keygen" in first_line:
            for m in _SSH_KEYGEN.finditer(line):
                kind, bits = _flag(m.group(1), "-t"), _flag(m.group(1), "-b")
                for parsed in parse(kind) if kind else []:
                    size = int(bits) if bits and bits.isdigit() else None
                    curve = f"P-{size}" if parsed.algorithm == "ECDSA" and size else None
                    out.add(
                        number,
                        parsed,
                        family=Family.SIGNATURE,
                        key_size=None if curve else size,
                        curve=curve,
                        note="generated by ssh-keygen",
                    )
        if "keytool" in first_line:
            for m in _KEYTOOL.finditer(line):
                algorithm, bits = _flag(m.group(1), "-keyalg"), _flag(m.group(1), "-keysize")
                for parsed in parse(algorithm) if algorithm else []:
                    size = int(bits) if bits and bits.isdigit() else None
                    out.add(number, parsed, key_size=size, note="generated by keytool")

    def _openssl(self, number: int, command: str, arguments: str, out: Reporter) -> None:
        note = f"openssl {command}"
        if command in ("genrsa", "gendsa"):
            bits = re.search(r"(?:^|\s)(\d{3,5})(?:\s|$)", arguments)
            algorithm = "RSA" if command == "genrsa" else "DSA"
            size = int(bits.group(1)) if bits else None
            out.add(number, algorithm, key_size=size, note=note)
        elif command == "dhparam":
            bits = re.search(r"(?:^|\s)(\d{3,5})(?:\s|$)", arguments)
            out.add(number, "DH", key_size=int(bits.group(1)) if bits else None, note=note)
        elif command == "ecparam":
            name = _flag(arguments, "-name")
            for parsed in parse(name) if name else []:
                out.add(number, parsed, note=note)
        elif command == "genpkey":
            algorithm = _flag(arguments, "-algorithm") or ""
            bits = re.search(r"(?:keygen|paramgen)_bits:(\d+)", arguments)
            group = re.search(r"(?:ec_paramgen_curve|group):([\w-]+)", arguments)
            for parsed in parse(algorithm):
                named = parse(group.group(1)) if group else []
                out.add(
                    number,
                    parsed,
                    key_size=int(bits.group(1)) if bits else None,
                    curve=named[0].curve if named else None,
                    note=note,
                )
        elif command in ("req", "x509"):
            new_key = _flag(arguments, "-newkey")
            if new_key:
                kind, _, bits_text = new_key.partition(":")
                size = int(bits_text) if bits_text.isdigit() else None
                for parsed in parse(kind):
                    out.add(number, parsed, key_size=size, family=Family.SIGNATURE, note=note)
            for digest in ("md5", "sha1"):
                if _has(arguments, digest):
                    for parsed in parse(digest):
                        out.add(number, parsed, note=f"certificate digest ({note})")
        elif command in ("dgst", "enc") or parse(command):
            for flag in re.findall(r"(?:^|\s)-([\w-]+)", arguments):
                for parsed in parse(flag):
                    out.add(number, parsed, note=note)
            for parsed in parse(command):
                if parsed.family in (None, Family.HASH):
                    out.add(number, parsed, note=note)
