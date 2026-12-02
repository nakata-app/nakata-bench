"""Host-side private Harbor prompt verification, BEFORE container upload.

Production mode requires an Ed25519-signed bundle manifest and an out-of-band
pinned public-key digest. Unsigned prompt fixtures are accepted only through an
explicit non-CI developer-smoke override. Raw prompt bytes never enter the ELF,
manifests, command lines, logs or agent source artifacts. This local verifier
is not itself an independent trusted provisioner or attestation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

EVAL_TEMPLATE_SHA256 = "7968d1a28c272f7514c020911242772c6ef75e44f69498504143e1ba781da1ea"
COMPACTION_PACKAGE_SHA256 = "585a76ee69da45ee954777652ab2fecfaa0a760d093b497788fa08accc18665f"
TOOL_SCHEMA_SHA256 = "8de5bce98b536d745a5cf29d71082b134cabb777dc9a36115a77db56110cc50e"
FROZEN_PROTOCOL_SHA256 = hashlib.sha256((
    "nakata-harbor-eval-protocol-v2\n"
    f"eval_prompt_sha256={EVAL_TEMPLATE_SHA256}\n"
    f"compaction_sha256={COMPACTION_PACKAGE_SHA256}\n"
    f"tool_schema_sha256={TOOL_SCHEMA_SHA256}\n"
).encode("ascii")).hexdigest()
PROMPT_MANIFEST_FORMAT = "nakata-harbor-private-prompt-manifest-v1"
PROMPT_MANIFEST_AUDIENCE = "nakata-harbor-leaderboard"
OPENSSL_SENSITIVE_ENV = (
    "OPENSSL_CONF", "OPENSSL_CONF_INCLUDE", "OPENSSL_MODULES", "OPENSSL_ENGINES",
    "OPENSSL_TRACE", "SSLKEYLOGFILE", "RANDFILE", "CTLOG_FILE",
)
# Signature verification must not resolve a helper from the caller's mutable
# PATH. Keep the search roots deterministic while still supporting the common
# OpenSSL@4 Homebrew prefix used on Apple Silicon and Linuxbrew.
OPENSSL_SEARCH_PATH = os.pathsep.join(dict.fromkeys((
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/home/linuxbrew/.linuxbrew/bin",
    *os.defpath.split(os.pathsep),
)))
FIELDS = (
    "legacySystem", "legacyUser", "freshSystem", "freshUser",
    "anchoredSystem", "anchoredUser",
)


@dataclass(frozen=True)
class VerifiedPrivatePrompts:
    eval_bytes: bytes
    compaction_bytes: bytes
    eval_digest: str = EVAL_TEMPLATE_SHA256
    compaction_digest: str = COMPACTION_PACKAGE_SHA256
    trust_level: str = "unverified"
    bundle_id: str | None = None
    manifest_digest: str | None = None
    public_key_digest: str | None = None
    protocol_digest: str = FROZEN_PROTOCOL_SHA256


def _read_private_file(path_value: str | None, limit: int) -> bytes:
    if not path_value or not os.path.isabs(path_value):
        raise ValueError("private Harbor prompt file must be explicitly provisioned by absolute path")
    if any(component in {".", ".."} for component in path_value.split(os.path.sep)):
        raise ValueError("private Harbor prompt path traversal refused")
    path = Path(os.path.normpath(path_value))
    parts = path.parts
    if len(parts) < 2 or parts[0] != os.path.sep or parts[-1] in ("", ".", ".."):
        raise ValueError("private Harbor prompt path is invalid")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not directory or not nonblock or os.open not in os.supports_dir_fd:
        raise ValueError("private Harbor descriptor path verification is unavailable")

    directory_fds: list[int] = []
    file_fd: int | None = None
    try:
        # Walk from the filesystem root using pinned directory descriptors.
        # O_NOFOLLOW on EVERY component prevents an ancestor symlink from
        # redirecting the final file outside the operator-selected path.
        directory_flags = os.O_RDONLY | directory | nofollow
        parent_fd = os.open(os.path.sep, directory_flags)
        directory_fds.append(parent_fd)
        for component in parts[1:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=parent_fd)
            directory_fds.append(next_fd)
            parent_fd = next_fd

        parent_before = os.fstat(parent_fd)
        if (not stat.S_ISDIR(parent_before.st_mode)
                or parent_before.st_uid != os.getuid()
                or stat.S_IMODE(parent_before.st_mode) != 0o700):
            raise ValueError("private Harbor prompt directory must be owned and mode 0700")

        # Open the final component relative to the already pinned parent.
        # This avoids pathname re-resolution and rejects a final symlink.
        # A FIFO opened read-only may block before fstat can reject its type.
        # Nonblocking opens prevent hostile private inputs from hanging the
        # Harbor agent before any installation or upload can start.
        file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=parent_fd)
        opened = os.fstat(file_fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size < 1 or opened.st_size > limit:
            raise ValueError("private Harbor prompt size/type refused")
        if (opened.st_uid != os.getuid() or opened.st_nlink != 1
                or stat.S_IMODE(opened.st_mode) != 0o600):
            raise ValueError("private Harbor prompt owner/permissions/links refused")

        with os.fdopen(file_fd, "rb", closefd=False) as stream:
            contents = stream.read(limit + 1)
        after = os.fstat(file_fd)
        parent_after = os.fstat(parent_fd)
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns,
                opened.st_ctime_ns, opened.st_mode, opened.st_nlink) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns, after.st_mode, after.st_nlink):
            raise ValueError("private Harbor prompt mutated during read")
        if (parent_before.st_dev, parent_before.st_ino, parent_before.st_uid,
                parent_before.st_mode, parent_before.st_mtime_ns, parent_before.st_ctime_ns) != (
                parent_after.st_dev, parent_after.st_ino, parent_after.st_uid,
                parent_after.st_mode, parent_after.st_mtime_ns, parent_after.st_ctime_ns):
            raise ValueError("private Harbor prompt directory changed during read")
        if len(contents) != opened.st_size or len(contents) > limit:
            raise ValueError("private Harbor prompt size changed")
        return contents
    except (OSError, UnicodeError):
        # Harbor captures exception tracebacks; do not chain an OSError that
        # includes the operator's private absolute file path.
        raise ValueError("private Harbor prompt missing or unsafe") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for directory_fd in reversed(directory_fds):
            os.close(directory_fd)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("private Harbor compaction prompt duplicate field")
        output[key] = value
    return output


def _manifest_signature_payload(bundle_id: str) -> bytes:
    return (
        f"{PROMPT_MANIFEST_FORMAT}\n"
        f"audience={PROMPT_MANIFEST_AUDIENCE}\n"
        f"bundle_id={bundle_id}\n"
        f"protocol_sha256={FROZEN_PROTOCOL_SHA256}\n"
        f"eval_prompt_sha256={EVAL_TEMPLATE_SHA256}\n"
        f"compaction_prompts_sha256={COMPACTION_PACKAGE_SHA256}\n"
        f"tool_schema_sha256={TOOL_SCHEMA_SHA256}\n"
    ).encode("ascii")


def _openssl_verification_env() -> dict[str, str]:
    """Give the signature helper a minimal, prompt-free process environment."""
    env = {
        "PATH": os.defpath,
        "LANG": "C",
        "LC_ALL": "C",
    }
    env.update({name: "" for name in OPENSSL_SENSITIVE_ENV})
    return env


def _resolve_openssl_binary() -> str:
    """Resolve OpenSSL without trusting the caller's ambient PATH."""
    candidate = shutil.which("openssl", path=OPENSSL_SEARCH_PATH)
    if not candidate:
        raise ValueError("Ed25519 prompt manifest verifier is unavailable")
    try:
        resolved = Path(candidate).resolve(strict=True)
        info = resolved.stat()
    except OSError:
        raise ValueError("Ed25519 prompt manifest verifier is unavailable") from None
    if (
        resolved.is_symlink()
        or not stat.S_ISREG(info.st_mode)
        or not (info.st_mode & stat.S_IXUSR)
        or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or info.st_uid not in {0, os.getuid()}
    ):
        raise ValueError("Ed25519 prompt manifest verifier executable is unsafe")
    return str(resolved)


def _verify_signed_manifest(source: Mapping[str, str]) -> dict[str, str | None]:
    manifest_path = source.get("NAKATA_TB_PROMPT_MANIFEST_FILE")
    public_key_path = source.get("NAKATA_TB_PROMPT_PUBLIC_KEY_FILE")
    expected_key_digest = source.get("NAKATA_TB_PROMPT_PUBLIC_KEY_SHA256")
    # Strictly parse the security switch before any fixture fallback. A typo
    # such as "true" previously acted as unset and could downgrade a
    # requested signed provision to untrusted local smoke mode.
    signed_requirement = source.get("NAKATA_TB_REQUIRE_SIGNED_PROMPTS")
    if signed_requirement not in (None, "0", "1"):
        raise ValueError("private Harbor signed prompt requirement must be 0 or 1")
    require_signed = signed_requirement == "1"
    any_signed_input = any((manifest_path, public_key_path, expected_key_digest))

    if not require_signed and not any_signed_input:
        # Ambiguous CI values must NEVER be interpreted as local development.
        # Only an absent/explicitly false CI signal may permit the separate
        # double-opt-in developer fixture; all other values fail closed.
        ci = source.get("CI", "").strip().lower() not in {"", "0", "false"}
        local_fixture = (
            source.get("NAKATA_TB_ALLOW_UNTRUSTED_PROMPT_FIXTURE") == "1"
            and source.get("NAKATA_TB_LOCAL_SMOKE") == "1"
            and not ci
        )
        if local_fixture:
            return {
                "trust_level": "developer_fixture",
                "bundle_id": None,
                "manifest_digest": None,
                "public_key_digest": None,
                "protocol_digest": FROZEN_PROTOCOL_SHA256,
            }
        raise ValueError("trusted private Harbor prompt manifest is required")

    if not manifest_path or not public_key_path or not expected_key_digest:
        raise ValueError("trusted private Harbor prompt manifest and pinned public key are required")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_key_digest):
        raise ValueError("trusted private Harbor prompt public-key pin is invalid")

    manifest_bytes = _read_private_file(manifest_path, 8192)
    public_key_bytes = _read_private_file(public_key_path, 4096)
    public_key_digest = hashlib.sha256(public_key_bytes).hexdigest()
    if public_key_digest != expected_key_digest.lower():
        raise ValueError("trusted private Harbor prompt public-key pin mismatch")
    if (not public_key_bytes.startswith(b"-----BEGIN PUBLIC KEY-----")
            or b"PRIVATE KEY" in public_key_bytes):
        raise ValueError("trusted private Harbor prompt public key format refused")

    try:
        manifest = json.loads(manifest_bytes.decode("utf8"), object_pairs_hook=_unique_object)
    except (ValueError, UnicodeError):
        raise ValueError("private Harbor prompt manifest JSON invalid") from None
    expected_fields = {
        "format", "audience", "bundle_id", "protocol_sha256",
        "eval_prompt_sha256", "compaction_prompts_sha256",
        "tool_schema_sha256", "signature_ed25519",
    }
    if not isinstance(manifest, dict) or set(manifest) != expected_fields:
        raise ValueError("private Harbor prompt manifest field set invalid")
    bundle_id = manifest.get("bundle_id")
    if not isinstance(bundle_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", bundle_id):
        raise ValueError("private Harbor prompt manifest bundle id invalid")
    if (
        manifest.get("format") != PROMPT_MANIFEST_FORMAT
        or manifest.get("audience") != PROMPT_MANIFEST_AUDIENCE
        or manifest.get("protocol_sha256") != FROZEN_PROTOCOL_SHA256
        or manifest.get("eval_prompt_sha256") != EVAL_TEMPLATE_SHA256
        or manifest.get("compaction_prompts_sha256") != COMPACTION_PACKAGE_SHA256
        or manifest.get("tool_schema_sha256") != TOOL_SCHEMA_SHA256
    ):
        raise ValueError("private Harbor prompt manifest commitment mismatch")

    signature_text = manifest.get("signature_ed25519")
    if not isinstance(signature_text, str):
        raise ValueError("private Harbor prompt manifest signature invalid")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except (ValueError, TypeError):
        raise ValueError("private Harbor prompt manifest signature invalid") from None
    if len(signature) != 64:
        raise ValueError("private Harbor prompt manifest signature length invalid")

    openssl = _resolve_openssl_binary()
    try:
        with tempfile.TemporaryDirectory(prefix="nakata-prompt-signature-") as folder:
            root = Path(folder)
            key_file = root / "public.pem"
            payload_file = root / "manifest.payload"
            signature_file = root / "manifest.signature"
            key_file.write_bytes(public_key_bytes)
            payload_file.write_bytes(_manifest_signature_payload(bundle_id))
            signature_file.write_bytes(signature)
            key_file.chmod(0o600)
            payload_file.chmod(0o600)
            signature_file.chmod(0o600)
            result = subprocess.run(  # noqa: S603 - fixed argv, no shell; all files are private temp copies
                [
                    openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(key_file),
                    "-rawin", "-in", str(payload_file), "-sigfile", str(signature_file),
                    "-config", os.devnull, "-provider", "default", "-propquery", "provider=default",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
                cwd=os.path.sep,
                env=_openssl_verification_env(),
            )
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Ed25519 prompt manifest verification failed closed") from None
    if result.returncode != 0:
        raise ValueError("private Harbor prompt manifest signature verification failed")

    return {
        "trust_level": "trusted_signed_manifest",
        "bundle_id": bundle_id,
        "manifest_digest": hashlib.sha256(manifest_bytes).hexdigest(),
        "public_key_digest": public_key_digest,
        "protocol_digest": FROZEN_PROTOCOL_SHA256,
    }


def verified_private_prompts(env: Mapping[str, str] | None = None) -> VerifiedPrivatePrompts:
    """Validate signed trust metadata and BOTH prompt sources before upload."""
    source = os.environ if env is None else env
    trust = _verify_signed_manifest(source)
    eval_bytes = _read_private_file(source.get("NAKATA_TB_EVAL_PROMPT_FILE"), 8192)
    if hashlib.sha256(eval_bytes).hexdigest() != EVAL_TEMPLATE_SHA256:
        raise ValueError("private Harbor eval prompt fingerprint mismatch")
    try:
        template = eval_bytes.decode("utf8")
    except UnicodeError:
        raise ValueError("private Harbor eval prompt UTF-8 invalid") from None
    if template.count("{{CWD}}") != 1:
        raise ValueError("private Harbor eval prompt template placeholder mismatch")

    raw_compaction = _read_private_file(source.get("NAKATA_TB_COMPACTION_PROMPTS_FILE"), 16384)
    try:
        payload = json.loads(raw_compaction.decode("utf8"), object_pairs_hook=_unique_object)
    except (ValueError, UnicodeError):
        raise ValueError("private Harbor compaction prompt JSON invalid") from None
    if (not isinstance(payload, dict) or set(payload) != set(FIELDS)
            or any(not isinstance(payload[key], str) or not payload[key] for key in FIELDS)):
        raise ValueError("private Harbor compaction prompt field set invalid")
    canonical = json.dumps({key: payload[key] for key in FIELDS},
                           ensure_ascii=False, separators=(",", ":")).encode("utf8")
    if hashlib.sha256(canonical).hexdigest() != COMPACTION_PACKAGE_SHA256:
        raise ValueError("private Harbor compaction prompt fingerprint mismatch")
    return VerifiedPrivatePrompts(
        eval_bytes,
        canonical,
        trust_level=str(trust["trust_level"]),
        bundle_id=trust["bundle_id"],
        manifest_digest=trust["manifest_digest"],
        public_key_digest=trust["public_key_digest"],
        protocol_digest=str(trust["protocol_digest"]),
    )
