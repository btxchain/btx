"""Typed native CryptoCore bridge. No Python production cryptography fallback."""
from __future__ import annotations

import os
import selectors
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Protocol, runtime_checkable

from . import canonical


class CryptoError(RuntimeError):
    pass


@runtime_checkable
class CryptoBackend(Protocol):
    def random(self, length: int) -> bytes: ...
    def digest(self, data: bytes) -> bytes: ...
    def sign(self, key_ref: str, algorithm: str, message: bytes, context: bytes = b"") -> bytes: ...
    def verify(self, algorithm: str, public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool: ...
    def seal(self, key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]: ...
    def open(self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes: ...
    def wrap_key(self, kek_ref: str, key: bytes) -> bytes: ...
    def unwrap_key(self, kek_ref: str, wrapped: bytes) -> bytes: ...
    def service_evidence(self) -> dict[str, Any]: ...


def content_digest(backend: CryptoBackend, chunks: Iterable[bytes]) -> tuple[str, int]:
    """Bounded SHA-384 hash chain, explicitly named BTXCC-CONTENT-1.

    Callers provide canonical 1 MiB chunks, except the final short chunk. The
    result is not a flat SHA-384 file hash. Each constituent hash uses backend.
    """
    state = backend.digest(b"BTXCC-CONTENT-1\x00")
    count, total, short = 0, 0, False
    for chunk in chunks:
        if type(chunk) is not bytes or not chunk or len(chunk) > 1 << 20 or short:
            raise CryptoError("invalid content digest chunking")
        short = len(chunk) < 1 << 20
        state = backend.digest(b"\x01" + state + count.to_bytes(8, "big") +
                               len(chunk).to_bytes(4, "big") + chunk)
        total += len(chunk)
        count += 1
    return backend.digest(b"\x02" + state + count.to_bytes(8, "big") + total.to_bytes(8, "big")).hex(), total


class NativeBackend:
    """Starts a pinned local executable with one bounded JSON request.

    argv carries only executable and manifest paths. Keys, passwords and payloads
    travel over inherited anonymous pipes. Approved mode rejects any response
    lacking an approved operation indicator and matching provider identity.
    """
    def __init__(self, executable: str, manifest: str, *, require_approved: bool = True,
                 profile_id: str = "BTX-APPROVED-1", timeout: float = 30.0,
                 maximum_output: int = canonical.MAX_BYTES):
        if type(require_approved) is not bool:
            raise CryptoError("approved mode must be an explicit boolean")
        self.executable = self._trusted_file(executable, executable=True, require_root=require_approved)
        self.manifest = self._trusted_file(manifest, require_root=require_approved)
        self.require_approved = require_approved
        self.profile_id = canonical.identifier(profile_id)
        if not 0 < timeout <= 300 or not 1024 <= maximum_output <= canonical.MAX_BYTES:
            raise CryptoError("invalid bridge bounds")
        self.timeout = timeout
        self.maximum_output = maximum_output
        self._local = threading.local()
        self._evidence: dict[str, Any] = {}
        self._signer_evidence: dict[str, Any] | None = None
        # Reject an accidentally selected public/test manifest before the first
        # key mutation or private operation. Every response is checked again.
        if self.require_approved:
            self._call("status")

    @property
    def _evidence(self) -> dict[str, Any]:
        return getattr(self._local, "operation_evidence", {})

    @_evidence.setter
    def _evidence(self, value: dict[str, Any]) -> None:
        self._local.operation_evidence = value

    @property
    def _signer_evidence(self) -> dict[str, Any] | None:
        return getattr(self._local, "signer_evidence", None)

    @_signer_evidence.setter
    def _signer_evidence(self, value: dict[str, Any] | None) -> None:
        self._local.signer_evidence = value

    @staticmethod
    def _trusted_file(value: str, *, executable: bool = False, require_root: bool = False) -> str:
        p = Path(value)
        if not p.is_absolute() or ".." in p.parts:
            raise CryptoError("absolute trusted path required")
        for part in [p, *p.parents]:
            s = part.lstat()
            allowed_owners = {0} if require_root else {0, os.geteuid()}
            if stat.S_ISLNK(s.st_mode) or s.st_mode & 0o022 or s.st_uid not in allowed_owners:
                raise CryptoError("unsafe trusted path permissions")
        s = p.stat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or (executable and not s.st_mode & 0o111):
            raise CryptoError("trusted file type")
        return str(p)

    def _call(self, operation: str, **arguments: Any) -> dict[str, Any]:
        # The service user cannot replace its bridge and forge approval JSON.
        # Recheck paths on every process launch; the release launcher and native
        # boundary additionally verify accepted content and mapped library hashes.
        self._trusted_file(self.executable, executable=True, require_root=self.require_approved)
        self._trusted_file(self.manifest, require_root=self.require_approved)
        request = canonical.dumps({"version": 1, "op": operation, "args": arguments})
        env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
        process = subprocess.Popen([self.executable, "rpc", "--manifest", self.manifest],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env, close_fds=True)
        assert process.stdin and process.stdout and process.stderr
        output, errors = bytearray(), bytearray()
        selector = selectors.DefaultSelector()
        for stream, event in [(process.stdin, selectors.EVENT_WRITE),
                              (process.stdout, selectors.EVENT_READ),
                              (process.stderr, selectors.EVENT_READ)]:
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event)
        offset, deadline = 0, time.monotonic() + self.timeout
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CryptoError("native operation timeout")
                events = selector.select(min(remaining, 0.2))
                for key, event in events:
                    stream = key.fileobj
                    if event & selectors.EVENT_WRITE:
                        try:
                            offset += os.write(stream.fileno(), request[offset:offset + 65536])
                        except BrokenPipeError as exc:
                            raise CryptoError("native request rejected") from exc
                        if offset == len(request):
                            selector.unregister(stream)
                            stream.close()
                    else:
                        data = os.read(stream.fileno(), 65536)
                        if not data:
                            selector.unregister(stream)
                            stream.close()
                            continue
                        target = output if stream is process.stdout else errors
                        target.extend(data)
                        limit = self.maximum_output if stream is process.stdout else 4096
                        if len(target) > limit:
                            raise CryptoError("native output limit")
            try:
                result_code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise CryptoError("native operation timeout") from exc
            if result_code != 0:
                raise CryptoError("native cryptographic service failed")
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            selector.close()
            for stream in [process.stdin, process.stdout, process.stderr]:
                if not stream.closed:
                    stream.close()
        response = canonical.loads(bytes(output), max_bytes=self.maximum_output)
        canonical.exact_keys(response, {"version", "ok", "result", "evidence"})
        if response["version"] != 1 or response["ok"] is not True or type(response["result"]) is not dict:
            raise CryptoError("native protocol or operation error")
        evidence = response["evidence"]
        if type(evidence) is not dict:
            raise CryptoError("missing service evidence")
        if self.require_approved and not (
            evidence.get("approved") is True and evidence.get("profile_id") == self.profile_id
            and evidence.get("provider_name") == "OpenSSL FIPS Provider"
            and evidence.get("provider_version") == "3.5.9"
            and str(evidence.get("certificate")) == "5586"
            and evidence.get("self_test_passed") is True
            and evidence.get("deployment_qualified") is True
            and type(evidence.get("build_binding")) is dict
            and type(evidence.get("release_counter")) is int and evidence["release_counter"] > 0
            and type(evidence.get("release_manifest_sha384")) is str
            and len(evidence["release_manifest_sha384"]) == 96
            and type(evidence.get("provider_policy_sha384")) is str
            and len(evidence["provider_policy_sha384"]) == 96
            and type(evidence.get("qualified_services")) is list
            and (operation == "status" or any(s.get("operation") == operation for s in evidence["qualified_services"] if type(s) is dict))
        ):
            raise CryptoError("unapproved or unqualified native operation")
        self._evidence = dict(evidence)
        return response["result"]

    def service_evidence(self) -> dict[str, Any]:
        self._call("status")
        return dict(self._evidence)

    def file_digest(self, path: str) -> dict[str, Any]:
        """Hash an administrator-staged file through the selected native provider."""
        return self._call("file_digest", path=path)

    def build_identity(self) -> dict[str, Any]:
        return self._call("build_identity")

    def create_key(self, key_ref: str, algorithm: str, *, purpose: str,
                   allowed_contexts: list[bytes]) -> dict[str, Any]:
        if not allowed_contexts or len(allowed_contexts) > 16 or any(len(c) > 255 for c in allowed_contexts):
            raise CryptoError("key context policy")
        return self._call("key_create", key_ref=key_ref, algorithm=algorithm,
                          purpose=purpose, allowed_contexts_b64=[canonical.b64(c) for c in allowed_contexts])

    def import_key(self, key_ref: str, algorithm: str, private_key: bytes, *,
                   encoding: str, purpose: str, allowed_contexts: list[bytes], origin_ref: str) -> dict[str, Any]:
        if encoding not in {"DER", "NATIVE_RAW"} or not 1 <= len(private_key) <= 32768 or not 1 <= len(allowed_contexts) <= 16 or any(len(c) > 255 for c in allowed_contexts):
            raise CryptoError("key import format or context bounds")
        return self._call("key_import", key_ref=key_ref, algorithm=algorithm,
                          private_key_b64=canonical.b64(private_key), encoding=encoding,
                          purpose=purpose, allowed_contexts_b64=[canonical.b64(c) for c in allowed_contexts],
                          origin_ref=origin_ref)

    def destroy_key(self, key_ref: str, *, reason: str) -> dict[str, Any]:
        return self._call("key_destroy", key_ref=key_ref, reason=reason)

    def derive_storage_key(self, password: bytes, salt: bytes, iterations: int) -> bytes:
        """PBKDF2 is scoped to storage; it does not redefine native wallet seeds."""
        if not 14 <= len(password) <= 1024 or not 16 <= len(salt) <= 64 or type(iterations) is not int or not 210_000 <= iterations <= 10_000_000:
            raise CryptoError("storage password derivation policy")
        result = canonical.unb64(self._call("pbkdf2", password_b64=canonical.b64(password),
                                           salt_b64=canonical.b64(salt), iterations=iterations)["key_b64"], maximum=32)
        if len(result) != 32:
            raise CryptoError("derived storage key length")
        return result

    def random(self, length: int) -> bytes:
        if type(length) is not int or not 1 <= length <= 1 << 20:
            raise CryptoError("random length")
        out = canonical.unb64(self._call("random", length=length)["data_b64"])
        if len(out) != length:
            raise CryptoError("random output length")
        return out

    def digest(self, data: bytes) -> bytes:
        out = canonical.unb64(self._call("digest", algorithm="SHA384", data_b64=canonical.b64(data))["digest_b64"])
        if len(out) != 48:
            raise CryptoError("digest length")
        return out

    def sign(self, key_ref: str, algorithm: str, message: bytes, context: bytes = b"") -> bytes:
        self._signer_evidence = None
        result = self._call("sign", key_ref=key_ref, algorithm=algorithm,
                            message_b64=canonical.b64(message), context_b64=canonical.b64(context))
        signer_evidence = result.get("signer_evidence")
        if signer_evidence is not None:
            canonical.exact_keys(signer_evidence, {"kind", "qualification_id", "qualification_sha384", "certificate", "provider_name", "provider_version", "public_key_sha384", "revocation_epoch", "approved_service_reference"})
            if signer_evidence["kind"] != "HSM":
                raise CryptoError("unknown signer evidence kind")
            canonical.digest_hex(signer_evidence["qualification_sha384"])
            canonical.digest_hex(signer_evidence["public_key_sha384"])
            self._signer_evidence = dict(signer_evidence)
        else:
            self._signer_evidence = {"kind": "SOFTWARE", "provider_evidence": dict(self._evidence)}
        return canonical.unb64(result["signature_b64"], maximum=65536)

    def signer_evidence(self) -> dict[str, Any]:
        """Evidence from the last successful sign; do not replace HSM identity."""
        if self._signer_evidence is None:
            raise CryptoError("no successful signing operation")
        return canonical.loads(canonical.dumps(self._signer_evidence))

    def verify(self, algorithm: str, public_key: bytes, message: bytes,
               signature: bytes, context: bytes = b"") -> bool:
        result = self._call("verify", algorithm=algorithm, public_key_b64=canonical.b64(public_key),
                            message_b64=canonical.b64(message), signature_b64=canonical.b64(signature),
                            context_b64=canonical.b64(context))
        if type(result.get("valid")) is not bool:
            raise CryptoError("invalid verification result")
        return result["valid"]

    def seal(self, key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes, bytes]:
        if len(key) != 32:
            raise CryptoError("AES key length")
        result = self._call("seal", key_b64=canonical.b64(key), plaintext_b64=canonical.b64(plaintext), aad_b64=canonical.b64(aad))
        nonce, ciphertext, tag = (canonical.unb64(result[field]) for field in ["nonce_b64", "ciphertext_b64", "tag_b64"])
        if len(nonce) != 12 or len(tag) != 16 or len(ciphertext) != len(plaintext):
            raise CryptoError("AEAD output shape")
        return nonce, ciphertext, tag

    def open(self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
        if len(key) != 32 or len(nonce) != 12 or len(tag) != 16:
            raise CryptoError("AEAD input shape")
        result = self._call("open", key_b64=canonical.b64(key), nonce_b64=canonical.b64(nonce),
                            ciphertext_b64=canonical.b64(ciphertext), tag_b64=canonical.b64(tag), aad_b64=canonical.b64(aad))
        plaintext = canonical.unb64(result["plaintext_b64"])
        if len(plaintext) != len(ciphertext):
            raise CryptoError("AEAD plaintext length")
        return plaintext

    def wrap_key(self, kek_ref: str, key: bytes) -> bytes:
        if len(key) != 32:
            raise CryptoError("data key length")
        return canonical.unb64(self._call("wrap_key", kek_ref=kek_ref, key_b64=canonical.b64(key))["wrapped_b64"], maximum=128)

    def unwrap_key(self, kek_ref: str, wrapped: bytes) -> bytes:
        result = canonical.unb64(self._call("unwrap_key", kek_ref=kek_ref, wrapped_b64=canonical.b64(wrapped))["key_b64"], maximum=32)
        if len(result) != 32:
            raise CryptoError("unwrapped key length")
        return result
