"""Python SDK; all financially consequential requests pass the same IPC policy."""
from __future__ import annotations

import os
import socket
import stat
import uuid
import threading
import selectors
import subprocess
import time
from pathlib import Path

from .ipc import IPCError, MAX_FRAME, METHODS, peer_uid, receive, send
from .backend import NativeBackend
from . import canonical
from .identity import SESSION_DOMAIN, bind_session, encode64


class Client:
    def __init__(self, socket_path: str, *, server_uid: int, timeout: float = 30):
        self.path = Path(socket_path)
        if not self.path.is_absolute() or ".." in self.path.parts or type(server_uid) is not int or server_uid < 0:
            raise IPCError("INVALID_CLIENT_CONFIGURATION")
        if not 0 < timeout <= 120:
            raise IPCError("CLIENT_TIMEOUT")
        self.server_uid, self.timeout = server_uid, timeout

    def call(self, method: str, params: dict) -> dict:
        st = self.path.lstat()
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != self.server_uid or st.st_mode & 0o007:
            raise IPCError("UNTRUSTED_SERVER_SOCKET")
        request_id = uuid.uuid4().hex
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout)
            connection.connect(str(self.path))
            if peer_uid(connection) != self.server_uid:
                raise IPCError("SERVER_UID_MISMATCH")
            send(connection, {"version": 1, "request_id": request_id, "method": method, "params": params})
            result = receive(connection)
        if type(result.get("version")) is not int or result.get("version") != 1 or result.get("request_id") != request_id or result.get("ok") is not True:
            raise IPCError("SERVICE_REJECTED_REQUEST")
        return result["result"]

    def health(self):
        return self.call("health", {})

    def authorize(self, signed_authorization: dict):
        return self.call("authorize", {"authorization": signed_authorization})

    def prepare(self, request: dict):
        return self.call("prepare", request)

    def approve(self, signed_approval: dict):
        return self.call("approve", {"approval": signed_approval})

    def sign(self, operation_id: str):
        return self.call("sign", {"operation_id": operation_id})

    def status(self, operation_id: str):
        return self.call("status", {"operation_id": operation_id})

    def cancel(self, operation_id: str):
        return self.call("cancel", {"operation_id": operation_id})


class RemoteClient(Client):
    """Same typed API over the native pure-PQ, mutually authenticated gateway.

    Its immutable manifest pins one expected remote organization, node, endpoint
    and profile. The gateway process UID determines the policy actor remotely.
    """
    def __init__(self, executable: str, manifest: str, *, timeout: float = 60):
        self.executable = NativeBackend._trusted_file(executable, executable=True)
        self.manifest = NativeBackend._trusted_file(manifest)
        if not 0 < timeout <= 120:
            raise IPCError("REMOTE_TIMEOUT")
        self.timeout = timeout
        with open(self.manifest, "rb") as stream:
            config = canonical.loads(stream.read(1024 * 1024 + 1), max_bytes=1024 * 1024)
        if config.get("mode") != "APPROVED" or config.get("gateway", {}).get("profile") not in {"BTX-PQ1-FIPS-V1", "BTX-PQ1-HIGH-V1"}:
            raise IPCError("REMOTE_APPROVED_PROFILE_REQUIRED")

    def call(self, method: str, params: dict) -> dict:
        if method not in METHODS or type(params) is not dict:
            raise IPCError("REMOTE_METHOD_NOT_ALLOWED")
        request_id = uuid.uuid4().hex
        request = canonical.dumps({"version": 1, "request_id": request_id, "method": method, "params": params}, max_bytes=MAX_FRAME)
        process = subprocess.Popen([self.executable, "client", "--manifest", self.manifest],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, close_fds=True)
        assert process.stdin and process.stdout and process.stderr
        selector = selectors.DefaultSelector()
        output, errors = bytearray(), bytearray()
        offset, deadline = 0, time.monotonic() + self.timeout
        for stream, event in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ),
                              (process.stderr, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event)
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise IPCError("REMOTE_REQUEST_TIMEOUT")
                for event, mask in selector.select(min(remaining, 0.2)):
                    stream = event.fileobj
                    if mask & selectors.EVENT_WRITE:
                        try:
                            offset += os.write(stream.fileno(), request[offset:offset + 65536])
                        except BrokenPipeError as exc:
                            raise IPCError("REMOTE_REQUEST_REJECTED") from exc
                        if offset == len(request):
                            selector.unregister(stream)
                            stream.close()
                    else:
                        chunk = os.read(stream.fileno(), 65536)
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                        else:
                            target = output if stream is process.stdout else errors
                            target.extend(chunk)
                            if len(target) > (MAX_FRAME + 1 if stream is process.stdout else 4096):
                                raise IPCError("REMOTE_REPLY_LIMIT")
            try:
                returncode = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise IPCError("REMOTE_REQUEST_TIMEOUT") from exc
            if returncode != 0:
                raise IPCError("REMOTE_GATEWAY_REJECTED_REQUEST")
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            selector.close()
            for stream in (process.stdin, process.stdout, process.stderr):
                if not stream.closed:
                    stream.close()
        response = canonical.loads(bytes(output).strip(), max_bytes=MAX_FRAME)
        if (type(response) is not dict or type(response.get("version")) is not int or response.get("version") != 1
                or response.get("request_id") != request_id or response.get("ok") is not True):
            raise IPCError("REMOTE_POLICY_REJECTED_REQUEST")
        return response["result"]


class PrivateSession:
    """Admit a native TLS connection before allowing application bytes.

    ``channel`` is supplied by the native CryptoCore transport. It exposes
    negotiated()->dict, exporter(label,context,length)->bytes,
    peer_spki_sha384()->str, write_frame(bytes), read_frame(maximum)->bytes,
    close(). No Python ssl or conventional HTTPS fallback is used.
    """
    EXPORTER_LABEL = "EXPORTER-BTX-CryptoCore-Session-v1"

    def __init__(self, channel, trust, *, profile_id: str, expected_organization: str,
                 expected_endpoint: str, application: str, remote_role: str,
                 local_key_id: str, local_key_ref: str, local_endpoint: str, local_role: str):
        self.channel, self.trust = channel, trust
        self.lock = threading.Lock()
        self.identity = None
        self.closed = False
        try:
            if profile_id not in {"BTX-PQ1-FIPS-V1", "BTX-PQ1-HIGH-V1"}:
                raise IPCError("PRIVATE_SESSION_PROFILE_REQUIRED")
            parameters = channel.negotiated()
            high = profile_id == "BTX-PQ1-HIGH-V1"
            expected = {"tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                        "group": "MLKEM1024" if high else "MLKEM768",
                        "signature": "ML-DSA-87" if high else "ML-DSA-44", "resumed": False,
                        "early_data": False, "tickets_enabled": False, "profile_id": profile_id}
            if any(type(parameters.get(k)) is not type(v) or parameters.get(k) != v for k, v in expected.items()):
                raise IPCError("NEGOTIATED_PROFILE_MISMATCH")
            if parameters.get("approved") is not True:
                raise IPCError("UNAPPROVED_NATIVE_CHANNEL")
            exporter = channel.exporter(self.EXPORTER_LABEL, profile_id.encode("ascii"), 48)
            credential = trust.resolve(local_key_id, purpose="NETWORK", role=local_role)
            if application not in credential.body["applications"] or local_endpoint not in credential.body["endpoints"]:
                raise IPCError("LOCAL_SESSION_SCOPE")
            if credential.algorithm != expected["signature"]:
                raise IPCError("LOCAL_IDENTITY_PROFILE_STRENGTH")
            body = {"version": 1, "organization_id": credential.body["organization_id"],
                    "node_id": credential.body["subject_id"], "key_id": local_key_id,
                    "credential_epoch": credential.body["credential_epoch"], "application": application,
                    "endpoint": local_endpoint, "role": local_role, "profile_id": profile_id,
                    "exporter_sha384": trust.backend.digest(exporter).hex(),
                    "expires_at_ms": min(trust.clock() + 60_000, credential.body["expires_at_ms"])}
            message = SESSION_DOMAIN + canonical.dumps(body)
            signature = trust.backend.sign(local_key_ref, credential.algorithm, message)
            if not trust.backend.verify(credential.algorithm, credential.public_key, message, signature):
                raise IPCError("LOCAL_NETWORK_SIGNATURE_INVALID")
            envelope = {"body": body, "signer_key_id": local_key_id, "algorithm": credential.algorithm,
                        "signature_b64": encode64(signature)}
            channel.write_frame(canonical.dumps(envelope, max_bytes=131072))
            remote = canonical.loads(channel.read_frame(131072), max_bytes=131072)
            self.identity = bind_session(trust, remote, exporter=exporter, peer_spki_sha384=channel.peer_spki_sha384(),
                                         organization_id=expected_organization, endpoint=expected_endpoint,
                                         application=application, role=remote_role, profile_id=profile_id)
        except BaseException:
            self.closed = True
            channel.close()
            raise

    def _current(self):
        if self.closed or self.identity is None or self.trust.clock() >= self.identity.expires_at_ms:
            raise IPCError("SESSION_NOT_CURRENT")
        self.trust.resolve(self.identity.key_id, purpose="NETWORK", role=self.identity.role,
                           organization_id=self.identity.organization_id, expected_epoch=self.identity.credential_epoch)

    def send(self, payload: bytes):
        if type(payload) is not bytes or not len(payload) <= 8 * 1024 * 1024:
            raise IPCError("APPLICATION_FRAME_LIMIT")
        with self.lock:
            self._current()
            self.channel.write_frame(payload)

    def receive(self, maximum: int = 8 * 1024 * 1024) -> bytes:
        if type(maximum) is not int or not 1 <= maximum <= 8 * 1024 * 1024:
            raise IPCError("APPLICATION_FRAME_LIMIT")
        with self.lock:
            self._current()
            payload = self.channel.read_frame(maximum)
            if type(payload) is not bytes or len(payload) > maximum:
                self.close()
                raise IPCError("APPLICATION_FRAME_LIMIT")
            self._current()
            return payload

    def close(self):
        self.closed = True
        self.channel.close()
