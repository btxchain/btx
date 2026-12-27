"""Typed, bounded local IPC with operating-system peer credentials."""
from __future__ import annotations

import concurrent.futures
import os
import socket
import stat
import struct
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import canonical
from .identity import decode64, exact_fields, identifier, integer

MAX_FRAME = 8 * 1024 * 1024
# Only an authenticated gateway UID may add native transport evidence to a
# maximum-size remote request. Public/local callers remain capped at MAX_FRAME.
MAX_TRANSPORT_EVIDENCE = 16 * 1024
METHODS = frozenset({"health", "authorize", "prepare", "approve", "sign", "status", "cancel"})


class IPCError(ValueError):
    pass


def _read_exact(connection: socket.socket, count: int) -> bytes:
    result = bytearray()
    while len(result) < count:
        chunk = connection.recv(min(65536, count - len(result)))
        if not chunk:
            raise IPCError("TRUNCATED_FRAME")
        result.extend(chunk)
    return bytes(result)


def receive(connection: socket.socket, *, maximum: int = MAX_FRAME) -> dict:
    length, = struct.unpack("!I", _read_exact(connection, 4))
    if maximum not in {MAX_FRAME, MAX_FRAME + MAX_TRANSPORT_EVIDENCE} or not 1 <= length <= maximum:
        raise IPCError("FRAME_LIMIT")
    value = canonical.loads(_read_exact(connection, length), max_bytes=maximum)
    if not isinstance(value, dict):
        raise IPCError("FRAME_OBJECT_REQUIRED")
    return value


def send(connection: socket.socket, value: dict):
    encoded = canonical.dumps(value, max_bytes=MAX_FRAME)
    connection.sendall(struct.pack("!I", len(encoded)) + encoded)


def peer_uid(connection: socket.socket) -> int:
    if hasattr(socket, "SO_PEERCRED"):
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", credentials)
        return uid
    if hasattr(connection, "getpeereid"):
        uid, _ = connection.getpeereid()
        return uid
    raise IPCError("PEER_CREDENTIALS_UNSUPPORTED")


@dataclass(frozen=True)
class PeerBinding:
    actor_id: str
    methods: frozenset[str]
    gateway: bool = False
    expected_transport: dict[str, str] | None = None

    def __post_init__(self):
        identifier(self.actor_id)
        if not self.methods <= METHODS:
            raise IPCError("UNKNOWN_METHOD_IN_ACL")
        if type(self.gateway) is not bool:
            raise IPCError("INVALID_GATEWAY_ACL")
        if self.gateway:
            exact_fields(self.expected_transport, {"organization", "node", "service", "application"}, {"endpoint"})
            for value in self.expected_transport.values():
                identifier(value)
        elif self.expected_transport is not None:
            raise IPCError("LOCAL_PEER_CANNOT_ASSERT_TRANSPORT")


class Dispatcher:
    def __init__(self, service: Any, bindings: dict[int, PeerBinding]):
        self.service, self.bindings = service, dict(bindings)
        if not self.bindings or any(type(uid) is not int or uid < 0 for uid in self.bindings):
            raise IPCError("EMPTY_OR_INVALID_PEER_ACL")

    def handle(self, request: dict, uid: int) -> dict:
        binding = self.bindings.get(uid)
        if binding is None:
            raise IPCError("PEER_OR_METHOD_UNAUTHORIZED")
        exact_fields(request, {"version", "request_id", "method", "params", *( ["transport"] if binding.gateway else [] )})
        request_id = identifier(request["request_id"])
        if type(request["version"]) is not int or request["version"] != 1 or not isinstance(request["params"], dict):
            raise IPCError("PROTOCOL_VERSION_OR_PARAMS")
        method = request["method"]
        if method not in binding.methods:
            raise IPCError("PEER_OR_METHOD_UNAUTHORIZED")
        if binding.gateway:
            transport = request["transport"]
            exact_fields(transport, {"source", "profile_id", "organization", "node", "service", "endpoint", "application",
                                     "spki_sha384", "credential_version", "revocation_epoch", "exporter_b64",
                                     "provider_approved", "tls_qualification_id"})
            if (transport["source"] != "NATIVE_PQ_TLS" or transport["profile_id"] != self.service.policy.route_policy.profile_id
                    or transport["provider_approved"] is not True):
                raise IPCError("GATEWAY_TRANSPORT_PROFILE")
            if any(transport[key] != value for key, value in binding.expected_transport.items()):
                raise IPCError("GATEWAY_TRANSPORT_IDENTITY")
            canonical.digest_hex(transport["spki_sha384"])
            integer(transport["credential_version"], 1)
            integer(transport["revocation_epoch"], 1)
            decode64(transport["exporter_b64"], exact=48)
            identifier(transport["tls_qualification_id"])
            self.service.policy.trust.verify_transport(transport)
        params = request["params"]
        actor = binding.actor_id
        if method == "health":
            exact_fields(params, set())
            result = {"version": 1, "provider_evidence": self.service.backend.service_evidence(),
                      "profile_id": self.service.policy.route_policy.profile_id, "broadcast_enabled": False}
        elif method == "authorize":
            exact_fields(params, {"authorization"})
            authorization = params["authorization"]
            body = authorization.get("body") if isinstance(authorization, dict) else None
            if not isinstance(body, dict) or body.get("actor_id") != actor:
                raise IPCError("AUTHORIZATION_CALLER_SCOPE")
            result = {"authorization_id": self.service.policy.install_authorization(authorization)}
        elif method == "prepare":
            result = self.service.prepare(params, actor_id=actor)
        elif method == "approve":
            exact_fields(params, {"approval"})
            result = self.service.policy.approve(params["approval"], actor_id=actor)
        else:
            exact_fields(params, {"operation_id"})
            operation_id = identifier(params["operation_id"])
            if method == "sign":
                result = self.service.sign(operation_id, actor_id=actor)
            elif method == "status":
                result = self.service.policy.status(operation_id, actor_id=actor)
            elif method == "cancel":
                result = self.service.policy.cancel(operation_id, actor_id=actor)
            else:
                raise IPCError("METHOD_NOT_ALLOWED")
        return {"version": 1, "request_id": request_id, "ok": True, "result": result}


class UnixServer:
    def __init__(self, path: str, dispatcher: Dispatcher, *, group: int | None = None,
                 timeout: float = 30, workers: int = 4):
        self.path = Path(path)
        if not self.path.is_absolute() or ".." in self.path.parts or len(str(self.path).encode()) > 100:
            raise IPCError("INVALID_UNIX_SOCKET_PATH")
        if not 0 < timeout <= 120 or type(workers) is not int or not 1 <= workers <= 32:
            raise IPCError("SERVER_BOUNDS")
        if group is not None and (type(group) is not int or not 0 <= group <= 2**32 - 1):
            raise IPCError("SOCKET_GROUP_RANGE")
        parent = self.path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise IPCError("UNSAFE_SOCKET_DIRECTORY")
        if group is None and st.st_mode & 0o077:
            raise IPCError("SOCKET_DIRECTORY_MUST_BE_PRIVATE")
        if group is not None and (st.st_gid != group or st.st_mode & 0o007):
            raise IPCError("SOCKET_DIRECTORY_GROUP")
        if any(p.is_symlink() for p in [parent, *parent.parents]):
            raise IPCError("SOCKET_SYMLINK_ANCESTOR")
        if self.path.exists() or self.path.is_symlink():
            old = self.path.lstat()
            if (not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid() or old.st_mode & 0o007
                    or (group is not None and old.st_gid != group)):
                raise IPCError("SOCKET_ALREADY_EXISTS")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(min(timeout, 1))
                try:
                    probe.connect(str(self.path))
                except ConnectionRefusedError:
                    current = self.path.lstat()
                    if (current.st_dev, current.st_ino, current.st_uid, current.st_mode) != (old.st_dev, old.st_ino, old.st_uid, old.st_mode):
                        raise IPCError("SOCKET_CHANGED_DURING_RECOVERY")
                    self.path.unlink()
                else:
                    raise IPCError("SOCKET_ALREADY_EXISTS")
        self.dispatcher, self.timeout = dispatcher, timeout
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="btxcc-ipc")
        self.slots = threading.BoundedSemaphore(workers)
        self.stop_event = threading.Event()
        self.listener = None
        bound = False
        try:
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.bind(str(self.path))
            bound = True
            if group is not None:
                os.chown(self.path, -1, group)
            os.chmod(self.path, 0o660 if group is not None else 0o600)
            self.inode = self.path.lstat().st_ino
            self.listener.listen(workers)
            self.listener.settimeout(0.2)
        except BaseException:
            if self.listener is not None:
                self.listener.close()
            self.pool.shutdown(wait=True, cancel_futures=True)
            if bound:
                try:
                    self.path.unlink()
                except FileNotFoundError:
                    pass
            raise

    def _connection(self, connection: socket.socket):
        request_id = "invalid"
        try:
            connection.settimeout(self.timeout)
            uid = peer_uid(connection)
            binding = self.dispatcher.bindings.get(uid)
            limit = MAX_FRAME + MAX_TRANSPORT_EVIDENCE if binding is not None and binding.gateway else MAX_FRAME
            request = receive(connection, maximum=limit)
            if isinstance(request.get("request_id"), str):
                request_id = identifier(request["request_id"])
            result = self.dispatcher.handle(request, uid)
            send(connection, result)
        except (ValueError, RuntimeError, KeyError, TypeError, OSError):
            # The wire contains no sensitive provider exception or stack trace.
            try:
                send(connection, {"version": 1, "request_id": request_id, "ok": False,
                                  "error": "REQUEST_REJECTED"})
            except (ValueError, OSError):
                pass
        finally:
            connection.close()
            self.slots.release()

    def serve(self):
        try:
            while not self.stop_event.is_set():
                try:
                    connection, _ = self.listener.accept()
                except socket.timeout:
                    continue
                if not self.slots.acquire(blocking=False):
                    connection.close()
                    continue
                self.pool.submit(self._connection, connection)
        finally:
            self.listener.close()
            self.pool.shutdown(wait=True, cancel_futures=False)
            try:
                if self.path.lstat().st_ino == self.inode:
                    self.path.unlink()
            except FileNotFoundError:
                pass

    def stop(self):
        self.stop_event.set()
