"""TEST ONLY. HMAC substitutes signatures for control-flow tests, never PQ proof.

AES-GCM and AES key wrap exercise real authenticated-encryption behavior through
cryptography's nonqualified test installation. This module is outside the package.
"""
import hashlib
import hmac
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding, aes_key_unwrap_with_padding


class FixtureBackend:
    def __init__(self):
        self.keys = {"receipt": b"r" * 32, "release-a": b"a" * 1312, "release-b": b"b" * 1312}
        self.keks = {"storage": b"s" * 32}

    def random(self, length):
        return os.urandom(length)

    def digest(self, data):
        return hashlib.sha384(data).digest()

    def sign(self, key_ref, algorithm, message, context=b""):
        return hmac.new(self.keys[key_ref], algorithm.encode() + context + message, hashlib.sha384).digest()

    def verify(self, algorithm, public_key, message, signature, context=b""):
        return hmac.compare_digest(hmac.new(public_key, algorithm.encode() + context + message, hashlib.sha384).digest(), signature)

    def seal(self, key, plaintext, aad):
        nonce = os.urandom(12)
        encrypted = AESGCM(key).encrypt(nonce, plaintext, aad)
        return nonce, encrypted[:-16], encrypted[-16:]

    def open(self, key, nonce, ciphertext, tag, aad):
        return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)

    def wrap_key(self, kek_ref, key):
        return aes_key_wrap_with_padding(self.keks[kek_ref], key)

    def unwrap_key(self, kek_ref, wrapped):
        return aes_key_unwrap_with_padding(self.keks[kek_ref], wrapped)

    def service_evidence(self):
        return {"approved": False, "profile_id": "TEST_ONLY", "deployment_qualified": False}
