#!/usr/bin/env python3
"""Independent integer fixture for the installed native CPU engine.

This does not execute a worker, authorize a lease, or qualify isolation.
"""
import hashlib
import json

MASK = (1 << 64) - 1


def rotate(value, count):
    return ((value << count) | (value >> (64 - count))) & MASK if count else value


def matrix_result(seed=0x12345678, dimension=16, iterations=7):
    state = seed or 0x9E3779B97F4A7C15

    def next_word():
        nonlocal state
        state ^= state >> 12
        state ^= (state << 25) & MASK
        state ^= state >> 27
        state &= MASK
        return state * 0x2545F4914F6CDD1D & MASK

    a, b = [], []
    for _ in range(dimension * dimension):
        a.append(next_word() % 97)
        b.append(next_word() % 89)
    for iteration in range(iterations):
        output = [
            sum(a[row * dimension + k] * b[k * dimension + col] for k in range(dimension)) & MASK
            for row in range(dimension)
            for col in range(dimension)
        ]
        checksum, xor_sum = sum(output) & MASK, 0
        for index, value in enumerate(output):
            xor_sum ^= rotate(value, index % 64)
        state ^= (checksum + rotate(xor_sum, 17) + iteration) & MASK
        state &= MASK
        a[iteration % len(a)] ^= state
        position = (iteration * 17) % len(b)
        b[position] = (b[position] + checksum) & MASK
    return b"".join(word.to_bytes(8, "big") for word in (checksum, xor_sum, state, iterations))


if __name__ == "__main__":
    result = matrix_result()
    assert result.hex() == "39bf3f3437708420a357d09f407347f7840a0320114973790000000000000007"
    digest = hashlib.sha256(result).hexdigest()
    assert digest == "170d6f7b5fb02d8b2e38ad7cf02591b39b73f054b399198e3e07fa946f8807bf"
    print(json.dumps({"status": "PASS", "scope": "independent_arithmetic_fixture", "output_hex": result.hex(), "sha256": digest}))
