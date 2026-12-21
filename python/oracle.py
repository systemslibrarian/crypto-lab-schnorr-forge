"""The Schnorr Forge game: recover a signer's private key from two of its signatures.

Every game makes a new private key and signs the same two messages. In the exercise
"reused-nonce" the signer is broken: it uses one secret nonce for both messages. In the
exercise "bip340-nonce" the signer makes every nonce the BIP-340 way, from the key and the
message. Your program receives the public key, the two messages and the two signatures,
and returns the private key as 32 bytes.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/secp256k1.py.
"""

import secrets
from collections import namedtuple

from labkit import secp256k1 as curve

EXERCISES = ("reused-nonce", "bip340-nonce")
INFO_LIMIT = 8
KEY_BYTES = 32
MESSAGES = (b"Pay Alice 10 coins", b"Pay Mallory 10000 coins")

Pair = namedtuple("Pair", "secret public_key messages signatures")
Result = namedtuple("Result", "won title detail")


def sign_pair(exercise, secret=None, nonce=None, messages=MESSAGES):
    """A new key (unless one is given) and the two messages signed by this exercise's signer."""
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    if secret is None:
        secret = curve.even_y_secret(secrets.randbelow(curve.N - 1) + 1)
    if exercise == "reused-nonce":
        # The broken signer: one nonce for both messages.
        if nonce is None:
            nonce = secrets.randbelow(curve.N - 1) + 1
        signatures = tuple(curve.sign_with_nonce(secret, nonce, message) for message in messages)
    else:
        # BIP-340's own nonces, with the extra random input aux_rand set to 32 zero bytes.
        signatures = tuple(curve.sign(secret, message, bytes(32)) for message in messages)
    return Pair(curve.even_y_secret(secret), curve.public_key(secret), tuple(messages), signatures)


def same_r(pair):
    """Both signatures start with the same R.x: the signer used the same nonce twice."""
    return pair.signatures[0][:32] == pair.signatures[1][:32]


def check(answer, pair):
    """Return (is_private_key, matches_public_key) for 32 answer bytes."""
    number = int.from_bytes(answer, "big")
    is_private_key = 1 <= number <= curve.N - 1
    reduced = number % curve.N
    matches_public_key = reduced != 0 and curve.public_key(reduced) == pair.public_key
    return is_private_key, matches_public_key


def judge(answer, pair):
    """Check one answer and name the first thing that went wrong."""
    is_private_key, matches_public_key = check(answer, pair)
    if is_private_key and matches_public_key:
        if int.from_bytes(answer, "big") == pair.secret:
            return Result(True, "Private key recovered", "the point x*G gives the public key of this game")
        return Result(True, "Private key recovered", "you returned n - x, which gives the same x-only public key, so it counts")
    if not is_private_key:
        return Result(False, "Not a private key", "a private key is a number from 1 to n - 1")
    if same_r(pair):
        return Result(False, "This key does not match the public key", "both signatures carry the same R, so check your division mod n and how you computed e1 and e2")
    return Result(False, "This key does not match the public key", "the two signatures carry different R values, so subtracting them does not cancel the nonces")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, pair=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._pair = pair or sign_pair(exercise)
        self._calls = 0

    def info(self, *arguments):
        """The public values: the x-only public key, both messages and both signatures."""
        # The same checks in the same order as the page: every call counts, then the argument
        # must be empty. The page cannot tell info() from info([]) or info(None), so neither does this.
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        empty = all(value is None or (isinstance(value, (list, tuple)) and not len(value)) for value in arguments)
        if len(arguments) > 1 or not empty:
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        pair = self._pair
        return {
            "public_key": pair.public_key,
            "message_1": pair.messages[0],
            "signature_1": pair.signatures[0],
            "message_2": pair.messages[1],
            "signature_2": pair.signatures[1],
        }

    def finish(self, answer):
        if isinstance(answer, (bytes, bytearray, memoryview)):
            answer = bytes(answer)  # count real bytes, as the page does: a memoryview can hold larger items
            if len(answer) != KEY_BYTES:
                raise TypeError(f"recover(oracle) must return exactly 32 bytes, but it returned {len(answer)} bytes. Use x.to_bytes(32, \"big\").")
            return judge(answer, self._pair)
        if isinstance(answer, (int, float)) and not isinstance(answer, bool):
            raise TypeError("recover(oracle) must return the private key as 32 bytes, but it returned a number. Use x.to_bytes(32, \"big\").")
        if isinstance(answer, str):
            raise TypeError("recover(oracle) returned text, but it must return 32 bytes. Use x.to_bytes(32, \"big\"), or bytes.fromhex(...) for hexadecimal text.")
        raise TypeError("recover(oracle) must return the private key as exactly 32 bytes, most significant byte first: x.to_bytes(32, \"big\").")


def create_game(exercise):
    return Game(exercise)
