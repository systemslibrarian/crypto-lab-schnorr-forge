"""secp256k1 and BIP-340 Schnorr signatures in plain Python, for this classroom game only.

It is slow, it is not constant time, and nobody has checked it against side channels: never
use it for a real key. It follows the BIP 340 text
(https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), and tests/test_kit.py checks
it against published BIP 340 test vectors.

Your own program does not need this file. A solution only needs SHA-256 and whole numbers.
"""

import hashlib

# The field size p and the group order n of secp256k1 (BIP 340, Specification).
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _add(a, b):
    """Add two points. None is the point at infinity."""
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(k, point=G):
    """k times a point, by double and add."""
    result = None
    for bit in bin(k % N)[2:]:
        result = _add(result, result)
        if bit == "1":
            result = _add(result, point)
    return result


def lift_x(x):
    """The point with this x coordinate and an even y, or None (BIP 340, lift_x)."""
    if not 0 <= x < P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return x, (y if y % 2 == 0 else P - y)


def tagged_hash(tag, data):
    """SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def public_key(secret):
    """The 32-byte x-only public key of a secret from 1 to n - 1."""
    if not 1 <= secret < N:
        raise ValueError("a private key is a number from 1 to n - 1")
    return multiply(secret)[0].to_bytes(32, "big")


def even_y_secret(secret):
    """The secret BIP 340 signs with: d if d*G has an even y, otherwise n - d."""
    return secret if multiply(secret)[1] % 2 == 0 else N - secret


def challenge(r, public, message):
    """e = int(hash_BIP0340/challenge(R.x || P.x || m)) mod n."""
    return int.from_bytes(tagged_hash("BIP0340/challenge", r + public + message), "big") % N


def sign_with_nonce(secret, nonce, message):
    """BIP 340 signing with the nonce given instead of derived: sig = R.x || (k + e*d) mod n."""
    if not 1 <= nonce < N:
        raise ValueError("a nonce is a number from 1 to n - 1")
    d = even_y_secret(secret)
    point = multiply(nonce)
    k = nonce if point[1] % 2 == 0 else N - nonce
    r = point[0].to_bytes(32, "big")
    e = challenge(r, public_key(secret), message)
    return r + ((k + e * d) % N).to_bytes(32, "big")


def sign(secret, message, aux):
    """BIP 340 Default Signing: the nonce is a tagged hash of the key, the public key and m."""
    d = even_y_secret(secret)
    mask = tagged_hash("BIP0340/aux", aux)
    t = bytes(x ^ y for x, y in zip(d.to_bytes(32, "big"), mask))
    nonce = int.from_bytes(tagged_hash("BIP0340/nonce", t + public_key(secret) + message), "big") % N
    if nonce == 0:
        raise ValueError("the derived nonce is zero")
    return sign_with_nonce(secret, nonce, message)


def verify(public, message, signature):
    """BIP 340 Verification: s*G - e*P must be the even-y point R with x = r."""
    if len(public) != 32 or len(signature) != 64:
        return False
    point = lift_x(int.from_bytes(public, "big"))
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if point is None or r >= P or s >= N:
        return False
    e = challenge(signature[:32], public, message)
    total = _add(multiply(s), multiply(N - e, point))
    return total is not None and total[1] % 2 == 0 and total[0] == r
