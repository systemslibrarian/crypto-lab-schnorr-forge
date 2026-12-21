import hashlib

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def challenge(r: bytes, public_key: bytes, message: bytes) -> int:
    # The verifier computes e the same way, from public values only.
    return int.from_bytes(tagged_hash("BIP0340/challenge", r + public_key + message), "big") % N


def recover(oracle) -> bytes:
    info = oracle.info()
    public_key = info["public_key"]
    m1, sig1 = info["message_1"], info["signature_1"]
    m2, sig2 = info["message_2"], info["signature_2"]
    r1, s1 = sig1[:32], int.from_bytes(sig1[32:], "big")
    r2, s2 = sig2[:32], int.from_bytes(sig2[32:], "big")

    # Each signature is s = k + e*x (mod N), where x is the private key and e is public.
    e1 = challenge(r1, public_key, m1)
    e2 = challenge(r2, public_key, m2)

    # The same R in both signatures means the same nonce k. Subtracting the two
    # equations cancels k:  s1 - s2 = (e1 - e2) * x  (mod N).
    # Dividing by (e1 - e2) means multiplying by its inverse mod N, and that leaves x.
    x = (s1 - s2) * pow(e1 - e2, -1, N) % N
    return x.to_bytes(32, "big")
