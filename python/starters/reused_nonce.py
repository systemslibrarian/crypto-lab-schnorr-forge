import hashlib

# The curve order n of secp256k1. Private keys, nonces and challenges are numbers mod N.
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def tagged_hash(tag: str, data: bytes) -> bytes:
    """BIP-340's tagged hash: SHA256(SHA256(tag) + SHA256(tag) + data)."""
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def recover(oracle) -> bytes:
    info = oracle.info()
    public_key = info["public_key"]  # P.x, 32 bytes
    m1, sig1 = info["message_1"], info["signature_1"]
    m2, sig2 = info["message_2"], info["signature_2"]

    # A signature is 64 bytes: R.x (32 bytes), then s as a 32-byte number.
    r1, s1 = sig1[:32], int.from_bytes(sig1[32:], "big")
    r2, s2 = sig2[:32], int.from_bytes(sig2[32:], "big")
    print("message 1:", m1)
    print("R.x of signature 1:", r1.hex())
    print("message 2:", m2)
    print("R.x of signature 2:", r2.hex())

    # TODO: find the private key x. Every signature satisfies
    #     s = k + e*x  (mod N)
    # where k is the signer's secret nonce and
    #     e = int.from_bytes(tagged_hash("BIP0340/challenge", R.x + P.x + message), "big") % N.
    # Return x as 32 bytes, most significant byte first: x.to_bytes(32, "big").
    # For now this returns 32 zero bytes, the number 0, which is not a private key.
    return bytes(32)
