import hashlib
import hmac


def get_f_data(variant, key, message):
    hash_map = {
        1: hashlib.sha1,
        224: hashlib.sha224,
        256: hashlib.sha256,
        384: hashlib.sha384,
        512: hashlib.sha512,
    }

    if variant not in hash_map:
        raise ValueError(f"Unsupported variant: {variant}")

    if isinstance(key, str):
        key = key.encode("latin1")
    if isinstance(message, str):
        message = message.encode("latin1")

    algorithm = hash_map[variant]
    h = hmac.new(key, message, algorithm)
    digest = h.digest()

    return digest.decode("latin1")

