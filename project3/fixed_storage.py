from argon2 import PasswordHasher, exceptions

hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1)

def hash_password(password: str) -> str:
    """Return a secure hash of password suitable for database storage."""
    return hasher.hash(password)

def verify_password(password: str, stored_hash: str) -> bool:
    """Return True if password matches stored_hash, False otherwise."""
    try:
        return hasher.verify(stored_hash, password)
    except exceptions.VerifyMismatchError:
        return False
    except exceptions.InvalidHashError:
        return False
