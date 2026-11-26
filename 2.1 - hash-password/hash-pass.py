import hashlib
import time
import os

password = "123456"
password_list = [
    "password", "12345678", "qwerty", "admin",
    "123456", "password123", "abc123", "111111",
    "123123", "username", "admin123",
    "hello", "000000", "654321", "pass123",
    "test123", "09876", "654321", "mypassword"
]

#---------------------- part 1 ---------------------

print("SHA256:")

target_hash = hashlib.sha256(password.encode()).hexdigest()

print("Target hashed password:", target_hash)

start = time.perf_counter()

found = None

for guess in password_list:
    guess_hash = hashlib.sha256(guess.encode()).hexdigest()

    if guess_hash == target_hash:
        found = guess
        break

elapsed = time.perf_counter() - start

if found:
    print("Password found:", found)
else:
    print("Password not found")

print(f"SHA-256: {elapsed * 1000:.6f} milliseconds")

#---------------------- part 2 ---------------------

print("\nPBKDF2:")

salt = os.urandom(16)
iterations = 200_000

target_hash = hashlib.pbkdf2_hmac(
    "sha256",
    password.encode(),
    salt,
    iterations
)

print("Target hashed password:", target_hash)

start = time.perf_counter()

found = None

for guess in password_list:
    guess_hash = hashlib.pbkdf2_hmac(
        "sha256",
        guess.encode(),
        salt,
        iterations
    )

    if guess_hash == target_hash:
        found = guess
        break

elapsed = time.perf_counter() - start

if found:
    print("Password found:", found)
else:
    print("Password not found")

print(f"PBKDF2: {elapsed * 1000:.3f} milliseconds")

#---------------------- part 3 ---------------------

print("\nDifferent salts:")
salt1 = b"user1_salt_12345"
salt2 = b"user2_salt_67890"

hash1 = hashlib.pbkdf2_hmac(
    "sha256",
    password.encode(),
    salt1,
    iterations
)

hash2 = hashlib.pbkdf2_hmac(
    "sha256",
    password.encode(),
    salt2,
    iterations
)

print("User 1 hash:", hash1.hex())
print("User 2 hash:", hash2.hex())

print("Hashes are equal:", hash1 == hash2)
