# Project 2 Answer

# Part 1: Symmetric Encryption

# 1.1 Encrypt and Decrypt a File

1. `-pbkdf2` tells OpenSSL to derive the AES key and IV from the passphrase using PBKDF2, which runs the passphrase and a random salt through many iterations of HMAC-SHA256.



2. This is needed because AES-256 requires a uniformly random 256-bit key, while a passphrase is short and low-entropy; PBKDF2 converts it into a proper key while making brute-force 
guessing slow, unlike OpenSSL's legacy single-iteration derivation, which is fast to crack.




# 1.2 Encrypt the Same File Twice

1. The checksums differ because each run of `openssl enc -salt` generates a new random salt, which is fed into PBKDF2 along with the passphrase. A different salt produces a different
key and IV, so the same plaintext encrypts to completely different ciphertext each time.


2. If the scheme produced identical output for identical input, it would be deterministic: an attacker could tell when two files or messages contain the same plaintext, 
and could build a lookup table mapping known plaintexts to their ciphertexts, which leaks information without breaking the cipher.




# 1.3 Watching ECB Leak Information

1. The ECB encryption produced 3 distinct ciphertext blocks out of 37 total, and the most common block repeated 24 times. That block is the encrypted "AAAAAAAAAAAAAAAA" (12 at the
start plus 12 at the end); the encrypted "BBBBBBBBBBBBBBBB" block appeared 12 times, and one block appeared once (the PKCS#7 padding block, added because 576 bytes is an exact
multiple of 16). The CBC encryption produced 37 distinct blocks, each appearing once.



2. ECB leaked the structure of the plaintext: which blocks are identical to each other, how many times each one repeats, and where the content changes (A's, then B's, then A's 
again). It leaked this because ECB encrypts each block independently with the same key, so identical plaintext always produces identical ciphertext. AES itself was never broken.
To an attacker who never learns the key, this still reveals a lot: they can spot repeated records or messages, tell when two people share the same value (like the same password or salary), 
track when data changes or stays the same, and, if they know or can guess the plaintext of even one block, recognize that same plaintext everywhere else it appears.


3. I would ask which mode of operation is used and how IVs or nonces are handled. "AES" only names the block cipher; if the records are encrypted in ECB mode, or in CBC/GCM with
a fixed or reused IV, identical records would produce identical ciphertext and leak patterns across the database, even though the AES encryption itself is secure. 









# Part 2: Integrity


1. SHA-256 is an unkeyed, public function: anyone can compute the hash of any file. If the attacker controls the channel, they can replace the file with a modified version, compute
the SHA-256 hash of that modified file themselves, and replace the hash too. When the colleague checks, the modified file matches the modified hash, so the check passes. The
hash only detects accidental corruption; it gives no assurance about who produced it, so it cannot detect deliberate tampering when the hash travels over the same channel as the file.



2. An HMAC mixes a secret key into the hash, so producing a valid tag requires knowing the key. If you and your colleague share the key in advance through a separate, secure
channel, the attacker cannot compute a valid tag for a modified file. When the colleague recomputes the HMAC with the shared key, a tampered file will not match the tag, so the
modification is detected. The HMAC provides both integrity and authenticity: it shows the file came from someone holding the key and was not changed.



3. With SHA-256 alone, the attacker *can* read the file and hash, modify the file, compute a new matching hash, and deliver both, so the forgery goes undetected. They *cannot* make a
different file match the original hash (SHA-256 is collision- and second-preimage-resistant), but they don't need to, since they can just replace the hash. With an HMAC, 
the attacker *can* still read the file (HMAC provides no confidentiality), block or delay the message, alter the file or tag so that verification fails, and replay
an old, legitimately tagged file unless timestamps or sequence numbers are included. They *cannot* forge a valid tag for a modified file or recover the key from observed
tags, so any modification they make will be detected.










# Part 3: Cryptographic Keys

1. The verification check proves that whoever uploaded the key controls the inbox for patel.o3@northeastern.edu at the time of verification, since only someone
who could read that inbox could click the link. It does not prove the uploader's real identity or that they are Om Patel, because anyone who
compromised the email account, or a Northeastern administrator with access to it, could pass the check. It also does not prove that the private key is held
only by the legitimate owner or is still secure, and it says nothing about whether the name on the key is accurate, since the keyserver only verifies the
email address and not the name.



2. Meet the classmate in person, or contact them over a separate channel that the attacker does not control and where you can confirm it is really them, such as
a video call where you recognize their face and voice. Have them read their full 40-character fingerprint from their own machine using `gpg --fingerprint`,
and compare it character by character against the output of `gpg --fingerprint` for the key you downloaded. If every character matches, the key is theirs, and
you can sign it with `gpg --sign-key` to record that you verified it. This works because the fingerprint is a SHA-1 hash of the public key, so an attacker who
substitutes their own key cannot make it produce the same fingerprint, since that would require a second preimage, which is computationally infeasible.
Controlling the network lets the attacker swap the key you download, but not the fingerprint your classmate reads to you in person or over an authenticated
channel, so any substitution would show up as a mismatch.











# Part 4: Asymmetric Encryption in Use




# 4.2 Find the Hybrid Encryption


1. The pubkey enc packet (tag 1) contains a randomly generated one-time symmetric session key (such as AES-256), along with its algorithm identifier, encrypted
with my RSA 4096-bit public encryption subkey (key ID DF468A1985768800). Its data field is about 4096 bits (4093 shown, since leading zero bits aren't counted)
because RSA output is the size of the key's modulus. The much smaller encrypted data packet (tag 18, only 111 bytes) contains my actual message encrypted with
that session key, plus a modification detection code (mdc_method 2) so tampering can be detected. Inside it is a compressed packet (algo 2, ZLIB) holding a literal
data packet with the original filename message.txt and the 48-byte plaintext. To decrypt, my private key recovers the session key, which then decrypts the data.




2. RSA is very slow compared to symmetric ciphers like AES, and it can only encrypt data smaller than its modulus (about 512 bytes for a 4096-bit key, minus padding),
so encrypting a large file directly with RSA would require splitting it into many chunks and would be extremely slow. AES can encrypt data of any size quickly, so
GPG uses RSA only for the small session key and AES for the bulk data. This also allows a message to be sent to several recipients by encrypting the same session
key once with each recipient's public key, rather than encrypting the whole message once per recipient, and it means each message uses a fresh session key.




3. This construction is called hybrid encryption (also known as a digital envelope or KEM/DEM): public-key cryptography is used to exchange a symmetric key, and
symmetric cryptography is used to encrypt the actual data.





# 4.3 Sign, Verify, and Break


1. The signer's private key is used for signing. In my case, this is the private part of my RSA 4096 primary key, which is marked [SC] (sign and certify).


2. The signer's public key is used for verifying. Anyone who has my public key can check that the signature was created by my private key and that the file was not altered.


3. The recipient's public key is used for encryption. In my case, this is the public part of my RSA 4096 encryption subkey (DF468A1985768800), marked [E].

4. The recipient's private key is used for decryption. Only the holder of the private encryption subkey matching the public key used to encrypt can recover the session key
and decrypt the message.


5. Signing provides authenticity and non-repudiation: it proves the message was created by the holder of a specific private key and that it was not modified, and the signer
cannot later deny having signed it. Encryption does not provide this, because anyone can encrypt a message with my public key, so an encrypted message by itself gives no
proof of who sent it.

















# Part 5: SSH Keys

1. Key size alone doesn't measure strength, because RSA and elliptic curve keys rely on different math problems: RSA can be attacked with sub-exponential factoring
algorithms like the General Number Field Sieve, so it needs very large keys, while the best known attacks on elliptic curve discrete logarithms (like Pollard's rho)
are fully exponential, so a much smaller key gives comparable protection. As a result, Ed25519 provides about 128 bits of security, roughly equal to RSA-3072 and in
the same practical range as RSA-4096, while also being faster and producing much smaller keys and signatures.






# Part 6: Decoding

See puzzles.md for the plaintexts and operation chains.






# Part 7: Grading the Machine

# 7.1 Generate Cryptographic Code


1. AI assistant used: Claude Opus 5.5
	Exact prompt: "Write me a Python function that encrypts a file with AES."




# 7.2 Critique the AI Code

The core cryptography in `ai_crypto.py` is sound: it uses AES-256-GCM (an authenticated mode, avoiding the ECB pattern leakage from Part 1.3), a fresh random salt and nonce for every encryption (the IV randomness from Part 1.2), and scrypt to stretch the password into a key (like `-pbkdf2` in Part 1.1). GCM's tag also gives integrity, like the HMAC in Part 2. However, the code still has the following security-relevant defects in how it handles keys, plaintext, and files.

**Defect 1: Hardcoded, publicly known password**

What is wrong: The `__main__` block hardcodes the password "correct horse battery staple" in the source code. This exact phrase comes from a famous xkcd comic and appears in every password-cracking wordlist.

What an attacker could do: Anyone who reads the source code (for example, after it is pushed to GitHub) can decrypt every file encrypted with it, and an attacker running a dictionary attack against a stolen .enc file would guess it almost immediately.

Lecture concept violated: Kerckhoffs's principle and key management. Security must depend only on the secrecy of the key, so the key (or the password it is derived from) must never be stored in the code alongside the algorithm. A weak, well-known passphrase also defeats the brute-force protection of the KDF.

**Defect 2: Unverified plaintext is written to disk before authentication**

What is wrong: `decrypt_file` writes decrypted chunks to a `.partial` file as it goes, and only checks the GCM tag at the end with `finalize()`. The code deletes the file if Python raises an exception, but if the process is killed, crashes, or loses power before cleanup, the unverified plaintext stays on disk, and other programs can read it while decryption is still running.

What an attacker could do: GCM encrypts with counter mode, which is malleable, so an attacker who modifies the ciphertext can flip chosen bits of the plaintext. That tampered plaintext reaches disk before the tag check rejects it, and it could be read or used if cleanup never happens.

Lecture concept violated: Integrity and authenticated encryption. A MAC or authentication tag must be verified before any decrypted data is used or released, as with the HMAC check in Part 2.

**Defect 3: Output files are created with insecure permissions and a predictable temporary name**

What is wrong: Both the encrypted output and the decrypted output are opened with `open(path, "wb")`, which uses the default umask (usually 0644), so the decrypted plaintext is readable by every user on the system. I confirmed this by running the code: the decrypted file was created with mode 0644. The temporary file name (output + `.partial`) is predictable, and `open()` follows symbolic links.

What an attacker could do: Another local user can read the decrypted secret directly. In a shared writable directory, an attacker could also pre-create a symlink at the predictable `.partial` path to make the program overwrite a different file.

Lecture concept violated: Confidentiality and Linux access control (file permissions and chmod from the Linux lab). Decrypting a file must not undo its confidentiality by making the plaintext readable to other users.

**Defect 4: scrypt work factor below current recommendations**

What is wrong: scrypt uses N=2^15, r=8, p=1 (about 32 MiB per guess). Current OWASP guidance for scrypt is N=2^17 with r=8 and p=1 (about 128 MiB per guess).

What an attacker could do: An attacker who steals an encrypted file can run an offline brute-force attack on the password about four times faster than with the recommended setting. This weakens the protection rather than breaking it, but it matters most for the human-chosen passwords this code is designed for.

Lecture concept violated: Password-based key derivation and key stretching (the purpose of `-pbkdf2` in Part 1.1). The KDF's cost is what makes guessing low-entropy passwords expensive, so it should follow current guidance.

**Additional hardening note**

The salt and nonce are not authenticated as associated data, and the file has no format or version marker. This is not currently exploitable, since changing the salt or nonce changes the key or the GCM computation and makes the tag check fail, but authenticating the header is standard practice and makes future format changes safer.




# 7.3 Fix the Code

**Change 1: Removed the hardcoded password**

What changed: The password is now typed at a hidden `getpass` prompt, confirmed when encrypting, and must be at least 12 characters.

Why: A password stored in the source code is exposed to anyone who reads the code, and a famous phrase is among the first an attacker tries.

Fixes: Defect 1 (hardcoded, publicly known password).



**Change 2: Verify the tag before releasing any plaintext**

What changed: Decryption now uses the `AESGCM` one-shot API, whose `decrypt()` checks the authentication tag before returning any plaintext. Nothing is written to disk unless verification succeeds.

Why: Tampered or unverified plaintext can never reach disk, even if the program crashes. The tradeoff is that the whole file is processed in memory, which is fine for the files in this project.

Fixes: Defect 2 (unverified plaintext written before authentication).



**Change 3: Private output files with safe temporary names**

What changed: Output is written to a temporary file created by `tempfile.mkstemp` (random name, mode 0600, exclusive creation), then moved into place atomically with `os.replace`, which keeps the 0600 permissions.

Why: Only the owner can read the encrypted and decrypted files, and an attacker cannot predict or pre-create the temporary file or swap in a symlink.

Fixes: Defect 3 (insecure permissions and predictable temp file).



**Change 4: Stronger scrypt parameters**

What changed: N was raised from 2^15 to 2^17 (r=8, p=1), matching current OWASP guidance.

Why: Each password guess now costs about four times more memory and time, which slows offline brute-force attacks.

Fixes: Defect 4 (weak KDF work factor).



**Change 5 (hardening): Authenticated header with a version**

What changed: The file now starts with a magic value and version byte, and the full header (magic, version, salt, nonce) is passed to GCM as associated data.

Why: Any change to the header is detected by the tag, and the format can be versioned safely in the future.

Fixes: The additional hardening note.



**Demonstration**

Encrypting secret.txt and decrypting the result produced a file identical to the original (`diff` showed no differences), and both output files were created with `-rw-------` permissions. Decrypting a copy with one modified byte failed with "Decryption failed: wrong password or the file was modified" without creating an output file.



(See screenshot13 for the round trip and tamper test.)
