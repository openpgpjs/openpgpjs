# Post-quantum hybrid key exchange

This change documents the migration path for classical ECDH/X25519 key agreement
to a hybrid X25519MLKEM768 (ML-KEM-768 + X25519) construction, as recommended by
NIST FIPS 203.

Classical ECDH traffic recorded today can be decrypted later by a quantum
computer. Hybrid key exchange keeps the existing classical security while adding
a post-quantum shared secret.

Solver: 0x0d2935016269012bDf27500ad4b685c9085c7D49
