# Signal Encrypted Blob Primitives Plan

## Scope Manifest

- P1: Add typed protobuf contracts for blob encrypt/decrypt.
- P2: Implement hybrid AES-256-GCM blob encryption with Signal-encrypted
  manifest handoff.
- P3: Register steps in provider contracts and plugin metadata.
- P4: Add focused unit/provider tests.
- P5: Verify locally, open PR, monitor CI/review, and merge when green.
- P6: Release the plugin and update registry/docs if the scenario phase needs a
  released tag.

## Acceptance

- Encrypt output includes blob ciphertext and a Signal manifest envelope, but no
  plaintext, plaintext digest, or content key in cleartext.
- Decrypt requires custody and authorization refs, validates ciphertext/size and
  plaintext digest, and fails on tampering.
- No official Signal service egress is introduced.
- No `libsignal-go` upstream media carry-over is required for this phase.
