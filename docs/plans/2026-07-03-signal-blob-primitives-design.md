# Signal Encrypted Blob Primitives Design

## Context

Workflow scenarios 104 and 106 prove encrypted message descriptors across
Signal sessions and queues, but real SaaS, website intake, Ratchet run bundles,
logs, and private files need payloads that are too large or too storage-shaped
for direct Signal message plaintext. `libsignal-go` intentionally excludes
official app media and service-layer upload/download surfaces, so importing
upstream media code would add service compatibility scope before a live-service
approval package exists.

## Decision

Add Workflow-local hybrid blob primitives to `workflow-plugin-signal`:

- `step.signal_blob_encrypt`
- `step.signal_blob_decrypt`

`step.signal_blob_encrypt` encrypts the blob bytes with a random AES-256-GCM
content key and Signal-encrypts a compact JSON manifest containing the content
key, nonce, plaintext digest, ciphertext digest, blob ref, media metadata, and
size to the recipient. The output returns only ciphertext bytes, non-secret
blob metadata, and the Signal manifest envelope. It must not expose the
plaintext, plaintext digest, or content key outside the encrypted manifest.

`step.signal_blob_decrypt` decrypts the manifest envelope with the recipient
Signal identity, verifies blob ref, ciphertext digest, and size, decrypts the
blob, verifies plaintext digest, and returns plaintext plus verified metadata.
It requires custody and authorization refs before decrypting so applications can
gate private file access the same way inbox decrypt is gated.

## Compatibility

This is not an official Signal attachment/media transport. It is a Workflow
primitive for encrypted object-store or queue handoff using released Signal
session primitives. Official Signal media upload/download remains deferred until
live-service/legal/operator boundaries and upstream media compatibility are
designed.

## Validation

- Unit tests prove no content key or plaintext digest is present in encrypt
  output, decrypt verifies content, wrong custody/authz is denied, and tampered
  ciphertext fails.
- Provider/manifest tests prove both steps are in runtime contracts and
  `plugin.json`.
- A Workflow scenario must later store only blob ciphertext and pass the
  encrypted manifest through a Signal queue before recipient decrypts it through
  an API boundary.
