# MerkleGuard

**Web-based Merkle Tree Data Integrity Verifier**  
Analysis of Algorithms (CSC-232) · Namal University Mianwali · Group AoA-Fall-7

## Try a one-block change

1. Use a small test file and record its root, byte length and block size.
2. Make a copy and replace one byte without changing the file length. Keep the same block size.
3. Compare both versions in the integrity checker. Find the changed leaf in the tree explorer and follow its ancestors to the root.
4. Compare the original file with itself as a control. Its root should match and no changed blocks should appear.

A matching root is useful only when the reference root comes from a source you trust. Keep that reference separate from the file under review.

---

## What It Does

MerkleGuard implements the full Merkle tree pipeline — input chunking, SHA-256 hashing, tree construction, audit proof generation and verification, tamper localization, and single-block O(log n) updates — with core computations performed in the browser.

A companion C++17 CLI (`cpp/merkleguard_cli`) implements the same algorithms independently and is used for cross-language parity testing.

---

## Quick Start

**Browser app** — open over a local server (Web Crypto requires a secure context):

```bash
python -m http.server 8080
# → open http://localhost:8080
```

**Tests** (Node.js 20+ required):

```bash
node tests/run-all.mjs
```

**C++ companion** — from inside `cpp/`:

```bash
g++ -std=c++17 -O2 -Wall -Wextra -Werror \
  sha256.cpp merkle_tree.cpp proof.cpp integrity_checker.cpp main.cpp \
  -o merkleguard_cli

./merkleguard_cli --self-test
```

---

## Features

| Module | Description |
|--------|-------------|
| Build Merkle Tree | Text, file upload, or sample datasets; configurable block size (256 B – 4 KiB) |
| Tree Explorer | Interactive SVG visualization with pan/zoom and node inspector |
| Integrity Checker | O(1) root match; recursive O(k log n) tamper localization for k modified blocks |
| Proof Generator | RFC 6962-style audit proof (sibling = idx XOR 1) |
| Proof Verifier | Independent verification from raw bytes + JSON import |
| Block Updater | O(log n) single-block update without full rebuild |
| Complexity Analyzer | Big-O derivations and operation counts for the loaded tree |
| Benchmark Lab | In-browser timing suite with SVG chart output |
| Export Center | Merkle root, full tree, integrity report (JSON), benchmark data (CSV) |

---

## Security Design

- **Domain separation** (RFC 6962): leaf = H(`0x00` ‖ block), internal = H(`0x01` ‖ left ‖ right)
- **No odd-node duplication** — unpaired nodes are promoted *unchanged*, not hashed with themselves
- **Raw byte concatenation** — internal hashing always uses 32-byte digests, never hex strings
- **Storage choices** — the app also includes [cloud storage](assets/js/cloud-storage.js). Review [setup](SETUP.md) before using account or sync features. Use synthetic data for demonstrations.

---

## Documentation

Full documentation is in [`docs/README.md`](docs/README.md).  
C++ build and usage instructions are in [`cpp/README.md`](cpp/README.md).
