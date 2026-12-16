# MerkleGuard — Presentation Slides
## CSC-232 Analysis of Algorithms | Namal University Mianwali | Group AoA-Fall-7

---

## SLIDE 1 — Title Slide

**Title:** MerkleGuard: Web-Based Merkle Tree Data Integrity Verifier

**Subtitle:** Detecting tampered data in O(k log n) instead of O(n)

**Course:** CSC-232 Analysis of Algorithms
**Instructor:** Mr. Muhammad Shahzad Arif
**Group:** AoA-Fall-7
**Members:** Allah Ditta (NUM-BSCS-2024-10) · Asad Ullah Khan (NUM-BSCS-2024-17)

**Visual:** The MerkleGuard shield logo on a dark teal background.
**Speaker:** Allah Ditta — introduces the project in one sentence.

---

## SLIDE 2 — The Real-World Problem (Member: Allah Ditta)

**Title:** "How do you know your file hasn't been tampered with?"

**Left side — 3 real examples:**
- **Bitcoin:** Every transaction block must be verified. There are thousands of transactions per block.
- **Git:** When you run `git clone`, Git checks whether every file you downloaded matches the server's version.
- **WhatsApp end-to-end encryption key verification:** The app checks a fingerprint to confirm keys haven't been swapped.

**Right side — the naive approach problem:**
- With 1,000,000 blocks (a 1 GB file split into 1 KB chunks), a naive scan compares **1,000,000 hashes** every time you want to verify even a single block is untouched.
- That is O(n) — it scales **linearly** with file size.

**Bottom callout (bold):**
> There is a smarter way. The same structure used in Bitcoin and Git is called a **Merkle Tree**.

---

## SLIDE 3 — What Is a Merkle Tree? (Member: Allah Ditta)

**Title:** Building the Fingerprint — Hash, Pair, Repeat

**Visual (draw or screenshot the app's Tree Explorer):**
```
                   ROOT
                  /    \
           H(0,1)        H(2,3)
           /    \        /    \
        H(0)  H(1)   H(2)  H(3)
         |      |      |      |
       Block0 Block1 Block2 Block3
```
Each node = SHA-256 hash of its children.
Leaf = SHA-256(0x00 + block bytes) — the 0x00 prefix is from RFC 6962 (Certificate Transparency standard).
Internal = SHA-256(0x01 + left32bytes + right32bytes).

**Key insight box:**
- Change **one byte** anywhere → **its leaf changes** → **every ancestor up to the root changes**.
- The root is a 64-character fingerprint of the **entire file**.

**Domain separation note (one line):** The 0x00/0x01 prefix prevents second-preimage attacks where an attacker fakes a leaf as an internal node.

---

## SLIDE 4 — The Algorithm: BUILD-TREE (Member: Asad Ullah Khan)

**Title:** BUILD-TREE — O(n) Bottom-Up Construction

**Left — Pseudocode:**
```
BUILD-TREE(blocks[0..n-1]):
  for i = 0 to n-1:
    levels[0][i] = H(0x00 || blocks[i])     // leaf hash

  level = 0
  while |levels[level]| > 1:
    for i = 0, 2, 4, ...:
      if i+1 exists:
        levels[level+1][i/2] = H(0x01 || levels[level][i]
                                        || levels[level][i+1])
      else:
        levels[level+1][i/2] = levels[level][i]  // promote unchanged
    level++

  return levels  // root = levels[level][0]
```

**Right — The actual C++ code (merkle_tree.cpp lines 97-128):**
```cpp
// Level 0: Leaf hashing H(0x00 || block[i])
for (size_t i = 0; i < n; ++i) {
    const DataBlock* blk = list.getBlock(i);
    sha256HashLeaf(blk->data, blk->length,
                   levels_[0].hashes[i].bytes);
    hashOpsCount_++;
}

// Bottom-up internal levels
for (size_t lvl = 1; lvl < levelCount_; ++lvl) {
    for (size_t i = 0; i < prevCount; i += 2) {
        const size_t outIdx = i / 2;
        if (i + 1 < prevCount) {
            sha256HashInternal(          // paired nodes
                levels_[lvl-1].hashes[i].bytes,
                levels_[lvl-1].hashes[i+1].bytes,
                levels_[lvl].hashes[outIdx].bytes);
        } else {
            memcpy(levels_[lvl].hashes[outIdx].bytes,
                   levels_[lvl-1].hashes[i].bytes, 32);
            promotedCount_++;            // odd node — no duplication
        }
    }
}
```

**Bottom — Complexity derivation:**
- Recurrence: **T(n) = 2T(n/2) + Θ(1)**
- Master Theorem Case 1 (a=2, b=2, f(n)=Θ(1)): **T(n) = Θ(n)**
- Total nodes < 2n (geometric series: n + n/2 + n/4 + ... < 2n)

---

## SLIDE 5 — Odd-Node Promotion — Why It Matters (Member: Asad Ullah Khan)

**Title:** The "Odd Node" Rule — No Duplication

**Left — The wrong way (some older implementations):**
```
If only 1 node remains unpaired:
  WRONG: H(0x01 || node || node)   ← duplicate
         Creates identical subtrees — attacker exploit!
```

**Right — MerkleGuard's correct way (RFC 6962):**
```
Promote unchanged:
  levels[lvl+1][i/2] = levels[lvl][i]   ← copy, no hash
```

**Visual — 5-block tree showing promotion:**
```
Level 2:    [H01]       [H2]  ← promoted!
             /  \        |
Level 1:  [H0] [H1]    [H2]  ← promoted!
           |     |       |
Level 0: Blk0  Blk1    Blk2  Blk3  Blk4
```
Blk4's hash bubbles up two levels unchanged because it has no sibling at either level.

**Security note:** Duplication would allow an attacker to build a second valid tree with the same root but different data — a known second-preimage weakness.

---

## SLIDE 6 — LOCATE-TAMPER: Divide and Conquer (Member: Allah Ditta)

**Title:** Finding the Tampered Block Without Reading the Whole File

**Left — The brute-force way:**
```
Brute Force: O(n)
for i = 0 to n-1:
  compare hash[i] in reference vs current
```
For n = 1,048,576 (1 GB / 1 KB): **1,048,576 comparisons** every time.

**Right — Merkle LOCATE-TAMPER: O(k log n)**
```
Step 1: Compare roots (O(1))
  → If equal: DONE. Data is intact.
  → If different: descend.

Step 2 (recursive):
  locateTamper(rootLevel, 0):
    compare ref[level][index] vs cur[level][index]
    if equal:  prune entire subtree ← KEY SAVING
    if differ and level == 0: record modified block
    else: recurse left child, recurse right child
```

**The actual C++ code (integrity_checker.cpp):**
```cpp
void locateTamperRecursive(..., size_t level, size_t index, ...) {
    report.comparisonsCount++;
    if (digestsEqual(refLvl->hashes[index].bytes,
                     curLvl->hashes[index].bytes)) {
        report.prunedSubtrees++;
        return;              // subtree identical — stop here
    }
    if (level == 0) {
        report.addEntry(...);  // found the changed block
        return;
    }
    // Recurse only into mismatching children
    locateTamperRecursive(..., level-1, meta.leftChildIndex, ...);
    if (meta.hasRightChild)
        locateTamperRecursive(..., level-1, meta.rightChildIndex, ...);
}
```

**Comparison table:**
| | Brute Force | Merkle |
|---|---|---|
| Intact file (0 changes) | O(n) comparisons | O(1) — root check |
| 1 changed block, n=1M | 1,048,576 | 20 (height=20) |
| k changed blocks | O(n) | O(k × log n) |

**Speed-up for 1 change in 1M blocks:** 52,428×

---

## SLIDE 7 — Merkle Audit Proof: Prove Without Revealing (Member: Asad Ullah Khan)

**Title:** GENERATE-PROOF — O(log n) Membership Proof

**Real-world analogy:**
> You receive a document and want to prove that **page 3** is authentic, without sharing the other 999 pages. A Merkle proof lets you do exactly that — you share only log₂(1000) ≈ 10 hashes.

**Algorithm:**
```
GENERATE-PROOF(tree, blockIndex i):
  idx = i
  for level = 0 to height-1:
    sibling = idx XOR 1          ← sibling index trick
    if sibling exists:
      record (sibling_hash, side = LEFT or RIGHT)
    idx = idx >> 1               ← move up
  return proof_steps
```

**The actual C++ code (proof.cpp):**
```cpp
size_t currentIndex = blockIndex;
for (size_t lvl = 0; lvl + 1 < levelCount; ++lvl) {
    const size_t siblingIndex = currentIndex ^ 1u;  // XOR 1 = sibling
    if (siblingIndex < level->count) {
        SiblingSide side = (currentIndex % 2 == 0) ? SIDE_RIGHT : SIDE_LEFT;
        outProof.addStep(lvl, siblingIndex, side,
                         level->hashes[siblingIndex]);
    }
    currentIndex = currentIndex / 2;   // parent index
}
```

**VERIFY-PROOF — the other end:**
```
h = H(0x00 || block)
for each (sibling, side) in proof:
  if side == RIGHT: h = H(0x01 || h || sibling)
  if side == LEFT:  h = H(0x01 || sibling || h)
compare h == expectedRoot
```

**Complexity:** Both generate and verify are **O(log n)** — at most ⌈log₂ n⌉ + 1 SHA-256 calls.

---

## SLIDE 8 — Single-Block Update: O(log n) Without Full Rebuild (Member: Allah Ditta)

**Title:** UPDATE-BLOCK — Recompute Only the Ancestor Path

**Real-world analogy:**
> When you edit one line in a Git commit, Git doesn't re-hash the entire repository. It only recomputes the hash for that file and the directory hashes up to the root.

**Algorithm:**
```
UPDATE-BLOCK(tree, i, newBytes):
  1. levels[0][i] = H(0x00 || newBytes)   ← new leaf hash
  2. idx = i
     for level = 0 to height-1:
       sibling = idx XOR 1
       if sibling exists:
         parent = H(0x01 || left || right)  ← recompute
       else:
         parent = levels[level][idx]        ← promote unchanged
       idx = idx >> 1
```

**The actual C++ code (merkle_tree.cpp):**
```cpp
// Step 1: leaf
sha256HashLeaf(updatedBlk->data, updatedBlk->length,
               levels_[0].hashes[blockIndex].bytes);
outHashesRecomputed = 1;

// Step 2: ancestor path only — O(log n) iterations
size_t idx = blockIndex;
for (size_t lvl = 0; lvl + 1 < levelCount_; ++lvl) {
    size_t siblingIdx = idx ^ 1u;
    size_t parentIdx = idx / 2;
    if (siblingIdx < levels_[lvl].count) {
        sha256HashInternal(                   // recompute parent
            levels_[lvl].hashes[idx % 2 == 0 ? idx : siblingIdx].bytes,
            levels_[lvl].hashes[idx % 2 == 0 ? siblingIdx : idx].bytes,
            levels_[lvl + 1].hashes[parentIdx].bytes);
        outHashesRecomputed++;
    } else {
        memcpy(levels_[lvl+1].hashes[parentIdx].bytes,  // promote
               levels_[lvl].hashes[idx].bytes, 32);
    }
    idx = parentIdx;
}
```

**Result:** For a 1,000,000-block tree, updating one block recomputes **20 hashes** instead of 2,000,000. Preserved nodes: 1,999,980 out of 1,999,999.

---

## SLIDE 9 — Live Demonstration (Both Members)

**Title:** MerkleGuard in Action — open https://asad1921.github.io/merkleguard

**Step-by-step demo script (60 seconds):**

**Step 1 — Build** (Asad drives)
- Go to Build Tree → Text Input
- Paste: `Hello from Namal University`
- Block size: 256 bytes
- Click Build Merkle Tree
- Point out: root hash, 1 block, height 0

**Step 2 — Tamper Detection** (Allah narrates)
- Go to Integrity Check → Use Current Tree as reference
- In "Suspect Text" change one letter: `Hello from Namal Universiti`
- Click Compare & Detect
- **Show:** Brute Force: 1 comparison vs Merkle: 1 comparison (small example)
- Click View Changes → show char-level diff highlighting the changed letter in red/green

**Step 3 — Scale demo** (Asad)
- Build the 8-block Security Audit Log sample (1024 B blocks)
- Load Tampered Demo Data → Compare
- Show: Brute Force = 8 comparisons, Merkle = 5 comparisons, blocks 2 and 6 localized
- Highlight the tampered path in Tree Explorer (teal animation)

**Step 4 — Proof** (Allah)
- Go to Proofs → Generate proof for Block #2
- Show: 3 sibling hashes (height = 3), log₂(8) = 3
- Send to Verifier → click Verify → show PROOF VALID in green

**Bottom note:** App runs entirely in the browser. No files uploaded. Try it yourself.

---

## SLIDE 10 — Summary and AoA Takeaways (Both Members)

**Title:** What We Built and What the Algorithms Prove

**Left — What MerkleGuard demonstrates:**
| Feature | Algorithm Used | Complexity |
|---------|---------------|------------|
| Build tree | Master Theorem Case 1 | Θ(n) |
| Find tampered block | Divide & Conquer recursion | O(k log n) |
| Intact check | Root hash comparison | O(1) |
| Generate proof | Bit manipulation (XOR 1) | O(log n) |
| Verify proof | Iterative hash chain | O(log n) |
| Update one block | Ancestor path traversal | O(log n) |

**Right — Real-world connections:**
- **Bitcoin:** Merkle roots in every block header since 2009
- **Git:** Content-addressed DAG — the entire repo in one SHA
- **RFC 6962 (Certificate Transparency):** The exact 0x00/0x01 domain separation we used is from this IETF standard
- **Apache Cassandra:** Merkle trees for database anti-entropy repair across replicas

**Big picture (one sentence per member):**
- **Allah Ditta:** "A Merkle tree turns an O(n) integrity check into an O(1) check for clean data, and O(k log n) for k corruptions — the divide-and-conquer principle applied to file verification."
- **Asad Ullah Khan:** "Every algorithm in this project — build, proof, update, tamper detection — has a logarithmic or linear bound we derived from first principles using the Master Theorem and geometric series."

**GitHub:** https://github.com/Asad1921/merkleguard
**Live app:** https://asad1921.github.io/merkleguard
