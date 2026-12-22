# Merkle Tree Engine

Verify that a record belongs to a particular version of an ordered collection without sending the entire collection.

A useful case is an archive of invoices: a client holding invoice 18 can validate its inclusion against a root published by the archive. It needs the invoice, its position, the trusted record count, and the neighboring hashes. It does not need invoices 16 and 17.

## How the proof is built

The example below uses three records. The last hash is repeated at the first level because there is no fourth record.

```text
                      root
                     /    \
                   H01    H22
                  /  \    /  \
                 H0  H1  H2  H2
                 |   |   |
                 16  17  18
```

| Operation | SHA-256 input |
|:--|:--|
| Leaf | `0x00 || record bytes` |
| Parent | `0x01 || left hash || right hash` |

The leading byte separates leaf and branch inputs. For record 18, the first proof step supplies its duplicated hash on the right; the second supplies H01 on the left. The verifier checks the shape implied by the position and count, then compares its reconstructed root to the trusted root.

> **Important:** the trusted count must be supplied independently. Duplicating the last leaf does not distinguish a three-record tree from a four-record tree whose final two records are identical.

## Use the engine

```java
var rows = List.of("a".getBytes(), "b".getBytes(), "c".getBytes());
var tree = new MerkleTree(rows);
var proof = tree.prove(2);
boolean ok = MerkleTree.verify(rows.get(2), proof, tree.root(), rows.size());
```

The tree stores binary hashes internally and exposes lowercase hexadecimal strings for proofs. A modified record, incorrect count or wrong direction fails verification.

## Results

The included experiment used the literal ASCII records invoice-16, invoice-17, invoice-18.

```text
Root: 6f1b29326f5897481d7a5c295eb8e39ad6ca9ad444f7d83c3caea4e9436cb033
Verified: true
```

Tests covered tree sizes 1, 2, 3, 5, 16 and 31 and verified every leaf, with tampered payloads and count mismatches.

## Design boundaries

Building the tree takes O(n) hashes and storage; a proof has O(log n) sibling hashes. This is an in-memory inclusion-proof engine, not an append-only transparency log. It does not sign roots or tell the caller which root to trust.

## Build and test

Requires a JDK 17 or later. There are no external dependencies.

```bash
mkdir -p build
javac --release 17 -d build src/main/java/*.java src/test/java/*.java
java -cp build MerkleTreeTest
```

Run the example with `java -cp build MerkleTree`.

Tested locally using OpenJDK 21 with Java 17 source/target settings.
