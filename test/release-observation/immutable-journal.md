# Isolated immutable journal prototype

Version KPJ1 is a saved-data experiment, not an installed collector. One input
role-selected.json becomes one self-contained role.journal. No cross-file
references, overflow shards, omitted events, old-data fallback or new samples
are allowed. All current source files, role identities, operation order, clocks,
cookies, syscall receipts and refusals remain in the reconstructed JSON trees.

The wire file is ASCII `KPJ1\n`, canonical compact JSON payload, newline,
SHA256(payload) as 64 lowercase hexadecimal characters, and final newline.
The entire wire file must fit 16 MiB. The payload has exactly version, source,
keys, nodes, root, semantic_sha256, tree_items. Source identifies the verified
archive/run/SHA and exact input member/hash; the decoder receives that source
binding and canonical tree hash from outside the journal and checks both,
not just a self-asserted header. Resealing a changed tree cannot issue its own
trusted source hash.

Keys is a unique array of object key strings. Nodes is a topologically ordered
array of unique compound values. Node `[0, pairs]` is an object; pairs are
`[key_index, value]` in original insertion order with no repeated key. Node
`[1, values]` is an array. A value is a JSON primitive or `[-1, node_index]`;
all compound children are references to earlier nodes. Source arrays resembling
a reference remain distinct array nodes. Scalar type/value, object fields and
array order are retained. The root is a compound node. Reconstruction creates
a new object on each edge, so two equal source objects do not become mutable
aliases. Object byte formatting is not reconstructed; original input member
bytes/hashes stay in the verified archive.

The reader rejects duplicate JSON keys, duplicate key/node definitions, invalid
indices/types, forward/cyclic/foreign references, unreachable nodes/keys,
source/hash mismatches, expansion depth over 128 and expansion over 16,777,216
JSON tree items. These conservative prototype bounds reject data; they do not
truncate it. A full-size use needing other bounds is not certified. The restored
semantic SHA and item count must match the writer's input tree. Reference-only
controls reseal the wire checksum so rejection is not merely that checksum.

This format replaces repeated representation of registrations/held metadata,
TCP/operation objects and field names by exact-value references. It still
requires every actual capture, fstat and post-capture fresh read. No CPU saving
is assigned to live callbacks/sampler/startup. The mandatory measured subset
is encode+semantic hash+serialize+write+close and read+wire/reference validation+
decode+semantic validation for all three real selected files. Loading old JSON,
regression comparisons, derived controls, archive I/O, launcher and controller
are separately timed or enclosed by full external wait4. The format reader is
a mandatory part of the proposed offline admission path, not a free test oracle.

Only a lower-bound rejection is possible against the historical conditional
0.0976690979 CPU-s whole-replacement ceiling: if this mandatory subset exceeds
it on the actual 52942029524 source set, that selected replacement cannot meet
that case's old remainder/window. The number is not a new gate. A cheaper
subset establishes neither the whole replacement cost nor AWG admission.

At 17,811 begins, the prototype reports a structural byte bound, including key
catalogue, root references, node framing and checksum. Source-record shapes and
numeric/reference widths are clearly labelled derived sizing assumptions, not
17,811 new fresh reads. Full AWG periodic-proof size, distinct capture values,
error variants, timeout count and memory remain unavailable; no invented sample,
repeated template or compressed archive size is accepted as full observation.

The seven outcome/accounting result documents are additionally round-tripped
one file per journal as regression evidence. Their encoding/decoding is outside
the mandatory selected-file subset, but inside full worker/controller wait4.
This avoids treating extra proof-oracle work as mandatory live observer cost.
A green CI means the format/refusal checks completed; it never overrides the
source CPU failure. The conditional capacity comparison is reported as a
feasibility result, not used as a replacement gate.
