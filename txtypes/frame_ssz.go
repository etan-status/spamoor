package txtypes

import (
	"crypto/sha3"
	"encoding/binary"
	"fmt"

	"github.com/holiman/uint256"
)

// The 40-byte signature hash of EIP-8141 (ethereum/EIPs#12845@c3fefb2943): EIP-6493's
// signing scheme over the root of the transaction payload's SSZ tree, Merkleized with
// SHAKE256/320 (EIP-8526). The tree has 40-byte nodes, and its containers, lists and
// byte lists are EIP-7495's and EIP-7916's progressive forms.
const (
	sszBytesPerChunk   = 40
	sszFrameSelector   = 0x01 // BasicFrame in the frame union
	sszPayloadSelector = 0x01 // BasicFrameTransactionPayload in the payload union
	sszSigningPrefix   = 0x81 // EIP-6493's prefix under SHAKE256/320
)

// sszDomainFrameTx is the domain type of a frame transaction's signature.
var sszDomainFrameTx = [4]byte{0x06, 0x00, 0x00, 0x08}

type sszNode [sszBytesPerChunk]byte

func sszHashNodes(a, b sszNode) (out sszNode) {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(a[:])
	_, _ = h.Write(b[:])
	_, _ = h.Read(out[:])

	return out
}

// sszMerkleize returns the root of chunks padded with zero chunks to limit, a power of
// two.
func sszMerkleize(chunks []sszNode, limit int) sszNode {
	nodes := make([]sszNode, limit)
	copy(nodes, chunks)

	for len(nodes) > 1 {
		for i := range len(nodes) / 2 {
			nodes[i] = sszHashNodes(nodes[2*i], nodes[2*i+1])
		}

		nodes = nodes[:len(nodes)/2]
	}

	return nodes[0]
}

// sszMerkleizeProgressive returns the root of EIP-7916's progressive tree: subtrees of
// 1, 4, 16, ... chunks, each hashed with the root of those after it.
func sszMerkleizeProgressive(chunks []sszNode) sszNode {
	var levels []sszNode

	for numLeaves := 1; len(chunks) > 0; numLeaves *= 4 {
		n := min(numLeaves, len(chunks))
		levels = append(levels, sszMerkleize(chunks[:n], numLeaves))
		chunks = chunks[n:]
	}

	var root sszNode
	for i := len(levels) - 1; i >= 0; i-- {
		root = sszHashNodes(levels[i], root)
	}

	return root
}

func sszUintRoot(v uint64) (out sszNode) {
	binary.LittleEndian.PutUint64(out[:], v)

	return out
}

func sszUint256Root(v *uint256.Int) (out sszNode) {
	if v == nil {
		return out
	}

	be := v.Bytes32()
	for i := range be {
		out[i] = be[len(be)-1-i]
	}

	return out
}

func sszBytesRoot(b []byte) (out sszNode) {
	copy(out[:], b)

	return out
}

func sszProgressiveListRoot(roots []sszNode) sszNode {
	return sszHashNodes(sszMerkleizeProgressive(roots), sszUintRoot(uint64(len(roots))))
}

func sszProgressiveByteListRoot(data []byte) sszNode {
	chunks := make([]sszNode, (len(data)+sszBytesPerChunk-1)/sszBytesPerChunk)
	for i := range chunks {
		copy(chunks[i][:], data[i*sszBytesPerChunk:])
	}

	return sszHashNodes(sszMerkleizeProgressive(chunks), sszUintRoot(uint64(len(data))))
}

// sszProgressiveContainerRoot returns the root of an EIP-7495 progressive container
// whose fields are all active.
func sszProgressiveContainerRoot(fieldRoots ...sszNode) sszNode {
	var activeFields sszNode
	for i := range fieldRoots {
		activeFields[i/8] |= 1 << (i % 8)
	}

	return sszHashNodes(sszMerkleizeProgressive(fieldRoots), activeFields)
}

func sszCompatibleUnionRoot(root sszNode, selector byte) sszNode {
	return sszHashNodes(root, sszNode{selector})
}

// sszPayloadRoot returns the root of the transaction payload, in which each proof
// frame's data is its claim followed by uint32be(len(proof)).
func (tx *FrameTx) sszPayloadRoot() (sszNode, error) {
	nonceKeys := make([]sszNode, len(tx.NonceKeys))
	for i, key := range tx.NonceKeys {
		nonceKeys[i] = sszUint256Root(key)
	}

	frames := make([]sszNode, len(tx.Frames))

	for i, frame := range tx.Frames {
		data := frame.Data

		if frame.IsProof() {
			end := claimLength(frame.Data)
			if end == 0 {
				return sszNode{}, fmt.Errorf("%w: proof frame %d data holds no claim", ErrInvalidFrameTx, i)
			}

			data = binary.BigEndian.AppendUint32(append(make([]byte, 0, end+4), frame.Data[:end]...), uint32(len(frame.Data)-end))
		}

		frames[i] = sszCompatibleUnionRoot(sszProgressiveContainerRoot(
			sszUintRoot(uint64(frame.Mode)),
			sszUintRoot(uint64(frame.Flags)),
			sszBytesRoot(frame.ResolvedTarget(tx.Sender).Bytes()),
			sszProgressiveContainerRoot(sszUintRoot(frame.Limits.Execution), sszUintRoot(frame.Limits.State)),
			sszUint256Root(frame.Value),
			sszProgressiveByteListRoot(data),
		), sszFrameSelector)
	}

	blobHashes := make([]sszNode, len(tx.BlobHashes))
	for i, hash := range tx.BlobHashes {
		blobHashes[i] = sszBytesRoot(hash[:])
	}

	return sszCompatibleUnionRoot(sszProgressiveContainerRoot(
		sszUint256Root(tx.ChainID),
		sszProgressiveListRoot(nonceKeys),
		sszUintRoot(tx.NonceSeq),
		sszBytesRoot(tx.Sender[:]),
		sszProgressiveListRoot(frames),
		sszProgressiveContainerRoot(sszUint256Root(tx.Fees.MaxFee), sszUint256Root(tx.Fees.GasTipCap)),
		sszProgressiveListRoot(blobHashes),
	), sszPayloadSelector), nil
}

// sigHash40 returns the 40-byte signature hash, SHAKE256/320(0x81 || payload root ||
// domain node).
func (tx *FrameTx) sigHash40() (hash [sszBytesPerChunk]byte, err error) {
	root, err := tx.sszPayloadRoot()
	if err != nil {
		return hash, err
	}

	var domain sszNode
	copy(domain[:], sszDomainFrameTx[:])

	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte{sszSigningPrefix})
	_, _ = h.Write(root[:])
	_, _ = h.Write(domain[:])
	_, _ = h.Read(hash[:])

	return hash, nil
}
