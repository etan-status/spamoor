package txtypes

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"

	"github.com/ethpandaops/spamoor/txtypes/leansphincs"
)

// proofVectors are PROOF-frame transactions in the form of ethereum/EIPs#12845@c3fefb2943,
// with the signature hash and transaction hash confirmed against its frame_tx_hashes.py,
// and the intrinsic cost and floor against its formulas. The sender's key is 0x1111.
var proofVectors = []struct {
	name      string
	rlp       string
	sigHash   string
	hash      string
	intrinsic uint64
	floor     uint64
}{
	{
		name:      "secp256k1_sighash",
		rlp:       "0x06f9011401c0809462d283fe6939c01fc88f02c6d2c9a547cc3e2656f8ebf8a203809400000000000000000000000000000000000081a1c4820c1c8080b883202000000000000000000000000062d283fe6939c01fc88f02c6d2c9a547cc3e2656000000000000000000000000000000000000000000000000000000000000000000ac19773cfc3be09a703244089728af4c0917348f952ab2d5021d683127a410c30685e198318c0cf0b4f71c7d2b0b94ff82ab1caad5fd2acad3b8e78cc8bc615ae201039462d283fe6939c01fc88f02c6d2c9a547cc3e2656c8830186a083061a808080e30280940000000000000000000000000000000000001234c782c35083061a8080820102cd87038d7ea4c68000843b9aca00c0",
		sigHash:   "0x2fbc5a51cc821cc3aafb40995ce9fe0557906ab6c87d2e145394b21192a28763",
		hash:      "0x2fbc5a51cc821cc3aafb40995ce9fe0557906ab6c87d2e145394b21192a28763",
		intrinsic: 15025,
		floor:     32912,
	},
	{
		name:      "p256_explicit_and_secp_sighash",
		rlp:       "0x06f901f601c0809462d283fe6939c01fc88f02c6d2c9a547cc3e2656f901ccf8a203809400000000000000000000000000000000000081a1c4820c1c8080b883202000000000000000000000000062d283fe6939c01fc88f02c6d2c9a547cc3e2656000000000000000000000000000000000000000000000000000000000000000000231bf6cf3a84664b2f38fbddb8bad0ad30a46e62287afaf4ac52c8fe8cebe5d833f0161927d68768b0704ae299f5e36cb2e4ddc8841d0760f1b2d42dcb930278f8e103809400000000000000000000000000000000000081a2c4821b588080b8c22020000000000000000000000000a73f4844aa04f08e6b016fb629647911b9f017a8000000000000000000000000000000000000000000000000000000000000abcdbc7019d067e40290fa41c4f28cab84e33939ee7dd30b8aad4bd053e47d1c6cad297ac07c4e8885f7f0cbbb7c8bcc418cb89afd204814254fd83046334263d32d777a504460ae6b04448a2a2b0dbc949030e5b26ca7e0e47dc88ee8c20c8a45a446b2ab44cbb2a804912e9ba935c415e0d747e0e6219456c3095637e3743e3079e201039462d283fe6939c01fc88f02c6d2c9a547cc3e2656c8830186a083061a808080e10280940000000000000000000000000000000000001234c782520883061a808080cd87038d7ea4c68000843b9aca00c0",
		sigHash:   "0x99b2666eabfb7fa63261600e07ba83b5dd710cff614cb13602dda0e0a67dd1d4",
		hash:      "0x99b2666eabfb7fa63261600e07ba83b5dd710cff614cb13602dda0e0a67dd1d4",
		intrinsic: 18068,
		floor:     49680,
	},
	{
		name:      "contract_verifier",
		rlp:       "0x06f9017901c0809462d283fe6939c01fc88f02c6d2c9a547cc3e2656f9014ff8a203809400000000000000000000000000000000000081a1c4820c1c8080b883202000000000000000000000000062d283fe6939c01fc88f02c6d2c9a547cc3e2656000000000000000000000000000000000000000000000000000000000000000001d13e3a8a37f155dfae8edbcc7fe950e8bb22b77d189e2ae1ffab2a1bd9b023d4100c736994473b7a655aebe6e13aff7f677e0205e843fc0e3dacf6964b862926f864038094000000000000000000000000000000000000c0dec4829c408080b84520200000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000abcd001122e201039462d283fe6939c01fc88f02c6d2c9a547cc3e2656c8830186a083061a808080e18080940000000000000000000000000000000000001234c782753083061a808080cd87038d7ea4c68000843b9aca00c0",
		sigHash:   "0x6c28b0caa4f731d949b541777364b649d1a6c61b9574d8cf1a308eb6eb41a69a",
		hash:      "0x6c28b0caa4f731d949b541777364b649d1a6c61b9574d8cf1a308eb6eb41a69a",
		intrinsic: 15840,
		floor:     41680,
	},
}

const proofVectorSenderKey = "0000000000000000000000000000000000000000000000000000000000001111"

func decodeProofVector(t *testing.T, raw string) (*Transaction, *FrameTx) {
	t.Helper()

	tx := new(Transaction)
	if err := tx.UnmarshalBinary(hexutil.MustDecode(raw)); err != nil {
		t.Fatalf("decode: %v", err)
	}

	inner, ok := tx.inner.(*FrameTx)
	if !ok {
		t.Fatalf("decoded %T, want *FrameTx", tx.inner)
	}

	return tx, inner
}

func TestProofVectors(t *testing.T) {
	for _, v := range proofVectors {
		t.Run(v.name, func(t *testing.T) {
			tx, inner := decodeProofVector(t, v.rlp)

			if inner.Extensions != 0 {
				t.Fatalf("revision: Extensions=%v", inner.Extensions)
			}

			encoded, err := tx.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			if hexutil.Encode(encoded) != v.rlp {
				t.Fatalf("re-encoding differs")
			}

			sigHash, err := inner.SigHash()
			if err != nil {
				t.Fatal(err)
			}

			if sigHash.Hex() != v.sigHash {
				t.Errorf("signature hash %s, want %s", sigHash.Hex(), v.sigHash)
			}

			if tx.Hash().Hex() != v.hash {
				t.Errorf("hash %s, want %s", tx.Hash().Hex(), v.hash)
			}

			if got := inner.IntrinsicGas(); got != v.intrinsic {
				t.Errorf("intrinsic gas %d, want %d", got, v.intrinsic)
			}

			if got := inner.CalldataFloorGas(); got != v.floor {
				t.Errorf("calldata floor %d, want %d", got, v.floor)
			}

			if err := inner.ValidatePayload(); err != nil {
				t.Errorf("ValidatePayload: %v", err)
			}

			if err := inner.VerifyProofs(); err != nil {
				t.Errorf("VerifyProofs: %v", err)
			}
		})
	}
}

// TestProofVectorResign blanks the sender's secp256k1 proof over the signature hash and
// signs it again: deterministic ECDSA has to reproduce the framework's bytes.
func TestProofVectorResign(t *testing.T) {
	key, err := crypto.HexToECDSA(proofVectorSenderKey)
	if err != nil {
		t.Fatal(err)
	}

	for _, v := range proofVectors {
		t.Run(v.name, func(t *testing.T) {
			_, inner := decodeProofVector(t, v.rlp)

			// Frame 0 is the sender's proof over the signature hash in every vector.
			proof := inner.Frames[0].Data[ProofClaimLength:]
			for i := range proof {
				proof[i] = 0
			}

			if err := inner.SignPayload(nil, key); err != nil {
				t.Fatal(err)
			}

			encoded, err := NewTx(inner).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			if hexutil.Encode(encoded) != v.rlp {
				t.Fatalf("re-signed transaction differs from the vector")
			}
		})
	}
}

func TestProofVectorTampering(t *testing.T) {
	v := proofVectors[1] // secp256k1 over the signature hash, then an explicit-msg P256 proof

	t.Run("p256 proof byte", func(t *testing.T) {
		_, inner := decodeProofVector(t, v.rlp)
		inner.Frames[1].Data[ProofClaimLength] ^= 1

		if err := inner.VerifyProofs(); err == nil {
			t.Fatal("tampered P256 proof verified")
		}
	})

	t.Run("secp256k1 claim with a 40-byte msg", func(t *testing.T) {
		_, inner := decodeProofVector(t, v.rlp)
		inner.Frames[0].Data[1] = 40

		if err := inner.VerifyProofs(); err == nil {
			t.Fatal("secp256k1 claim with a 40-byte msg verified")
		}
	})

	t.Run("explicit proof keeps the signature and transaction hashes", func(t *testing.T) {
		_, inner := decodeProofVector(t, v.rlp)
		inner.Frames[1].Data[ProofClaimLength] ^= 1

		sigHash, _ := inner.SigHash()
		if sigHash.Hex() != v.sigHash {
			t.Fatal("signature hash commits to proof bytes")
		}

		if NewTx(inner).Hash().Hex() != v.hash {
			t.Fatal("transaction hash commits to proof bytes")
		}
	})

	t.Run("contract verifier proof keeps the signature and transaction hashes", func(t *testing.T) {
		_, inner := decodeProofVector(t, proofVectors[2].rlp)
		inner.Frames[1].Data[ProofClaimLength] ^= 1

		sigHash, _ := inner.SigHash()
		if sigHash.Hex() != proofVectors[2].sigHash {
			t.Fatal("signature hash commits to proof bytes")
		}

		if NewTx(inner).Hash().Hex() != proofVectors[2].hash {
			t.Fatal("transaction hash commits to proof bytes")
		}
	})
}

func TestProofFrameStaticRules(t *testing.T) {
	sender := common.HexToAddress("0x1000")
	base := func() *FrameTx {
		return &FrameTx{
			ChainID: uint256.NewInt(1), Sender: sender,
			Fees: FrameFees{MaxFee: uint256.NewInt(1e15), GasTipCap: uint256.NewInt(1)},
			Frames: []*Frame{
				Secp256k1ProofFrame(sender),
				SelfVerifyFrame(FrameLimits{Execution: 20_000}),
				{Mode: FrameModeSender, Target: &sender, Limits: FrameLimits{Execution: 21_000}, Value: new(uint256.Int)},
			},
		}
	}

	if err := base().ValidatePayload(); err != nil {
		t.Fatalf("valid transaction rejected: %v", err)
	}

	if err := base().ValidateMempoolPrefix(); err != nil {
		t.Fatalf("proof frame not skipped in the validation prefix: %v", err)
	}

	cases := map[string]func(tx *FrameTx){
		"proof after another frame":    func(tx *FrameTx) { tx.Frames[0], tx.Frames[1] = tx.Frames[1], tx.Frames[0] },
		"approval flag":                func(tx *FrameTx) { tx.Frames[0].Flags = ApprovePayment },
		"removed commit flag (0x8)":    func(tx *FrameTx) { tx.Frames[0].Flags = 0x8 },
		"flag 0x8 with explicit msg":   func(tx *FrameTx) { tx.Frames[0].Data[63] = 1; tx.Frames[0].Flags = 0x8 },
		"reserved flag (0x10)":         func(tx *FrameTx) { tx.Frames[0].Flags = 0x10 },
		"state budget":                 func(tx *FrameTx) { tx.Frames[0].Limits.State = 1 },
		"short claim":                  func(tx *FrameTx) { tx.Frames[0].Data = tx.Frames[0].Data[:63] },
		"key length 31":                func(tx *FrameTx) { tx.Frames[0].Data[0] = 31 },
		"key length 65":                func(tx *FrameTx) { tx.Frames[0].Data[0] = 65 },
		"msg length 31":                func(tx *FrameTx) { tx.Frames[0].Data[1] = 31 },
		"msg length 65":                func(tx *FrameTx) { tx.Frames[0].Data[1] = 65 },
		"zero key":                     func(tx *FrameTx) { copy(tx.Frames[0].Data[claimKeyStart:], make([]byte, 32)) },
		"non-empty nonce keys in 8141": func(tx *FrameTx) { tx.NonceKeys = []*uint256.Int{uint256.NewInt(1)} },
		"max nonce in 8141":            func(tx *FrameTx) { tx.NonceSeq = MaxNonceSeq },
	}

	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tx := base()
			mutate(tx)

			if err := tx.ValidatePayload(); !errors.Is(err, ErrInvalidFrameTx) {
				t.Fatalf("got %v, want ErrInvalidFrameTx", err)
			}
		})
	}
}

// TestProofFramesKeyedRoundTrip checks the keyed-nonce 7-field envelope round-trips
// and preserves Extensions and transaction hash.
func TestProofFramesKeyedRoundTrip(t *testing.T) {
	key, _ := crypto.HexToECDSA(proofVectorSenderKey)
	sender := crypto.PubkeyToAddress(key.PublicKey)

	tx := &FrameTx{
		ChainID: uint256.NewInt(7), NonceKeys: []*uint256.Int{uint256.NewInt(5)}, NonceSeq: 3,
		Sender: sender, Extensions: FrameExtKeyedNonces,
		Fees: FrameFees{MaxFee: uint256.NewInt(1e15), GasTipCap: uint256.NewInt(1)},
		Frames: []*Frame{
			Secp256k1ProofFrame(sender),
			SelfVerifyFrame(FrameLimits{Execution: 20_000}),
		},
	}

	if err := tx.SignPayload(nil, key); err != nil {
		t.Fatal(err)
	}

	encoded, err := NewTx(tx).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	decoded := new(Transaction)
	if err := decoded.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}

	got := decoded.inner.(*FrameTx)
	if got.Extensions != FrameExtKeyedNonces {
		t.Fatalf("revision: Extensions=%v", got.Extensions)
	}

	again, _ := decoded.MarshalBinary()
	if !bytes.Equal(encoded, again) || decoded.Hash() != NewTx(tx).Hash() {
		t.Fatal("keyed ProofFrames transaction does not round-trip")
	}

	if err := got.VerifyProofs(); err != nil {
		t.Fatal(err)
	}
}

func TestSignProofP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	sender := common.HexToAddress("0x1000")
	frame, err := ProtocolProofFrame(P256Verifier, common.Hash{1}, common.Hash{})
	if err != nil {
		t.Fatal(err)
	}

	tx := &FrameTx{
		ChainID: uint256.NewInt(1), Sender: sender,
		Fees:   FrameFees{MaxFee: uint256.NewInt(1e15), GasTipCap: uint256.NewInt(1)},
		Frames: []*Frame{frame, SelfVerifyFrame(FrameLimits{Execution: 20_000})},
	}

	if err := tx.SignProofP256(0, key); err != nil {
		t.Fatal(err)
	}

	if err := tx.VerifyProofs(); err != nil {
		t.Fatal(err)
	}

	if got := frame.Limits.Execution; got != ProtocolVerifierEntryGas+P256VerifierGas {
		t.Fatalf("budget %d", got)
	}
}

// Signing only an explicit-msg proof still fills in the max_fee the caps buy.
func TestSignProofLeanSphincs(t *testing.T) {
	key, err := leansphincs.NewKey(bytes.Repeat([]byte{7}, leansphincs.SeedSize))
	if err != nil {
		t.Fatal(err)
	}

	frame := LeanSphincsProofFrame(common.Hash{1})
	tx := &FrameTx{
		ChainID: uint256.NewInt(1), Sender: common.HexToAddress("0x1000"),
		Fees:   FrameFees{MaxFee: uint256.NewInt(1e15), GasTipCap: uint256.NewInt(1)},
		Frames: []*Frame{frame, SelfVerifyFrame(FrameLimits{Execution: 20_000})},
	}

	if err := tx.SignProofLeanSphincs(0, key); err != nil {
		t.Fatal(err)
	}

	if err := tx.ValidatePayload(); err != nil {
		t.Fatal(err)
	}

	if err := tx.VerifyProofs(); err != nil {
		t.Fatal(err)
	}

	pk := key.PublicKey()
	wantKeyHash := crypto.Keccak256Hash(pk[:])

	claimed, _, proof, _ := frame.ProofClaim()
	if claimed != wantKeyHash || len(proof) != LeanSphincsProofLength || len(frame.Data) != ProofClaimLength+LeanSphincsProofLength {
		t.Fatalf("claim key %x with a %d byte proof (%d total data)", claimed, len(proof), len(frame.Data))
	}

	if !bytes.Equal(proof[:LeanSphincsPublicKeyLength], pk[:]) {
		t.Fatal("proof prefix does not carry the 36-byte leanSPHINCS public key")
	}

	if got := frame.Limits.Execution; got != ProtocolVerifierEntryGas+LeanSphincsVerifierGas {
		t.Fatalf("budget %d", got)
	}

	// The floor prices 70 bytes of each frame, the claim and the VERIFY data at 64 gas per
	// byte, and the leanSPHINCS proof at 48.
	wantFloor := uint64(12_000) + FloorGasPerByte*uint64(2*70+ProofClaimLength+len(tx.Frames[1].Data)) + ProofFloorGasPerByte*LeanSphincsProofLength
	if got := tx.CalldataFloorGas(); got != wantFloor {
		t.Fatalf("calldata floor gas = %d, want %d", got, wantFloor)
	}

	// Tampering with the embedded public key must fail the key-hash check.
	frame.Data[ProofClaimLength] ^= 0x01
	if err := tx.VerifyProofs(); err == nil {
		t.Fatal("VerifyProofs accepts a leanSPHINCS proof whose public key hash does not match the claim key")
	}
	frame.Data[ProofClaimLength] ^= 0x01

	// A signature over other content must not pass as this transaction's.
	tx.NonceSeq++

	if err := tx.VerifyProofs(); err == nil {
		t.Fatal("VerifyProofs accepts a leanSPHINCS proof over a different signature hash")
	}
}

func TestSignProofExplicitMsgDerivesMaxFee(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	sender := crypto.PubkeyToAddress(key.PublicKey)
	frame, err := ProtocolProofFrame(Secp256k1Verifier, common.BytesToHash(sender.Bytes()), common.Hash{2})
	if err != nil {
		t.Fatal(err)
	}

	tx := &FrameTx{
		ChainID: uint256.NewInt(1), Sender: sender,
		Fees:   FrameFees{GasFeeCap: uint256.NewInt(7), GasTipCap: uint256.NewInt(1)},
		Frames: []*Frame{frame, SelfVerifyFrame(FrameLimits{Execution: 20_000})},
	}

	if err := tx.SignProof(0, key); err != nil {
		t.Fatal(err)
	}

	want := new(uint256.Int).Mul(uint256.NewInt(tx.MaxGas()), uint256.NewInt(7))
	if tx.Fees.MaxFee == nil || !tx.Fees.MaxFee.Eq(want) {
		t.Fatalf("max_fee %v, want %v", tx.Fees.MaxFee, want)
	}
}

// TestOfficialHashVectors checks EIP-8141 and EIP-8250 transaction-hash-vectors.json
// from ethereum/EIPs#12845@c3fefb2943.
func TestOfficialHashVectors(t *testing.T) {
	vectors := []struct {
		name    string
		rlp     string
		sigHash string
		hash    string
		keyed   bool
	}{
		{
			name:    "8141_no-proofs",
			rlp:     "0x06f87901c007941111111111111111111111111111111111111111f84fe30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x6fba8f22f98ede6e85059663ded7be5b2128fbfdef5cc43e8d161508d3da28c0",
			hash:    "0x6fba8f22f98ede6e85059663ded7be5b2128fbfdef5cc43e8d161508d3da28c0",
			keyed:   false,
		},
		{
			name:    "8141_empty-proof",
			rlp:     "0x06f8dc01c007941111111111111111111111111111111111111111f8b2f8610380942222222222222222222222222222222222222222c4821f408080b842202000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0xf061c522cefbd07b69ecbe53e0ab4812105a33149b523ab3dd18308e02bb2058",
			hash:    "0xf061c522cefbd07b69ecbe53e0ab4812105a33149b523ab3dd18308e02bb2058",
			keyed:   false,
		},
		{
			name:    "8141_mixed",
			rlp:     "0x06f9016501c007941111111111111111111111111111111111111111f90119f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0xbc4aaa5f6326325bc5f7c9aa56ecb7b04c58e811861598f98f9f1ec7dd4cb5ca",
			hash:    "0xbc4aaa5f6326325bc5f7c9aa56ecb7b04c58e811861598f98f9f1ec7dd4cb5ca",
			keyed:   false,
		},
		{
			name:    "8141_replace-sighash-proof",
			rlp:     "0x06f9016501c007941111111111111111111111111111111111111111f90119f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000002f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0xbc4aaa5f6326325bc5f7c9aa56ecb7b04c58e811861598f98f9f1ec7dd4cb5ca",
			hash:    "0xbc4aaa5f6326325bc5f7c9aa56ecb7b04c58e811861598f98f9f1ec7dd4cb5ca",
			keyed:   false,
		},
		{
			name:    "8141_replace-explicit-proof",
			rlp:     "0x06f9016501c007941111111111111111111111111111111111111111f90119f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030001e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0xbc4aaa5f6326325bc5f7c9aa56ecb7b04c58e811861598f98f9f1ec7dd4cb5ca",
			hash:    "0xbc4aaa5f6326325bc5f7c9aa56ecb7b04c58e811861598f98f9f1ec7dd4cb5ca",
			keyed:   false,
		},
		{
			name:    "8141_variable-sighash",
			rlp:     "0x06f8e401c007941111111111111111111111111111111111111111f8baf8690380942222222222222222222222222222222222222222c4821f408080b84a2820000000000000000000000000000000000000000000000000000000000000000001010101010101010000000000000000000000000000000000000000000000000000000000000000e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0xa331e041c4a5337a92bff44dd23a35856352516c01fd98490824b04b5d227542",
			hash:    "0xa331e041c4a5337a92bff44dd23a35856352516c01fd98490824b04b5d227542",
			keyed:   false,
		},
		{
			name:    "8141_variable-32-40",
			rlp:     "0x06f8e601c007941111111111111111111111111111111111111111f8bcf86b0380942222222222222222222222222222222222222222c4821f408080b84c20280102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243444546474800fee30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x474ad73145eb0ca4ca97d0fac85271756dffacfcdf5291fd7905d3c33b02bbbc",
			hash:    "0x474ad73145eb0ca4ca97d0fac85271756dffacfcdf5291fd7905d3c33b02bbbc",
			keyed:   false,
		},
		{
			name:    "8141_variable-40-32",
			rlp:     "0x06f8e601c007941111111111111111111111111111111111111111f8bcf86b0380942222222222222222222222222222222222222222c4821f408080b84c28200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243444546474800fee30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x4928e88146f0e7c09c704328765a4f4647182f260a863e658f98cf2ff3fa0881",
			hash:    "0x4928e88146f0e7c09c704328765a4f4647182f260a863e658f98cf2ff3fa0881",
			keyed:   false,
		},
		{
			name:    "8141_wide-40",
			rlp:     "0x06f8e401c007941111111111111111111111111111111111111111f8baf8690380942222222222222222222222222222222222222222c4821f408080b84a20280102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000000000000000000000000000000000000000000000000000000000000000000000000000000e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0xfca19283872aeb89a6d1b8cea054a16bc2445bd0dc6ec3ddbfb3bfefbdca36bf",
			hash:    "0xfca19283872aeb89a6d1b8cea054a16bc2445bd0dc6ec3ddbfb3bfefbdca36bf",
			keyed:   false,
		},
		{
			name:    "8141_literal-40",
			rlp:     "0x06f8e401c007941111111111111111111111111111111111111111f8baf8690380942222222222222222222222222222222222222222c4821f408080b84a20280102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2000000000000000000000000000000000000000000000000000000000000000000000000000000001e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x25e5a30b7193fbbb12a4b3e29f3de4764eb1c01fbe0583257a4860c07203386b",
			hash:    "0x25e5a30b7193fbbb12a4b3e29f3de4764eb1c01fbe0583257a4860c07203386b",
			keyed:   false,
		},
		{
			name:    "8141_literal-41",
			rlp:     "0x06f8e501c007941111111111111111111111111111111111111111f8bbf86a0380942222222222222222222222222222222222222222c4821f408080b84b20290102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f200000000000000000000000000000000000000000000000000000000000000000000000000000000000e30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x09ad196821888d010760dc107dfe83468edf8afd899176a7dda7ba8522bf4636",
			hash:    "0x09ad196821888d010760dc107dfe83468edf8afd899176a7dda7ba8522bf4636",
			keyed:   false,
		},
		{
			name:    "8250_legacy-domain-no-proofs",
			rlp:     "0x06f87901c007941111111111111111111111111111111111111111f84fe30103941111111111111111111111111111111111111111c58301388080808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x6fba8f22f98ede6e85059663ded7be5b2128fbfdef5cc43e8d161508d3da28c0",
			hash:    "0x6fba8f22f98ede6e85059663ded7be5b2128fbfdef5cc43e8d161508d3da28c0",
			keyed:   false,
		},
		{
			name:    "8250_single-key-empty-proof",
			rlp:     "0x06f8e001c18080941111111111111111111111111111111111111111f8b5f8610380942222222222222222222222222222222222222222c4821f408080b842202000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000e60103941111111111111111111111111111111111111111c88301388083030d40808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00c0",
			sigHash: "0x9b6bb90651a5271693bc9f84642e54718da55d8a1a325e9fd51d8eed9e1e674e",
			hash:    "0x9b6bb90651a5271693bc9f84642e54718da55d8a1a325e9fd51d8eed9e1e674e",
			keyed:   true,
		},
		{
			name:    "8250_mixed",
			rlp:     "0x06f9018b01e38180a0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80941111111111111111111111111111111111111111f9011cf8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002e60103941111111111111111111111111111111111111111c88301388083030d40808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0xfbdccbdf39794e7ec19a749d73c4836cd15cec662c9b7e8a3b80e4e07e977e91",
			hash:    "0xfbdccbdf39794e7ec19a749d73c4836cd15cec662c9b7e8a3b80e4e07e977e91",
			keyed:   true,
		},
		{
			name:    "8250_different-keys",
			rlp:     "0x06f9018a01e27fa0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80941111111111111111111111111111111111111111f9011cf8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002e60103941111111111111111111111111111111111111111c88301388083030d40808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0x26b47539ecc20c17324e33bb6151d399bfb21b0f44897bbbfbdf03431a516033",
			hash:    "0x26b47539ecc20c17324e33bb6151d399bfb21b0f44897bbbfbdf03431a516033",
			keyed:   true,
		},
		{
			name:    "8250_single-use",
			rlp:     "0x06f9019301e38180a0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff88ffffffffffffffff941111111111111111111111111111111111111111f9011cf8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002e60103941111111111111111111111111111111111111111c88301388083030d40808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0x3327d382b08cc6eeacbc9271e30586170d850b98d37c066136806f6e4a725acb",
			hash:    "0x3327d382b08cc6eeacbc9271e30586170d850b98d37c066136806f6e4a725acb",
			keyed:   true,
		},
		{
			name:    "8250_replace-sighash-proof",
			rlp:     "0x06f9018b01e38180a0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80941111111111111111111111111111111111111111f9011cf8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000002f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002e60103941111111111111111111111111111111111111111c88301388083030d40808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0xfbdccbdf39794e7ec19a749d73c4836cd15cec662c9b7e8a3b80e4e07e977e91",
			hash:    "0xfbdccbdf39794e7ec19a749d73c4836cd15cec662c9b7e8a3b80e4e07e977e91",
			keyed:   true,
		},
		{
			name:    "8250_replace-explicit-proof",
			rlp:     "0x06f9018b01e38180a0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff80941111111111111111111111111111111111111111f9011cf8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8630380942222222222222222222222222222222222222222c4821f408080b8442020000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030001e60103941111111111111111111111111111111111111111c88301388083030d40808412345678ea0280943333333333333333333333333333333333333333c48275308089056bc75e2d63100000830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
			sigHash: "0xfbdccbdf39794e7ec19a749d73c4836cd15cec662c9b7e8a3b80e4e07e977e91",
			hash:    "0xfbdccbdf39794e7ec19a749d73c4836cd15cec662c9b7e8a3b80e4e07e977e91",
			keyed:   true,
		},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			tx, inner := decodeProofVector(t, v.rlp)

			if inner.HasKeyedNonces() != v.keyed {
				t.Fatalf("revision: HasKeyedNonces=%v, want %v", inner.HasKeyedNonces(), v.keyed)
			}

			if err := inner.ValidatePayload(); err != nil {
				t.Errorf("ValidatePayload: %v", err)
			}

			encoded, err := tx.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			if hexutil.Encode(encoded) != v.rlp {
				t.Fatalf("re-encoding differs")
			}

			sigHash, err := inner.SigHash()
			if err != nil {
				t.Fatal(err)
			}

			if sigHash.Hex() != v.sigHash {
				t.Errorf("signature hash %s, want %s", sigHash.Hex(), v.sigHash)
			}

			if tx.Hash().Hex() != v.hash {
				t.Errorf("hash %s, want %s", tx.Hash().Hex(), v.hash)
			}
		})
	}
}

// TestJSONLegacySignaturesFallsBackToUnknown checks that a legacy JSON frame
// transaction carrying a signatures field is not decoded as a current FrameTx and
// instead falls back to UnknownTx.
func TestJSONLegacySignaturesFallsBackToUnknown(t *testing.T) {
	raw := []byte(`{
		"type": "0x6",
		"hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
		"from": "0x1111111111111111111111111111111111111111",
		"sender": "0x1111111111111111111111111111111111111111",
		"chainId": "0x1",
		"nonce": "0x0",
		"maxFee": "0x1000",
		"maxPriorityFeePerGas": "0x1",
		"frames": [{"mode":"0x1","flags":"0x3","gasLimit":"0x1388","stateLimit":"0x0","value":"0x0","data":"0x"}],
		"signatures": [{"scheme":"0x1","msg":"0x","signature":"0x01"}]
	}`)

	tx, err := UnmarshalJSONTx(raw)
	if err != nil {
		t.Fatalf("UnmarshalJSONTx: %v", err)
	}

	if _, ok := tx.inner.(*UnknownTx); !ok {
		t.Fatalf("decoded as %T, want *UnknownTx", tx.inner)
	}
}
