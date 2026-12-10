//go:build fullclient_recovery

package orderbook

import (
	"context"
	"math/big"
	"testing"

	"github.com/Zenoglyphs-VM/zvm-core/l2"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	gethnode "github.com/ethereum/go-ethereum/node"
	"github.com/ethereum/go-ethereum/rpc"
)

// Observe the original wire payload through the same owned Catalyst service,
// then verify the production Core wrapper and the canonical execution head.
func assertCoreFullClientEmptyMessagePasserAccepted(t *testing.T, ctx context.Context, f *FullClientRecoveryCLIFixture, client *l2.Engine, id engine.PayloadID, parent, beaconRoot common.Hash) {
	t.Helper()
	raw, err := rpc.DialOptions(ctx, f.engineURL, rpc.WithHTTPAuth(gethnode.NewJWTAuth([32]byte{})))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var envelope engine.ExecutionPayloadEnvelope
	if err := raw.CallContext(ctx, &envelope, "engine_getPayloadV4", id); err != nil || envelope.ExecutionPayload == nil {
		t.Fatalf("the owned Engine did not return the wire payload: %v", err)
	}
	wire := envelope.ExecutionPayload
	if wire.WithdrawalsRoot != nil || wire.BlockHash == (common.Hash{}) || wire.ParentHash != parent || wire.Number != 1 {
		t.Fatal("the wire payload does not match the pinned empty-root first-block fixture")
	}

	repaired, err := client.GetPayload(ctx, id)
	if err != nil || repaired == nil || repaired.ExecutionPayload == nil {
		t.Fatalf("the Core wrapper did not return the payload: %v", err)
	}
	payload := repaired.ExecutionPayload
	if payload.WithdrawalsRoot == nil || *payload.WithdrawalsRoot != types.EmptyRootHash ||
		payload.BlockHash != wire.BlockHash || payload.ParentHash != parent || payload.Number != wire.Number {
		t.Fatal("the bound payload differs from the original Engine identity")
	}
	status, err := client.NewPayload(ctx, payload, beaconRoot)
	if err != nil || status == nil || status.Status != engine.VALID ||
		status.LatestValidHash == nil || *status.LatestValidHash != wire.BlockHash {
		t.Fatalf("the Engine did not accept the bound payload: %v, %v", status, err)
	}
	forkchoice := engine.ForkchoiceStateV1{HeadBlockHash: wire.BlockHash, SafeBlockHash: parent, FinalizedBlockHash: parent}
	head, err := client.ForkchoiceUpdated(ctx, forkchoice, nil)
	if err != nil || head == nil || head.PayloadStatus.Status != engine.VALID {
		t.Fatalf("the Engine did not make the exact accepted block canonical: %v, %v", head, err)
	}
	direct := f.r.backend.chain.CurrentBlock()
	observed, err := f.r.eth.HeaderByNumber(ctx, new(big.Int).SetUint64(wire.Number))
	if err != nil || observed == nil || observed.Hash() != wire.BlockHash || observed.WithdrawalsHash == nil ||
		*observed.WithdrawalsHash != types.EmptyRootHash || direct == nil || direct.Hash() != wire.BlockHash {
		t.Fatalf("RPC and direct canonical state must retain the advertised block and empty root: %v", err)
	}
	t.Log("actual_catalyst_empty_root_accepted=true original_block_hash_preserved=true canonical_header_verified=true")
}
