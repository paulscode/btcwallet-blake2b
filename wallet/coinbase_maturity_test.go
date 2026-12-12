package wallet

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	"github.com/stretchr/testify/require"
)

// TestCoinbaseMaturityByHeight checks that the wallet holds a coinbase for the
// depth its own height calls for: on mainnet 6480 blocks before 979919 and
// 25920 from it (Bitcoin Knots 29.4.3), and CoinbaseMaturity on a network with
// no such rule.
func TestCoinbaseMaturityByHeight(t *testing.T) {
	t.Parallel()

	main := &chaincfg.MainNetParams
	require.EqualValues(t, 6480, coinbaseMaturity(main, 961640))
	require.EqualValues(t, 6480, coinbaseMaturity(main, 979918))
	require.EqualValues(t, 25920, coinbaseMaturity(main, 979919))

	require.EqualValues(t, 100, coinbaseMaturity(
		&chaincfg.RegressionNetParams, 979919,
	))

	// Never less than CoinbaseMaturity, however the params were set.
	raised := chaincfg.RegressionNetParams
	raised.CoinbaseMaturity = 500
	require.EqualValues(t, 500, coinbaseMaturity(&raised, 1))
}

// timedChain is a chain backend whose block at height h has times[h].
type timedChain struct {
	*mockChainClient
	times []int64
}

func (c *timedChain) GetBlockHash(height int64) (*chainhash.Hash, error) {
	if height < 0 || height >= int64(len(c.times)) {
		return nil, errors.New("no such block")
	}
	return &chainhash.Hash{byte(height), byte(height >> 8)}, nil
}

func (c *timedChain) GetBlockHeader(hash *chainhash.Hash) (*wire.BlockHeader,
	error) {

	h := int(hash[0]) | int(hash[1])<<8
	return &wire.BlockHeader{Timestamp: time.Unix(c.times[h], 0)}, nil
}

// TestCoinbaseMaturityAfterRdts checks the wallet's whole path once RDTS has
// expired: it finds the first block whose parent's median time past reached
// the expiry, from the chain backend's headers, and from there on holds a
// coinbase only CoinbaseMaturity; before it, and before the search has run,
// the rolling rule's depth.
func TestCoinbaseMaturityAfterRdts(t *testing.T) {
	t.Parallel()

	// Mainnet's rule, scaled down: the rolling rule from block 10, ending
	// when a parent's median time past reaches the expiry.
	params := chaincfg.MainNetParams
	params.CoinbaseMaturityLongStartHeight = 0
	params.CoinbaseMaturityLongEnforceHeight = 0
	params.CoinbaseMaturityLongReleaseHeight = 0
	params.CoinbaseMaturityRollingStartHeight = 10
	params.CoinbaseMaturityRolling = 500

	// A block every ten minutes from t0; expiry at block 100's time, so
	// block 105 is the first whose median time past reaches it, and the end
	// height is 106.
	const t0 = 1_800_000_000
	times := make([]int64, 300)
	for h := range times {
		times[h] = t0 + int64(h)*600
	}
	params.RdtsExpiryTime = time.Unix(times[100], 0)

	mtp, err := medianTimePast(&timedChain{&mockChainClient{}, times}, 105)
	require.NoError(t, err)
	require.Equal(t, time.Unix(times[100], 0), mtp)

	w := &Wallet{
		chainParams: &params,
		chainClient: &timedChain{&mockChainClient{}, times},
		quit:        make(chan struct{}),
	}

	// Not known yet: every coinbase from 10 on is held the long depth.
	require.EqualValues(t, 500, w.CoinbaseMaturity(200))

	// A tip well before the expiry doesn't search.
	w.refreshCoinbaseMaturityEnd(50, time.Unix(times[50], 0))
	require.EqualValues(t, math.MaxInt32, w.coinbaseEnd.endHeight())

	// A tip past it does, on its own.
	w.refreshCoinbaseMaturityEnd(250, time.Unix(times[250], 0))
	require.Eventually(t, func() bool {
		return w.coinbaseEnd.endHeight() == 106
	}, 5*time.Second, 10*time.Millisecond)

	require.EqualValues(t, 500, w.CoinbaseMaturity(105))
	require.EqualValues(t, 100, w.CoinbaseMaturity(106))
	require.EqualValues(t, 100, w.CoinbaseMaturity(200))

	// The wallet's own chain still runs through block 105, the one the end
	// was found after: kept. A different block there: forgotten. No block
	// recorded there (a wallet born later): kept.
	same := func(int32) (*chainhash.Hash, error) {
		return &chainhash.Hash{105, 0}, nil
	}
	other := func(int32) (*chainhash.Hash, error) {
		return &chainhash.Hash{0xee}, nil
	}
	missing := func(int32) (*chainhash.Hash, error) {
		return nil, errors.New("not recorded")
	}
	w.coinbaseEnd.checkAnchor(same)
	w.coinbaseEnd.checkAnchor(missing)
	require.EqualValues(t, 106, w.coinbaseEnd.endHeight())
	w.coinbaseEnd.checkAnchor(other)
	require.EqualValues(t, math.MaxInt32, w.coinbaseEnd.endHeight())
	w.refreshCoinbaseMaturityEnd(250, time.Unix(times[250], 0))
	require.Eventually(t, func() bool {
		return w.coinbaseEnd.endHeight() == 106
	}, 5*time.Second, 10*time.Millisecond)

	// A search that started before a forget can't store, even if it gets
	// to it after the forget has finished.
	gen := w.coinbaseEnd.currentGeneration()
	w.coinbaseEnd.forget()
	require.False(t, w.coinbaseEnd.store(gen, 106, chainhash.Hash{105, 0}))
	require.EqualValues(t, math.MaxInt32, w.coinbaseEnd.endHeight())
	require.True(t, w.coinbaseEnd.store(
		w.coinbaseEnd.currentGeneration(), 106, chainhash.Hash{105, 0},
	))

	// A reorg forgets it: the long depth again until it is found anew.
	w.coinbaseEnd.forget()
	require.EqualValues(t, 500, w.CoinbaseMaturity(200))
	w.refreshCoinbaseMaturityEnd(251, time.Unix(times[251], 0))
	require.Eventually(t, func() bool {
		return w.coinbaseEnd.endHeight() == 106
	}, 5*time.Second, 10*time.Millisecond)

	// A search that a reorg overtakes stores nothing: the backend stalls
	// mid-search, a block is disconnected, then it answers.
	release := make(chan struct{})
	stalled := &stallingChain{timedChain{&mockChainClient{}, times},
		release}
	slow := &Wallet{chainParams: &params, chainClient: stalled,
		quit: make(chan struct{})}
	slow.refreshCoinbaseMaturityEnd(250, time.Unix(times[250], 0))
	require.Eventually(t, slow.coinbaseEnd.searching.Load,
		5*time.Second, time.Millisecond)
	slow.coinbaseEnd.forget()
	close(release)
	require.Eventually(t, func() bool {
		return !slow.coinbaseEnd.searching.Load()
	}, 5*time.Second, 10*time.Millisecond)
	require.EqualValues(t, math.MaxInt32, slow.coinbaseEnd.endHeight())

	// A block that arrives during a search a reorg then overtakes gets a
	// search of its own when that one ends, rather than waiting for the
	// next block.
	release2 := make(chan struct{})
	stalled2 := &stallingChain{timedChain{&mockChainClient{}, times},
		release2}
	again := &Wallet{chainParams: &params, chainClient: stalled2,
		quit: make(chan struct{})}
	again.refreshCoinbaseMaturityEnd(250, time.Unix(times[250], 0))
	require.Eventually(t, again.coinbaseEnd.searching.Load,
		5*time.Second, time.Millisecond)
	again.coinbaseEnd.forget()
	again.refreshCoinbaseMaturityEnd(251, time.Unix(times[251], 0))
	close(release2)
	require.Eventually(t, func() bool {
		return again.coinbaseEnd.endHeight() == 106
	}, 5*time.Second, 10*time.Millisecond)

	// No end on a network without the rule.
	plain := &Wallet{chainParams: &chaincfg.RegressionNetParams,
		chainClient: &timedChain{&mockChainClient{}, times},
		quit:        make(chan struct{})}
	plain.refreshCoinbaseMaturityEnd(250, time.Unix(times[250], 0))
	require.EqualValues(t, 100, plain.CoinbaseMaturity(200))
	require.EqualValues(t, math.MaxInt32, plain.coinbaseEnd.endHeight())
}

// stallingChain answers headers only once release is closed.
type stallingChain struct {
	timedChain
	release chan struct{}
}

func (c *stallingChain) GetBlockHeader(hash *chainhash.Hash) (
	*wire.BlockHeader, error) {

	<-c.release
	return c.timedChain.GetBlockHeader(hash)
}
