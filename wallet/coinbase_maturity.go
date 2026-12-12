package wallet

import (
	"math"
	"sort"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcwallet/chain"
)

// coinbaseMaturity returns the depth a coinbase output mined at height must
// reach before the wallet offers it for spending or counts it as spendable,
// when the end height of the long maturity is not known: never shallower than
// the rule with an end height.
//
// Upstream reads chaincfg.Params.CoinbaseMaturity, one depth for every
// coinbase. On the Bitcoin BLAKE2b chain the depth depends on where the
// coinbase was mined (Bitcoin Knots: 6480 blocks before 979919, 25920 from
// it, and 100 again once RDTS has expired), so this asks the chain parameters
// of the btcd fork the wallet is built against, and never answers less than
// CoinbaseMaturity.
func coinbaseMaturity(params *chaincfg.Params, height int32) int32 {
	return coinbaseMaturityWithEnd(params, height, math.MaxInt32)
}

// coinbaseMaturityWithEnd is coinbaseMaturity given the end height of the long
// maturity: the first block whose parent's median time past has reached the
// RDTS expiry, math.MaxInt32 while there is none. A coinbase mined at or above
// it needs CoinbaseMaturity again.
func coinbaseMaturityWithEnd(params *chaincfg.Params, height,
	end int32) int32 {

	maturity := params.RelayCoinbaseMaturityWithEnd(height, end)
	if base := int32(params.CoinbaseMaturity); base > maturity {
		maturity = base
	}

	return maturity
}

// CoinbaseMaturity returns the depth a coinbase output mined at height must
// reach before the wallet offers it, on the chain the wallet follows: once the
// wallet has found where the long maturity ended, a coinbase mined from there
// on needs only CoinbaseMaturity. Every place the wallet decides whether a
// coinbase is spendable asks this, so they agree.
func (w *Wallet) CoinbaseMaturity(height int32) int32 {
	return coinbaseMaturityWithEnd(
		w.chainParams, height, w.coinbaseEnd.endHeight(),
	)
}

// maxBlockTimeAhead is how far ahead of the time a node accepts a block's
// timestamp to be.
const maxBlockTimeAhead = 2 * time.Hour

// coinbaseMaturityEnd caches the end height of the long coinbase maturity on
// the chain the wallet follows. Zero means not known, which every reader takes
// as not reached: the deeper answer, so a wrong or missing value only holds
// coins longer.
type coinbaseMaturityEnd struct {
	height atomic.Int32

	// generation changes with every disconnected block, so a search that
	// ran across a reorg doesn't store what it found.
	generation atomic.Uint64

	searching atomic.Bool
}

func (c *coinbaseMaturityEnd) endHeight() int32 {
	if h := c.height.Load(); h > 0 {
		return h
	}

	return math.MaxInt32
}

// forget drops the end height after a reorg; the next block finds it again.
func (c *coinbaseMaturityEnd) forget() {
	c.generation.Add(1)
	c.height.Store(0)
}

// refreshCoinbaseMaturityEnd looks for the end height of the long maturity
// when it isn't known yet and the chain may have reached it, given the tip's
// height and time. It returns at once; the search, a binary search over
// header times through the chain backend, runs on its own and stores what it
// finds. Before the RDTS expiry it does nothing at all.
func (w *Wallet) refreshCoinbaseMaturityEnd(tip int32, tipTime time.Time) {
	params := w.chainParams
	c := &w.coinbaseEnd
	if !params.CoinbaseMaturityEndsAtRdtsExpiry() || c.height.Load() > 0 {
		return
	}

	// The tip's median time past is the time of one of the last eleven
	// blocks, none of which was accepted more than maxBlockTimeAhead
	// ahead of its time. With the tip's own time this far before the
	// expiry, a search would almost certainly find nothing, so it waits;
	// skipping one only keeps coins held longer. This also keeps a resync
	// of old blocks from searching at each of them.
	if tipTime.Add(maxBlockTimeAhead).Before(params.RdtsExpiryTime) {
		return
	}

	chainClient, err := w.requireChainClient()
	if err != nil {
		return
	}
	if !c.searching.CompareAndSwap(false, true) {
		return
	}
	generation := c.generation.Load()

	// Not tied to the wallet's wait group: a chain backend that stops
	// answering must not hold up the wallet's shutdown.
	go func() {
		defer c.searching.Store(false)

		end, err := params.CoinbaseMaturityEndHeight(
			tip, func(height int32) (time.Time, error) {
				return medianTimePast(chainClient, height)
			},
		)
		if err != nil {
			log.Debugf("Unable to find the coinbase maturity "+
				"end height: %v", err)
			return
		}
		if end == math.MaxInt32 {
			return
		}

		select {
		case <-w.quitChan():
			return
		default:
		}

		// Only if no block was disconnected meanwhile.
		if c.generation.Load() != generation {
			return
		}
		if c.height.CompareAndSwap(0, end) {
			log.Infof("RDTS has expired: coinbases mined from "+
				"block %d on are spendable after %d blocks",
				end, params.CoinbaseMaturity)
		}
	}()
}

// medianTimePastWindow is the number of blocks, ending at the one asked
// about, whose times the median time past is taken over.
const medianTimePastWindow = 11

// medianTimePast returns the median time past of the block at height on the
// chain backend's chain: the median of its time and those of up to ten blocks
// before it, as btcd and Bitcoin Knots compute it.
func medianTimePast(chainClient chain.Interface,
	height int32) (time.Time, error) {

	var times []int64
	for h := height; h >= 0 && h > height-medianTimePastWindow; h-- {
		hash, err := chainClient.GetBlockHash(int64(h))
		if err != nil {
			return time.Time{}, err
		}
		header, err := chainClient.GetBlockHeader(hash)
		if err != nil {
			return time.Time{}, err
		}
		times = append(times, header.Timestamp.Unix())
	}

	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })

	return time.Unix(times[len(times)/2], 0), nil
}
