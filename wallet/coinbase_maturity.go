package wallet

import (
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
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
// the chain the wallet follows, with the hash of the block before it. Zero
// means not known, which every reader takes as not reached: the deeper
// answer, so a missing value only holds coins longer.
type coinbaseMaturityEnd struct {
	// height is read without the lock on every spendability decision;
	// it is written only with mu held.
	height atomic.Int32

	mu sync.Mutex

	// anchor is the hash of the block at height-1, the last one whose
	// parent's median time past was before the expiry, on the chain the
	// end was found on. A wallet whose own block there differs has moved
	// to another chain, and the end is found again.
	anchor chainhash.Hash

	// generation changes with every forget, so a search that ran across
	// one doesn't store what it found.
	generation uint64

	// searching is set while a search runs (with mu held). again asks it
	// to be followed by another, from the tip of a block that arrived
	// meanwhile (againTip, againTime): a search a reorg overtakes stores
	// nothing, and the end would otherwise stay unknown until the next
	// block. One lock for all of them, so no request is lost between a
	// search ending and a block arriving.
	searching bool
	again     bool
	againTip  int32
	againTime time.Time
}

// begin starts a search unless one is running, in which case it asks for
// another from this tip once that one ends. It reports whether to search.
func (c *coinbaseMaturityEnd) begin(tip int32, tipTime time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.searching {
		c.again, c.againTip, c.againTime = true, tip, tipTime
		return false
	}
	c.searching = true

	return true
}

// finish ends a search, and returns the tip to search from again if a block
// asked meanwhile.
func (c *coinbaseMaturityEnd) finish() (int32, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.searching = false
	again := c.again
	c.again = false

	return c.againTip, c.againTime, again
}

// isSearching reports whether a search is running.
func (c *coinbaseMaturityEnd) isSearching() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.searching
}

func (c *coinbaseMaturityEnd) endHeight() int32 {
	if h := c.height.Load(); h > 0 {
		return h
	}

	return math.MaxInt32
}

// forget drops the end height after a reorg or a rollback; a later block
// finds it again.
func (c *coinbaseMaturityEnd) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.generation++
	c.height.Store(0)
}

// currentGeneration returns the generation a search starts in.
func (c *coinbaseMaturityEnd) currentGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.generation
}

// store records an end height found by a search that started in generation,
// unless something was forgotten since. It reports whether it stored it.
func (c *coinbaseMaturityEnd) store(generation uint64, end int32,
	anchor chainhash.Hash) bool {

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.generation != generation || c.height.Load() != 0 {
		return false
	}
	c.anchor = anchor
	c.height.Store(end)

	return true
}

// checkAnchor forgets the end height when the wallet's own block before it
// is not the one it was found after: blockHash returns the wallet's block
// hash at a height. The wallet keeps hashes only for its last MaxReorgDepth
// blocks and from its birthday, so a while after the end, or in a wallet
// born after it, there is no hash to compare and the end height is kept;
// disconnected blocks and rollbacks still drop it, and a chain switch deeper
// than that window is one syncWithChain can't follow either.
func (c *coinbaseMaturityEnd) checkAnchor(
	blockHash func(height int32) (*chainhash.Hash, error)) {

	end := c.height.Load()
	if end <= 0 {
		return
	}
	c.mu.Lock()
	anchor := c.anchor
	c.mu.Unlock()

	hash, err := blockHash(end - 1)
	if err == nil && hash != nil && *hash != anchor {
		c.forget()
	}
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

	// Wait for a tip whose own time is close to the expiry. Before that
	// a search would find nothing, and skipping one only keeps coins held
	// longer. This also keeps a resync of old blocks from searching at
	// each of them.
	if tipTime.Add(maxBlockTimeAhead).Before(params.RdtsExpiryTime) {
		return
	}

	chainClient, err := w.requireChainClient()
	if err != nil {
		return
	}
	if !c.begin(tip, tipTime) {
		return
	}
	generation := c.currentGeneration()

	// Not tied to the wallet's wait group: a chain backend that stops
	// answering must not hold up the wallet's shutdown.
	go func() {
		defer func() {
			// A block came in meanwhile: look again from its
			// tip.
			if tip, tipTime, again := c.finish(); again {
				w.refreshCoinbaseMaturityEnd(tip, tipTime)
			}
		}()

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
		anchor, err := chainClient.GetBlockHash(int64(end - 1))
		if err != nil {
			return
		}

		select {
		case <-w.quitChan():
			return
		default:
		}

		if c.store(generation, end, *anchor) {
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
