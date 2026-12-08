// Package topiccache maps topic tokens back to topic names on the edge.
//
// The edge learns a pair each time it opens or seals a message. The map is
// saved sealed (envelope.SealState), so the state file shows nothing to a
// reader without the key.
package topiccache

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sync"

	"github.com/kfet/zulip-seal/envelope"
	"github.com/kfet/zulip-seal/internal/atomicfile"
)

const label = "topics"

// Cache is safe for concurrent use.
type Cache struct {
	mu    sync.RWMutex
	names map[string]string
	dirty bool
}

// New returns an empty cache.
func New() *Cache { return &Cache{names: map[string]string{}} }

// Put records that token stands for name.
func (c *Cache) Put(token, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.names[token] != name {
		c.names[token] = name
		c.dirty = true
	}
}

// Name returns the name for token.
func (c *Cache) Name(token string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n, ok := c.names[token]
	return n, ok
}

// Load reads a sealed cache from path. A missing file gives an empty cache.
func Load(path string, k *envelope.Keyring) (*Cache, error) {
	c := New()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	pt, err := k.OpenState(label, string(b))
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	if err := json.Unmarshal(pt, &c.names); err != nil {
		return nil, err
	}
	return c, nil
}

// Save writes the cache to path when it changed since the last save. The
// write is atomic.
func (c *Cache) Save(path string, k *envelope.Keyring) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.dirty {
		return nil
	}
	pt, _ := json.Marshal(c.names)
	sealed := k.SealState(label, pt)
	clear(pt)
	if err := atomicfile.Write(path, []byte(sealed)); err != nil {
		return err
	}
	c.dirty = false
	return nil
}
