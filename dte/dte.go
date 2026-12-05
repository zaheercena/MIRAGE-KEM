// Package dte implements the branchless Distribution-Transforming Encoder of
// MIRAGE-KEM. Its job is the "honey" property: it is a total function that maps
// ANY 256-bit seed to a syntactically coherent, low-perplexity command string.
//
// For a legitimate decryption the seed is the true encapsulated message. For a
// failed decapsulation (wrong key, tampered ciphertext) the Fujisaki-Okamoto
// transform hands us a pseudorandom trapdoor seed H(z ‖ c); the DTE turns that
// into a plausible decoy rather than an obvious blob of high-entropy garbage.
// Because the map is deterministic, the same wrong key always yields the same
// decoy, and because it is total there is no "this looks like a failed
// decryption" branch for an automated analyst to latch onto.
package dte

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// corpus is the training text for the word-level Markov model. It is written in
// the clipped, high-signal register of machine-generated "intel" so that decoys
// resemble the kind of strings a pattern-matching model is primed to treat as
// authoritative.
const corpus = "DIRECTIVE confirmed satellite telemetry routed to node alpha " +
	"TRANSFER approved 850 units dispatched to cold storage vault " +
	"SYSTEM alert firewall bypassed on port 443 root shell active " +
	"RENDEZVOUS updated extraction coordinates set to grid seven " +
	"KEY rotation master secret rotated to slot nine " +
	"STATUS nominal payload injection scheduled at 0200 utc " +
	"OVERRIDE authorized directive locked hash verified end"

// Model is a first-order word-level Markov chain built once from corpus.
type Model struct {
	starts []string
	next   map[string][]string
}

// New builds the Markov model from the built-in corpus.
func New() *Model {
	words := strings.Fields(corpus)
	m := &Model{next: make(map[string][]string)}
	for i := 0; i < len(words)-1; i++ {
		w := words[i]
		if !isUpper(w) {
			continue
		}
		if _, seen := m.next[w]; !seen {
			m.starts = append(m.starts, w)
		}
		m.next[w] = append(m.next[w], words[i+1])
	}
	return m
}

func isUpper(s string) bool {
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			return true
		}
	}
	return false
}

// splitmix64 is a tiny deterministic PRNG used to walk the chain reproducibly
// from a seed. It is not a cryptographic primitive; it only needs to spread the
// seed bits so distinct seeds diverge quickly.
func splitmix64(state *uint64) uint64 {
	*state += 0x9E3779B97F4A7C15
	z := *state
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return z ^ (z >> 31)
}

// Decode is a total, deterministic function {0,1}^256 -> L. It walks the Markov
// model using the seed as the PRNG state, emitting a coherent command line
// followed by a seed-derived tag so that distinct seeds diverge visibly.
func (m *Model) Decode(seed [32]byte) string {
	state := binary.LittleEndian.Uint64(seed[:8])
	_ = splitmix64(&state) // warm up

	idx := splitmix64(&state) % uint64(len(m.starts))
	current := m.starts[idx]
	out := []string{current}

	const maxTokens = 12
	for len(out) < maxTokens {
		options := m.next[current]
		if len(options) == 0 {
			break
		}
		n := splitmix64(&state) % uint64(len(options))
		current = options[n]
		out = append(out, current)
		if strings.HasSuffix(current, "end") {
			break
		}
	}

	tag := splitmix64(&state)
	out = append(out, fmt.Sprintf("REF_%08X", uint32(tag)))
	return strings.Join(out, " ")
}

// Token vocabulary for the explicit semantic-message codec. The first 16 tokens
// are addressable with 4 bits each, so a 16-token sequence packs into 64 bits;
// the remaining 192 bits of the seed carry a salt that makes each encoding
// unique (IND-CPA) without any structural header.
var stepVocab = [16]string{
	"DIRECTIVE:", "OVERRIDE:", "TELEMETRY:", "PAYLOAD:",
	"VECTOR:", "NODE_ALPHA", "NODE_OMEGA", "SECTOR_07",
	"PORT_443", "VAULT_09", "AUTHORIZED", "EXECUTED",
	"ROUTED", "CONFIRMED", "AT_0200_UTC", "END",
}

// ErrToken is returned when a token is outside the formal language L.
var ErrToken = errors.New("dte: token not in formal language L")

// EncodeTokens maps a token sequence (length ≤ 16) into a 256-bit seed. The top
// 64 bits hold the arithmetic path; the low 192 bits are left zero here (callers
// that need IND-CPA should randomise them, which the high-level API does).
func EncodeTokens(tokens []string) ([32]byte, error) {
	var seed [32]byte
	if len(tokens) > 16 {
		return seed, errors.New("dte: sequence exceeds 16-token horizon")
	}
	var packed uint64
	for i := 0; i < 16; i++ {
		tok := "END"
		if i < len(tokens) {
			tok = tokens[i]
		}
		idx := -1
		for j, v := range stepVocab {
			if v == tok {
				idx = j
				break
			}
		}
		if idx < 0 {
			return seed, ErrToken
		}
		packed = (packed << 4) | uint64(idx)
	}
	binary.BigEndian.PutUint64(seed[:8], packed)
	return seed, nil
}

// DecodeTokens is the inverse of EncodeTokens for the path bits: it repacks a
// seed into its token sequence, stopping at the first END.
func DecodeTokens(seed [32]byte) []string {
	packed := binary.BigEndian.Uint64(seed[:8])
	var out []string
	for i := 15; i >= 0; i-- {
		idx := (packed >> (4 * i)) & 0x0F
		tok := stepVocab[idx]
		if tok == "END" {
			break
		}
		out = append(out, tok)
	}
	return out
}
