package jwtchain

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/picatz/jose/internal/base64url"
	"github.com/picatz/jose/internal/strictjson"
	"github.com/picatz/jose/pkg/header"
	"github.com/picatz/jose/pkg/jwa"
	"github.com/picatz/jose/pkg/jws"
	"github.com/picatz/jose/pkg/jwt"
	"github.com/picatz/jose/pkg/ni"
)

// Names this package defines.
const (
	// Type is the "typ" header of every link.
	Type = "chain+jwt"
	// HeaderParentHash ("prh") is the link header holding the ni URI of its
	// parent token. It is always listed in "crit".
	HeaderParentHash = "prh"
	// HeaderParentToken ("prt") is the link header that embeds the parent
	// token itself; see [Embed].
	HeaderParentToken = "prt"
	// ClaimCaveats ("cav") lists caveats: conditions, as strings, that a
	// verifier must accept for the chain to verify. See [Policy.Caveat].
	ClaimCaveats = "cav"
	// Separator joins the tokens of a chain, root first.
	Separator = "~"
)

// Bounds that a zero [Limits] applies. They keep a hostile chain from
// costing more than a bounded number of signature checks and bytes.
const (
	// DefaultMaxLinks is the most links a chain may hold after its root.
	DefaultMaxLinks = 8
	// DefaultMaxSize is the most bytes a chain may occupy in its
	// [Chain.String] form.
	DefaultMaxSize = 64 << 10
)

// Limits bounds the chains a [Policy] accepts, [Derive] produces and
// [Chain.Inspect] reads. The zero value applies the defaults, which are
// secure, so set a field only to tighten (or deliberately loosen) one.
type Limits struct {
	// MaxLinks is the most links a chain may hold after its root; zero (or
	// negative) means [DefaultMaxLinks].
	MaxLinks int
	// MaxSize is the most bytes a chain may occupy, as [Chain.String]
	// returns it; zero (or negative) means [DefaultMaxSize].
	MaxSize int
	// Algorithms lists the link signature algorithms accepted; nil means
	// [DefaultAlgorithms]. Symmetric algorithms and "none" are always
	// refused for links, whatever is listed. The root's algorithm is not
	// governed here; see [Policy.Root].
	Algorithms []jwa.Algorithm
}

func (l Limits) maxLinks() int { return orDefault(l.MaxLinks, DefaultMaxLinks) }
func (l Limits) maxSize() int  { return orDefault(l.MaxSize, DefaultMaxSize) }
func (l Limits) algorithms() []jwa.Algorithm {
	if l.Algorithms == nil {
		return DefaultAlgorithms
	}
	return l.Algorithms
}

func orDefault(n, fallback int) int {
	if n <= 0 {
		return fallback
	}
	return n
}

var (
	// ErrFormat means the input is not a well-formed chain.
	ErrFormat = errors.New("jwtchain: malformed chain")
	// ErrVerification means a chain is well formed but does not verify.
	ErrVerification = errors.New("jwtchain: chain does not verify")
	// ErrBroadens means a link claims more than its parent allows. It also
	// matches [ErrVerification].
	ErrBroadens = fmt.Errorf("%w: a link broadens its parent", ErrVerification)
	// ErrCaveat means the verifier did not accept a caveat. It also matches
	// [ErrVerification].
	ErrCaveat = fmt.Errorf("%w: caveat not satisfied", ErrVerification)
	// ErrBearer means the chain binds no holder and [Policy.AllowBearer] is
	// not set. It also matches [ErrVerification].
	ErrBearer = fmt.Errorf("%w: bearer chain", ErrVerification)
)

// Chain is a parsed chain: a root token and the links derived from it, in
// order. Parsing checks structure and digests only; use a [Policy] to
// verify signatures, narrowing and time.
type Chain struct {
	tokens []*token // root first
}

// token is one compact JWS in a chain.
type token struct {
	raw            string
	signature      *jws.Signature
	claims         jwt.ClaimsSet
	parent         *ni.URI // nil for the root
	embeddedParent string  // validated "prt", empty when absent
}

// Parse parses a chain in any of its forms: a bare root, tokens joined by
// [Separator], a link that embeds its ancestors, or a mix. It applies
// [DefaultMaxLinks] and [DefaultMaxSize]; use [Limits.Parse] to choose
// others. Parsing checks structure and digests only, never signatures.
func Parse(input string) (*Chain, error) {
	return Limits{}.Parse(input)
}

// Parse is [Parse] under l's MaxLinks and MaxSize.
func (l Limits) Parse(input string) (*Chain, error) {
	return parse(input, l.maxLinks(), l.maxSize())
}

// check refuses a chain over the limits.
func (l Limits) check(c *Chain) error {
	if c.Links() > l.maxLinks() {
		return fmt.Errorf("%w: more than %d links", ErrFormat, l.maxLinks())
	}
	if len(c.String()) > l.maxSize() {
		return fmt.Errorf("%w: larger than %d bytes", ErrFormat, l.maxSize())
	}
	return nil
}

func parse(input string, maxLinks, maxSize int) (*Chain, error) {
	if len(input) == 0 || len(input) > maxSize {
		return nil, fmt.Errorf("%w: must be between 1 and %d bytes", ErrFormat, maxSize)
	}
	pending := strings.Split(input, Separator)
	if len(pending) > maxLinks+1 {
		return nil, fmt.Errorf("%w: more than %d links", ErrFormat, maxLinks)
	}
	current := pending[len(pending)-1]
	pending = pending[:len(pending)-1]

	// Walk from the leaf toward the root, taking each parent from the
	// link's own "prt" or else from the token before it.
	var reversed []*token
	for {
		if len(reversed) > maxLinks {
			return nil, fmt.Errorf("%w: more than %d links", ErrFormat, maxLinks)
		}
		t, err := parseToken(current)
		if err != nil {
			return nil, err
		}
		reversed = append(reversed, t)
		if t.parent == nil {
			break
		}
		var parent string
		switch {
		case t.embeddedParent != "":
			parent = t.embeddedParent
			// A presenter may send an embedded parent again; it must be
			// the same token.
			if n := len(pending); n > 0 && pending[n-1] == parent {
				pending = pending[:n-1]
			}
		case len(pending) == 0:
			return nil, fmt.Errorf("%w: a link's parent is missing", ErrFormat)
		default:
			parent, pending = pending[len(pending)-1], pending[:len(pending)-1]
		}
		if !t.parent.Matches([]byte(parent)) {
			return nil, fmt.Errorf("%w: a link does not match its parent's digest", ErrFormat)
		}
		current = parent
	}
	if len(pending) > 0 {
		return nil, fmt.Errorf("%w: tokens precede the root", ErrFormat)
	}
	slices.Reverse(reversed)
	return &Chain{tokens: reversed}, nil
}

func parseToken(raw string) (*token, error) {
	if !canonical(raw) {
		return nil, fmt.Errorf("%w: a token is not in canonical unpadded base64url", ErrFormat)
	}
	signature, err := jws.ParseCritical(raw, HeaderParentHash)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	claims, err := decodeClaims(signature.Payload)
	if err != nil {
		return nil, err
	}
	t := &token{raw: raw, signature: signature, claims: claims}
	h := signature.Header
	typ, _ := h[header.Type].(string)
	value, isLink := h[HeaderParentHash]
	if !isLink {
		if h.Has(HeaderParentToken) || strings.EqualFold(typ, Type) {
			return nil, fmt.Errorf("%w: a %q token without %q", ErrFormat, Type, HeaderParentHash)
		}
		return t, nil
	}
	if !strings.EqualFold(typ, Type) {
		return nil, fmt.Errorf("%w: a link's %q must be %q", ErrFormat, header.Type, Type)
	}
	if !listsCritical(h, HeaderParentHash) {
		return nil, fmt.Errorf("%w: %q must be listed in %q", ErrFormat, HeaderParentHash, header.Critical)
	}
	uri, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("%w: %q must be a string", ErrFormat, HeaderParentHash)
	}
	parent, err := ni.Parse(uri)
	if err != nil {
		return nil, fmt.Errorf("%w: %q: %v", ErrFormat, HeaderParentHash, err)
	}
	if !slices.Contains([]crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}, parent.Hash) {
		return nil, fmt.Errorf("%w: %q must use sha-256, sha-384 or sha-512", ErrFormat, HeaderParentHash)
	}
	t.parent = &parent
	if embedded, ok := h[HeaderParentToken]; ok {
		s, ok := embedded.(string)
		if !ok || s == "" || strings.Contains(s, Separator) {
			return nil, fmt.Errorf("%w: %q must be one compact token", ErrFormat, HeaderParentToken)
		}
		t.embeddedParent = s
	}
	return t, nil
}

// canonical reports whether every segment of a compact JWS is unpadded
// base64url that re-encodes to itself, so a token has one spelling. (An
// ECDSA signature still has two valid values; name tokens by "jti", not
// by their bytes.)
func canonical(raw string) bool {
	for segment := range strings.SplitSeq(raw, ".") {
		if segment == "" {
			continue
		}
		decoded, err := base64url.Decode(segment)
		if err != nil {
			return false
		}
		if base64url.Encode(decoded) != segment {
			return false
		}
	}
	return true
}

func listsCritical(h header.Parameters, name string) bool {
	crit, _ := h[header.Critical].([]any)
	return slices.Contains(crit, any(name))
}

// decodeClaims decodes a JWT claims set, refusing invalid UTF-8, duplicate
// names and trailing data, and keeping numbers as [json.Number].
func decodeClaims(payload []byte) (jwt.ClaimsSet, error) {
	if !utf8.Valid(payload) {
		return nil, fmt.Errorf("%w: claims are not valid UTF-8", ErrFormat)
	}
	if err := strictjson.CheckDuplicates(payload); err != nil {
		return nil, fmt.Errorf("%w: claims: %v", ErrFormat, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var claims jwt.ClaimsSet
	if err := decoder.Decode(&claims); err != nil || claims == nil {
		return nil, fmt.Errorf("%w: claims are not a JSON object", ErrFormat)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%w: trailing data after claims", ErrFormat)
	}
	return claims, nil
}

// String returns the chain in its shortest self-contained form: the tokens
// joined by [Separator], leaving out any parent its child embeds. A chain
// whose every link embeds its parent is a single token.
func (c *Chain) String() string {
	var parts []string
	for i, t := range c.tokens {
		if i+1 < len(c.tokens) && c.tokens[i+1].embeddedParent != "" {
			continue
		}
		parts = append(parts, t.raw)
	}
	return strings.Join(parts, Separator)
}

// Tokens returns every token in the chain, root first, each in its
// compact serialization.
func (c *Chain) Tokens() []string {
	tokens := make([]string, len(c.tokens))
	for i, t := range c.tokens {
		tokens[i] = t.raw
	}
	return tokens
}

// Root returns the root token.
func (c *Chain) Root() string { return c.tokens[0].raw }

// Leaf returns the last token. It is self-contained only when it embeds
// its ancestors; otherwise present [Chain.String].
func (c *Chain) Leaf() string { return c.tokens[len(c.tokens)-1].raw }

// Links returns how many links follow the root.
func (c *Chain) Links() int { return len(c.tokens) - 1 }

// Inspect reports what the chain would grant, checking each link's
// signature and narrowing against its parent but not the root, whose
// signature needs the issuer's key, nor time, audience or caveats. Use it
// to show or plan a chain, such as before [Derive]; never to authorize.
// Authorize with [Policy.Verify]. It applies [DefaultAlgorithms]; use
// [Limits.Inspect] to choose others.
func (c *Chain) Inspect() (*Grant, error) {
	return Limits{}.Inspect(c)
}

// Inspect is [Chain.Inspect] under l: it refuses a chain over l's MaxLinks
// or MaxSize and accepts link signatures only with l's Algorithms.
func (l Limits) Inspect(c *Chain) (*Grant, error) {
	if c == nil || len(c.tokens) == 0 {
		return nil, fmt.Errorf("%w: empty chain", ErrFormat)
	}
	if err := l.check(c); err != nil {
		return nil, err
	}
	root := c.tokens[0].claims
	s, err := rootState(root)
	if err != nil {
		return nil, err
	}
	for _, link := range c.tokens[1:] {
		if err := s.apply(link, l.algorithms()); err != nil {
			return nil, err
		}
	}
	return s.grant(c, root), nil
}
