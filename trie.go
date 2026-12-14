package ipfilter

// trieNode is a node of a binary trie.
// The trie is used for the IP whitelist and blacklist.
// See https://en.wikipedia.org/wiki/Trie.
type trieNode struct {
	children [2]*trieNode
	isSubnet bool
}

// rootNode is the root node of a trie.
type rootNode trieNode

// add adds the prefix of ip with the given length in bits to the trie.
// It does nothing if bits is out of range.
// With bits 0 ("<IPv4>/0" or "<IPv6>/0"), it matches all IP addresses.
func (n *rootNode) add(bits int, ip []byte) {
	if bits < 0 || bits > len(ip)*8 {
		return // Invalid bits.
	}

	node := (*trieNode)(n)
	if bits == 0 {
		node.isSubnet = true
		return
	}

	count := 0
Loop:
	for _, b := range ip {
		for i := range 8 { // Loop over 8 bits.
			bit := (b >> (7 - i)) & 1
			if node.children[bit] == nil {
				node.children[bit] = &trieNode{}
			}
			node = node.children[bit]
			if count++; count >= bits {
				break Loop
			}
		}
	}
	node.isSubnet = true
}

// contains reports whether ip matches any prefix in the trie.
func (n *rootNode) contains(ip []byte) bool {
	node := (*trieNode)(n)
	for _, b := range ip {
		for i := range 8 { // Loop over 8 bits.
			if node == nil {
				return false
			}
			if node.isSubnet {
				return true
			}
			bit := (b >> (7 - i)) & 1
			node = node.children[bit]
		}
	}
	return node != nil && node.isSubnet
}
