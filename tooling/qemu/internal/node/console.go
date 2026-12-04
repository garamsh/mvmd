package node

import "strings"

// Has reports whether the console, so far, has one line with every fragment in order.
func (n *Node) Has(fragments ...string) bool { return hasLine(n.Console(), fragments) }

// HasAfter reports whether the console after byte offset from has one line with every fragment in
// order. It limits the search to output written after a known point, so a check for "X was not
// removed" does not match a removal from an earlier pass.
func (n *Node) HasAfter(from int, fragments ...string) bool {
	return hasLine(writtenAfter(n.Console(), from), fragments)
}

// writtenAfter returns the lines of the console after byte offset from that init wrote live,
// without its re-print blocks: a re-print after from carries lines written before it.
func writtenAfter(cons string, from int) string {
	var out strings.Builder
	inBlock := false
	start := 0
	for _, line := range strings.SplitAfter(cons, "\n") {
		end := start + len(line)
		marker := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(marker, "NARU-LOG-BEGIN "):
			inBlock = true
		case strings.HasPrefix(marker, "NARU-LOG-END "):
			inBlock = false
		case !inBlock && end > from:
			out.WriteString(line[max(0, from-start):])
		}
		start = end
	}
	return out.String()
}
