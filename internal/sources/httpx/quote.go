package httpx

import "strconv"

// QuoteLabel returns s as a double-quoted string literal for a PromQL or
// LogQL label matcher. Backslash, double quote, newline and other control
// characters are escaped, so a hostile value stays inside the quotes.
func QuoteLabel(s string) string { return strconv.Quote(s) }
