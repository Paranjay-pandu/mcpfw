// Package tokens estimates how much of an agent's context a tool definition
// takes. It uses the common rule of thumb of about four characters of JSON per
// token; real tokenizers differ by model, so treat the numbers as estimates.
package tokens

import "encoding/json"

// Estimate returns the approximate token count of a JSON value.
func Estimate(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return (len(b) + 3) / 4
}
