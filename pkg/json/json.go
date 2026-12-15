package json

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/kuadrant/authorino/pkg/expressions"

	"github.com/tidwall/gjson"
)

var (
	allCurlyBracesRegex          = regexp.MustCompile("{")
	curlyBracesForModifiersRegex = regexp.MustCompile(`[^@]+@\w+:{`)
)

// JSONProperty represents a name-value pair for a JSON property where the value can be a static value or
// a pattern for a value fetched dynamically from the authorization JSON
type JSONProperty struct {
	Name  string
	Value expressions.Value
}

type JSONValue struct {
	// Static value of the JSON property.
	Static interface{}
	// Resolves the value of the JSON property by fetching the pattern from the authorization JSON.
	Pattern string
}

// ResolveFor resolves a value for a given input JSON.
// For static values, it returns the value right away; for patterns, it magically decides whether to process as a
// simple pattern or as a template that mixes static value with variable placeholders that resolve to patterns.
// In case of a template that mixes no variable placeholder, but it contains nothing but a static string value, users
// should use `JSONValue.Static` instead of `JSONValue.Pattern`.
func (v *JSONValue) ResolveFor(jsonData string) (interface{}, error) {
	return v.resolveForSafe(jsonData), nil
}

func (v *JSONValue) resolveForSafe(jsonData string) interface{} {
	if v.Pattern != "" {
		// If all curly braces in the pattern are for passing arguments to modifiers, then it's likely NOT a template.
		// To be a template, the pattern must contain at least one curly brace delimiting a variable placeholder.
		if v.IsTemplate() {
			return ReplaceJSONPlaceholders(v.Pattern, jsonData)
		} else {
			return gjson.Get(jsonData, v.Pattern).Value()
		}
	} else {
		return v.Static
	}
}

// IsTemplate tells whether a pattern is as a simple pattern or a template that mixes static value with variable
// placeholders that resolve to patterns.
// In case of a template that mixes no variable placeholder, but it contains nothing but a static string value, users
// should use `JSONValue.Static` instead of `JSONValue.Pattern`.
func (v *JSONValue) IsTemplate() bool {
	return len(curlyBracesForModifiersRegex.FindAllStringSubmatch(v.Pattern, -1)) != len(allCurlyBracesRegex.FindAllStringSubmatch(v.Pattern, -1))
}

// UnmashalJSONResponse unmarshalls a generic HTTP response body into a JSON structure.
// Pass optionally a pointer to a byte array to get the raw body of the response object written back.
// When maxResponseBytes > 0, the response body reader is limited to that size to prevent
// unbounded memory consumption from large responses.
func UnmashalJSONResponse(resp *http.Response, v interface{}, b *[]byte, maxResponseBytes ...int64) error {
	var bodyReader io.Reader = resp.Body
	if len(maxResponseBytes) > 0 && maxResponseBytes[0] > 0 {
		bodyReader = io.LimitReader(resp.Body, maxResponseBytes[0])
	}

	// read response body
	body, err := io.ReadAll(bodyReader)
	if err != nil {
		return fmt.Errorf("unable to read response body: %v", err)
	}

	if b != nil {
		*b = body
	}

	// check http status ok
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, body)
	}

	// decode as json and return if ok
	err = json.Unmarshal(body, v)
	if err == nil {
		return nil
	}

	// check json response content type
	ct := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err == nil && mediaType == "application/json" {
		return fmt.Errorf("got Content-Type = application/json, but could not unmarshal as JSON: %v", err)
	}
	return fmt.Errorf("expected Content-Type = application/json, got %q: %v", ct, err)
}

func ReplaceJSONPlaceholders(source string, jsonData string) string {
	var replaced, buffer []byte
	var escaping, insidePlaceholder bool
	var nestedCurlyBraces int

	for _, b := range []byte(source) {
		switch b {
		case 123: // '{'
			if escaping {
				replaced = append(replaced, b)
			} else {
				if insidePlaceholder {
					buffer = append(buffer, b)
					nestedCurlyBraces = nestedCurlyBraces + 1
				} else {
					insidePlaceholder = true
				}
			}
			escaping = false
		case 125: // '}'
			if insidePlaceholder {
				if nestedCurlyBraces > 0 {
					buffer = append(buffer, b)
					nestedCurlyBraces = nestedCurlyBraces - 1
				} else {
					if len(buffer) > 0 {
						replaced = append(replaced, []byte(gjson.Get(jsonData, string(buffer)).String())...)
						buffer = []byte{}
					}
					insidePlaceholder = false
				}
			} else {
				replaced = append(replaced, b)
			}
			escaping = false
		case 92: // '\'
			if insidePlaceholder {
				buffer = append(buffer, b)
			} else {
				if escaping {
					replaced = append(replaced, b)
				}
				escaping = !escaping
			}
		default:
			if insidePlaceholder {
				buffer = append(buffer, b)
			} else {
				replaced = append(replaced, b)
			}
			escaping = false
		}
	}

	return string(replaced)
}

func StringifyJSON(data interface{}) (string, error) {
	_, ok := data.(string)
	if ok {
		return data.(string), nil
	}
	if dataAsJSON, err := json.Marshal(data); err != nil {
		return "", err
	} else {
		return gjson.ParseBytes(dataAsJSON).String(), nil
	}
}

var jsonNumberRegex = regexp.MustCompile(`^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$`)

// parseNumberLiteralPosition parses a JSON number literal into an integer position, exactly.
// It returns -1 for every literal that is not an exact integer within the int64 range (the
// caller's negative bounds check resolves those to null), including non-integral values such as
// 1.5, 1.0000000000000001 and 0.99999999999999999 (all of which round to integers as float64),
// and negative underflow such as -1e-400 (which rounds to negative zero as float64).
// The work is bounded by the length of the literal, request input cost considered: the exponent
// is capped by strconv.Atoi's int range and positions past 19 digits can never fit an int64, so
// huge powers of ten are never materialized (math/big would expand e.g. 1e999999999 into
// gigabytes of digits).
func parseNumberLiteralPosition(raw string) int64 {
	m := jsonNumberRegex.FindStringSubmatch(raw)
	if m == nil {
		return -1
	}

	sign, intDigits, fracDigits, expDigits := m[1], m[2], m[3], m[4]

	exp := 0
	if expDigits != "" {
		// an exponent beyond the int range can never encode a position within the int64 range
		e, err := strconv.Atoi(expDigits)
		if err != nil {
			return -1
		}
		exp = e
	}

	digits := strings.TrimLeft(intDigits+fracDigits, "0")
	if digits == "" {
		// zero in any spelling: 0, 0.000, -0, 0e-3, -0.0 — position zero, not a negative one
		return 0
	}

	// cut can be extreme — e.g. an exponent of -9223372036854775808 (Atoi accepts it, at the
	// very bottom of the int range) — so the scale arithmetic below never negates it: the
	// bounds stays true without wrapping, instead of panicking on a negative slice index. If
	// the subtraction itself wraps, it can only wrap up to near MaxInt, which the positive
	// branch then rejects.
	if cut := exp - len(fracDigits); cut < 0 {
		// negative scale: the cut-off digits must all be zeros for the value to be an exact integer
		if len(digits)+cut < 0 || strings.TrimRight(digits[len(digits)+cut:], "0") != "" {
			return -1
		}
		digits = digits[:len(digits)+cut]
	} else if cut > 0 {
		// positive scale: MaxInt64 has 19 digits, so longer numbers are out of range — never
		// materialize them. cut is checked against 19 first, so an extreme exponent (e.g.
		// 1e9223372036854775807) can neither wrap the length check below nor reach the repeat
		if cut > 19 || len(digits)+cut > 19 {
			return -1
		}
		digits = digits + strings.Repeat("0", cut)
	}

	pos, err := strconv.ParseInt(sign+digits, 10, 64)
	if err != nil {
		return -1
	}
	return pos
}

var extractJSONStr = func(json, arg string) string {
	var sep = " "
	var pos int64 = 0

	if arg != "" {
		gjson.Parse(arg).ForEach(func(key, value gjson.Result) bool {
			switch key.String() {
			case "sep":
				sep = value.String()
			case "pos":
				if value.Type == gjson.Number {
					// Parse the number position from its literal, exactly: gjson's Result.Int()
					// wraps position literals outside the int64 range modulo 2^64 (e.g.
					// -18446744073709551615 wraps to 1), and float64 round-trips would accept
					// non-integral literals that round to an integer (1.0000000000000001) and
					// negative underflow (-1e-400, which is negative, not the zero it rounds to).
					// Non-integral or out-of-range positions resolve to null, via the negative
					// bounds check below.
					pos = parseNumberLiteralPosition(value.Raw)
				} else {
					// non-number positions (e.g. a numeric string) keep the lenient legacy parsing
					pos = value.Int()
				}
			}
			return true
		})
	}

	str := gjson.Parse(json).String()
	parts := strings.Split(str, sep)

	// `pos` must point to an actual part of the split string: out-of-range positions
	// (negative or past the end) resolve to null, rather than panicking on the index.
	// Returned to the caller as "n", which gjson parses as null.
	if pos < 0 || pos >= int64(len(parts)) {
		return "n"
	}

	return wrap(parts[pos])
}

var replaceJSONStr = func(json, arg string) string {
	if arg == "" {
		return json
	}

	var old, new string

	gjson.Parse(arg).ForEach(func(key, value gjson.Result) bool {
		switch key.String() {
		case "old":
			old = value.String()
		case "new":
			new = value.String()
		}
		return true
	})

	str := gjson.Parse(json).String()
	return wrap(strings.ReplaceAll(str, old, new))
}

var caseJSONStr = func(json, arg string) string {
	var convert func(string) string
	switch arg {
	case "upper":
		convert = strings.ToUpper
	case "lower":
		convert = strings.ToLower
	default:
		return json
	}
	if str := gjson.Parse(json); str.Type == gjson.String {
		return wrap(convert(str.String()))
	}
	return convert(json)
}

var base64JSONStr = func(json, arg string) string {
	str := gjson.Parse(json).String()

	switch arg {
	case "encode":
		encoded := base64.StdEncoding.EncodeToString([]byte(str))
		return wrap(encoded)
	case "decode":
		if len(str)%4 == 0 {
			if decoded, err := base64.StdEncoding.DecodeString(str); err == nil {
				return wrap(string(decoded))
			}
		}
		// try raw standard encoding if unpadded or error
		decoded, _ := base64.RawStdEncoding.DecodeString(str)
		return wrap(string(decoded))
	default:
		return json
	}
}

var stripJSONstr = func(json, arg string) string {
	json = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, json)

	return json
}

// wrap encodes s as a JSON string, escaping quotes, backslashes and control characters
func wrap(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

func init() {
	gjson.AddModifier("extract", extractJSONStr)
	gjson.AddModifier("replace", replaceJSONStr)
	gjson.AddModifier("case", caseJSONStr)
	gjson.AddModifier("base64", base64JSONStr)
	gjson.AddModifier("strip", stripJSONstr)
}
