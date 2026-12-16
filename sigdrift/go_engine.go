package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type Request struct {
	Derived map[string]string `json:"derived"`
	Headers [][]string        `json:"headers"`
}
type Signature struct {
	Components []string            `json:"components"`
	Parameters [][]json.RawMessage `json:"parameters"`
	Value      string              `json:"value_b64"`
}
type Input struct {
	Request   Request   `json:"request"`
	Signature Signature `json:"signature"`
	Key       string    `json:"key_b64"`
}

func printable(s string) bool {
	for _, c := range s {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func quote(s string) (string, error) {
	if !printable(s) {
		return "", errors.New("invalid ASCII text")
	}
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(s) + "\"", nil
}

func decode(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("invalid base64")
	}
	return b, nil
}

func build(in Input) (string, error) {
	if len(in.Request.Headers) > 256 || len(in.Signature.Components) < 1 || len(in.Signature.Components) > 256 || len(in.Signature.Parameters) > 6 {
		return "", errors.New("invalid profile limits")
	}
	allowed := map[string]bool{"@method": true, "@authority": true, "@scheme": true, "@path": true, "@query": true, "@target-uri": true, "@request-target": true}
	values := map[string]string{}
	for k, v := range in.Request.Derived {
		if !allowed[k] || !printable(v) {
			return "", errors.New("invalid derived component")
		}
		values[k] = v
	}
	field := regexp.MustCompile("^[a-z0-9!#$%&'*+.^_`|~-]+$")
	headers := map[string][]string{}
	for _, pair := range in.Request.Headers {
		if len(pair) != 2 || len(pair[0]) > 128 || !printable(pair[0]) || utf8.RuneCountInString(pair[1]) > 16384 {
			return "", errors.New("invalid header pair")
		}
		k := strings.ToLower(pair[0])
		v := strings.Trim(pair[1], " \t")
		if !field.MatchString(k) || !printable(v) {
			return "", errors.New("invalid header")
		}
		headers[k] = append(headers[k], v)
	}
	for k, parts := range headers {
		values[k] = strings.Join(parts, ", ")
	}
	ids := []string{}
	lines := []string{}
	seen := map[string]bool{}
	for _, id := range in.Signature.Components {
		v, exists := values[id]
		if seen[id] || !exists || id == "signature" || id == "signature-input" {
			return "", errors.New("unsupported or duplicate component")
		}
		seen[id] = true
		q, err := quote(id)
		if err != nil {
			return "", err
		}
		ids = append(ids, q)
		lines = append(lines, q+": "+v)
	}
	params := "(" + strings.Join(ids, " ") + ")"
	seen = map[string]bool{}
	for _, pair := range in.Signature.Parameters {
		if len(pair) != 2 {
			return "", errors.New("invalid parameter pair")
		}
		var k string
		if err := json.Unmarshal(pair[0], &k); err != nil || seen[k] {
			return "", errors.New("invalid or duplicate parameter")
		}
		seen[k] = true
		var encoded string
		switch k {
		case "created", "expires":
			n, err := strconv.ParseInt(string(pair[1]), 10, 64)
			if err != nil || n < 0 || n > 999999999999999 {
				return "", errors.New("invalid integer parameter")
			}
			encoded = strconv.FormatInt(n, 10)
		case "keyid", "alg", "nonce", "tag":
			var v string
			if err := json.Unmarshal(pair[1], &v); err != nil || string(pair[1]) == "null" {
				return "", errors.New("invalid string parameter")
			}
			if k == "alg" && v != "hmac-sha256" {
				return "", errors.New("unsupported algorithm")
			}
			q, err := quote(v)
			if err != nil {
				return "", err
			}
			encoded = q
		default:
			return "", errors.New("unsupported parameter")
		}
		params += ";" + k + "=" + encoded
	}
	lines = append(lines, "\"@signature-params\": "+params)
	return strings.Join(lines, "\n"), nil
}

func run() error {
	var in Input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		return err
	}
	base, err := build(in)
	if err != nil {
		return err
	}
	key, err := decode(in.Key)
	if err != nil || len(key) < 32 || len(key) > 4096 {
		return errors.New("invalid HMAC key")
	}
	sig, err := decode(in.Signature.Value)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(base))
	hash := sha256.Sum256([]byte(base))
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"valid": hmac.Equal(mac.Sum(nil), sig), "base_sha256": hex.EncodeToString(hash[:])}); err != nil {
		os.Exit(3)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "INVALID_SIGNATURE_INPUT")
		os.Exit(2)
	}
}
