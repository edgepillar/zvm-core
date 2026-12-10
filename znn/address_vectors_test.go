package znn

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The browser helpers read this same synthetic corpus. Missing or malformed
// fixtures fail rather than silently dropping cross-language coverage.
func TestSharedAddressVectors(t *testing.T) {
	var vectors struct {
		ValidBech32Encoding []struct {
			Name    string `json:"name"`
			Prefix  string `json:"prefix"`
			DataHex string `json:"dataHex"`
			Encoded string `json:"encoded"`
		} `json:"validBech32Encoding"`
		InvalidBech32Encoding []struct {
			Name       string `json:"name"`
			Prefix     string `json:"prefix"`
			ByteLength int    `json:"byteLength"`
		} `json:"invalidBech32Encoding"`
		Valid []struct {
			Name   string `json:"name"`
			Hex    string `json:"hex"`
			Nom    string `json:"nom"`
			IsUser bool   `json:"isUser"`
		} `json:"valid"`
		InvalidNom []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"invalidNom"`
		InvalidPrefix []string `json:"invalidPrefix"`
	}
	raw, err := os.ReadFile("../vectors/address-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Valid) == 0 || len(vectors.InvalidNom) == 0 || len(vectors.InvalidPrefix) == 0 ||
		len(vectors.ValidBech32Encoding) == 0 || len(vectors.InvalidBech32Encoding) == 0 {
		t.Fatal("shared address vectors are incomplete")
	}
	for _, v := range vectors.ValidBech32Encoding {
		t.Run(v.Name, func(t *testing.T) {
			data, err := hex.DecodeString(v.DataHex)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := EncodeBech32(v.Prefix, data)
			if err != nil || encoded != v.Encoded {
				t.Fatalf("EncodeBech32 returned %q, %v. Expected %q", encoded, err, v.Encoded)
			}
			prefix, decoded, err := DecodeBech32(encoded)
			if err != nil || prefix != strings.ToLower(v.Prefix) || !bytes.Equal(decoded, data) {
				t.Fatalf("DecodeBech32 = %q, %x, %v", prefix, decoded, err)
			}
		})
	}
	for _, v := range vectors.InvalidBech32Encoding {
		t.Run(v.Name, func(t *testing.T) {
			if encoded, err := EncodeBech32(v.Prefix, make([]byte, v.ByteLength)); err == nil {
				t.Fatalf("encoded invalid Bech32 text %q", encoded)
			}
		})
	}
	for _, v := range vectors.Valid {
		t.Run(v.Name, func(t *testing.T) {
			a, err := ParseAddress(v.Nom)
			if err != nil {
				t.Fatal(err)
			}
			if a.Hex() != v.Hex || a.String() != v.Nom || a.IsUser() != v.IsUser {
				t.Fatalf("encoding/type differs from shared vector %s", v.Name)
			}
			bytes, err := hex.DecodeString(v.Hex[2:])
			if err != nil || len(bytes) != len(a) {
				t.Fatalf("invalid hex fixture %s", v.Name)
			}
			var fromHex Address
			copy(fromHex[:], bytes)
			if fromHex.String() != v.Nom {
				t.Fatalf("hex-to-NoM differs from shared vector %s", v.Name)
			}
		})
	}
	for _, v := range vectors.InvalidNom {
		t.Run(v.Name, func(t *testing.T) {
			if _, err := ParseAddress(v.Value); err == nil {
				t.Fatal("accepted malformed NoM address")
			}
		})
	}
	for _, value := range vectors.InvalidPrefix {
		if _, _, err := DecodeBech32(value); err == nil {
			t.Fatal("accepted a non-printable human-readable prefix")
		}
	}
}
