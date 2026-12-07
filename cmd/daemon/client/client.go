package client

import (
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	log "github.com/sirupsen/logrus"
)

func GetConfig(config string) (string, error) {
	v := url.Values{
		"config": []string{config},
	}
	resp, err := http.PostForm("http://127.0.0.1:5959/cgi-config", v)
	if err != nil {
		log.WithError(err).WithField("Config", config).Error("Failed to get cgi check config")
		return "", fmt.Errorf("Failed to check cgi config %s: %v", config, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.WithField("Response", resp).WithField("Config", config).Error("Failed to get cgi check config")
		return "", fmt.Errorf("Error checking cgi config: %v", resp)
	}

	contents, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		log.WithError(err).WithField("Config", config).Error("Failed to get cgi check config")
		return "", fmt.Errorf("Error reading cgi config response: %v", resp)
	}

	return string(contents), nil
}

type CryptoParams struct {
	Type       KeyType
	RsaKeySize int
	Curve      elliptic.Curve
}

func (c *CryptoParams) String() string {
	if c.Type == KeyTypeECDSA {
		return strings.ToLower(fmt.Sprintf("ecdsa:%s", c.Curve.Params().Name))
	} else if c.Type == KeyTypeRSA {
		return fmt.Sprintf("rsa:%d", c.RsaKeySize)
	}
	return "invalid"
}

func KeyTypeStringToParams(s string) (CryptoParams, error) {
	var params CryptoParams
	split := strings.Split(s, ":")
	if len(split) != 2 {
		return params, errors.New("Invalid input")
	}

	if split[0] == "rsa" {
		size, err := strconv.ParseInt(split[1], 10, 64)
		if err != nil {
			return params, err
		}
		if !IsAllowedRsaKeySize(int(size)) {
			return params, fmt.Errorf("Invalid RSA key size %d (allowed: 2048, 3072, 4096)", size)
		}
		params.RsaKeySize = int(size)
		params.Type = KeyTypeRSA
		return params, nil
	} else if split[0] == "ecdsa" {
		params.Type = KeyTypeECDSA
		switch split[1] {
		case "p-256":
			params.Curve = elliptic.P256()
		case "p-384":
			params.Curve = elliptic.P384()
		default:
			return params, errors.New("Invalid ECDSA curve")
		}
		return params, nil
	}
	return params, errors.New("Invalid key type")
}

// IsAllowedRsaKeySize reports whether size is an RSA key size that may be requested.
func IsAllowedRsaKeySize(size int) bool {
	switch size {
	case 2048, 3072, 4096:
		return true
	}
	return false
}

// normalizeRsaKeySize clamps size to 2048..4096 and rounds it up to the next allowed size,
// so a stored value always turns into a key type that KeyTypeStringToParams accepts.
func normalizeRsaKeySize(size int) int {
	size = int(math.Min(float64(4096), math.Max(float64(2048), float64(size))))
	for _, allowed := range []int{2048, 3072, 4096} {
		if size <= allowed {
			return allowed
		}
	}
	return 4096
}

type KeyType string

var (
	KeyTypeRSA   KeyType = "rsa"
	KeyTypeECDSA KeyType = "ecdsa"
)

// Default key parameters, following Let's Encrypt's recommendation for ACME clients:
// ECDSA P-384, or RSA 3072 where RSA is chosen.
const (
	DefaultKeyType    = "ecdsa"
	DefaultRsaKeySize = 3072
	DefaultEcdsaCurve = "p-384"
)

func GetCryptoParams() CryptoParams {
	defaultParams := CryptoParams{
		Type:       KeyTypeECDSA,
		RsaKeySize: DefaultRsaKeySize,
		Curve:      elliptic.P384(),
	}

	kt, err := GetConfig("crypto_params")
	if err != nil {
		log.WithError(err).Error("Failed to fetch crypto params")
		return defaultParams
	}

	var out map[string]interface{}
	if err := json.Unmarshal([]byte(kt), &out); err != nil {
		log.WithError(err).Error("Failed to decode crypto params")
		return defaultParams
	}

	switch out["Alg"] {
	case "rsa":
		defaultParams.Type = KeyTypeRSA
	case "ecdsa":
		defaultParams.Type = KeyTypeECDSA
	}

	size, ok := out["RsaKeySize"].(float64)
	if !ok {
		log.WithField("Params", out).Warn("Invalid key size")
		size = float64(defaultParams.RsaKeySize)
	}
	defaultParams.RsaKeySize = normalizeRsaKeySize(int(size))

	switch out["EcdsaCurve"] {
	case "p-256":
		defaultParams.Curve = elliptic.P256()
	case "p-384":
		defaultParams.Curve = elliptic.P384()
	}

	return defaultParams
}

func GetChallengeMethods() ([]string, error) {
	s, err := GetConfig("challenge_methods")
	if err != nil {
		return nil, err
	}

	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, err
	}

	return out, nil
}

func GetDNSChallengeDelay() (int, error) {
	s, err := GetConfig("dns_challenge_delay_secs")
	if err != nil {
		return 5, err
	}
	i, err := strconv.Atoi(s)
	if err != nil {
		return 5, err
	}
	return i, nil
}

func GetAutocheckedPrefixes() ([]string, error) {
	s, err := GetConfig("ui_autochecked_prefixes")
	if err != nil {
		return []string{}, err
	}
	return strings.Split(s, ","), nil
}

func GetPreferredIssuer() (string, error) {
	return GetConfig("preferred_issuer_cn")
}
