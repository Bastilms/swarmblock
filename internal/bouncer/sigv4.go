package bouncer

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// awsCreds are the static credentials of an AWS account (session token optional).
type awsCreds struct {
	AccessKey, SecretKey, SessionToken string
}

// String never shows the secret.
func (c awsCreds) String() string { return fmt.Sprintf("awsCreds{access_key: %s}", c.AccessKey) }

// sigInput is one request to sign. Headers are the headers to sign, host and x-amz-date among them.
type sigInput struct {
	Method, Path, Query string
	Headers             [][2]string
	Body                []byte
	Region, Service     string
	AmzDate             string // YYYYMMDDTHHMMSSZ
}

// signV4 returns the Authorization header value of AWS Signature Version 4 (ADR-0028 does not touch it: it is
// the protocol of the cloud API).
func signV4(c awsCreds, in sigInput) string {
	headers := make([][2]string, 0, len(in.Headers))
	for _, h := range in.Headers {
		headers = append(headers, [2]string{strings.ToLower(h[0]), strings.Join(strings.Fields(h[1]), " ")})
	}
	sort.Slice(headers, func(i, j int) bool { return headers[i][0] < headers[j][0] })
	var canonHeaders, signed strings.Builder
	for i, h := range headers {
		fmt.Fprintf(&canonHeaders, "%s:%s\n", h[0], h[1])
		if i > 0 {
			signed.WriteByte(';')
		}
		signed.WriteString(h[0])
	}
	canonical := strings.Join([]string{in.Method, in.Path, in.Query, canonHeaders.String(), signed.String(),
		hexSHA256(in.Body)}, "\n")
	date := in.AmzDate[:8]
	scope := date + "/" + in.Region + "/" + in.Service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + in.AmzDate + "\n" + scope + "\n" + hexSHA256([]byte(canonical))
	key := signingKey(c.SecretKey, date, in.Region, in.Service)
	sig := hex.EncodeToString(hmacSHA256(key, []byte(toSign)))
	return "AWS4-HMAC-SHA256 Credential=" + c.AccessKey + "/" + scope + ", SignedHeaders=" + signed.String() +
		", Signature=" + sig
}

// signingKey derives the key of one day, region and service.
func signingKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	k = hmacSHA256(k, []byte(region))
	k = hmacSHA256(k, []byte(service))
	return hmacSHA256(k, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func hexSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// amzDate formats t as YYYYMMDDTHHMMSSZ.
func amzDate(t time.Time) string {
	return t.UTC().Format("20060102T150405Z")
}
