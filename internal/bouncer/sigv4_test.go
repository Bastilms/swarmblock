package bouncer

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Vectors of the AWS documentation and of the AWS Signature Version 4 test suite, as in the Rust reference.
const testSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

func TestSigningKeyMatchesAWSDocumentation(t *testing.T) {
	got := hex.EncodeToString(signingKey(testSecret, "20150830", "us-east-1", "iam"))
	const want = "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
	if got != want {
		t.Fatalf("signing key = %s, want %s", got, want)
	}
}

func TestSignV4TestSuiteVectors(t *testing.T) {
	cases := map[string]struct {
		method, sig string
	}{
		"get-vanilla":  {"GET", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		"post-vanilla": {"POST", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			auth := signV4(awsCreds{AccessKey: "AKIDEXAMPLE", SecretKey: testSecret}, sigInput{
				Method: c.method, Path: "/", Query: "",
				Headers: [][2]string{{"Host", "example.amazonaws.com"}, {"X-Amz-Date", "20150830T123600Z"}},
				Region:  "us-east-1", Service: "service", AmzDate: "20150830T123600Z",
			})
			if !strings.HasSuffix(auth, "Signature="+c.sig) {
				t.Fatalf("authorization = %q, want signature %s", auth, c.sig)
			}
			if !strings.Contains(auth, "SignedHeaders=host;x-amz-date") {
				t.Fatalf("signed headers wrong: %q", auth)
			}
		})
	}
}

func TestAmzDate(t *testing.T) {
	cases := map[int64]string{
		1_440_938_160: "20150830T123600Z",
		0:             "19700101T000000Z",
		951_782_400:   "20000229T000000Z",
		1_767_225_599: "20251231T235959Z",
	}
	for unix, want := range cases {
		if got := amzDate(time.Unix(unix, 0)); got != want {
			t.Errorf("amzDate(%d) = %s, want %s", unix, got, want)
		}
	}
}

func TestCredsStringHidesSecret(t *testing.T) {
	c := awsCreds{AccessKey: "AKID", SecretKey: testSecret, SessionToken: "tok"}
	if s := c.String(); strings.Contains(s, "wJalr") || strings.Contains(s, "tok") {
		t.Fatalf("String leaks secret: %s", s)
	}
}
