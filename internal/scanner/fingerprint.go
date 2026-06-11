package scanner

import "net/url"

// Fingerprinter performs simple target fingerprinting.
type Fingerprinter struct {
	TargetURL string
}

// NewFingerprinter creates a new fingerprint helper.
func NewFingerprinter(targetURL string) *Fingerprinter {
	return &Fingerprinter{TargetURL: targetURL}
}

// Detect returns a simple fingerprint category for the target.
func (f *Fingerprinter) Detect() string {
	parsed, err := url.Parse(f.TargetURL)
	if err != nil || parsed.Host == "" {
		return "unknown"
	}

	return "web-server"
}
