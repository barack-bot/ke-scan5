package scanner

import "ke-scan/internal/db"

// ScoreFinding returns a numeric score for a finding based on severity.
func ScoreFinding(f *db.Finding) int {
	switch f.Severity {
	case "critical":
		return 100
	case "high":
		return 70
	case "medium":
		return 40
	case "low":
		return 20
	default:
		return 10
	}
}
