package api

import (
	"fmt"
	"ke-scan/internal/db"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

// handleDashboard shows the user's dashboard
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	userID, _ := GetUserID(r)
	claims, _ := GetClaims(r)

	// Get recent scans for this tenant
	scans, err := s.DB.ListTenantScans(claims.TenantID, 10, 0)
	if err != nil {
		scans = []*db.Scan{}
	}

	// TODO: replace placeholder with tenant-specific findings summary
	summary, _ := s.DB.GetFindingsSummary(0)
	_ = summary

	data := map[string]interface{}{
		"Title":            "Dashboard - KE-SCAN",
		"UserID":           userID,
		"UserEmail":        claims.Email,
		"UserRole":         claims.Role,
		"Scans":            wrapScans(scans),
		"TotalScans":       len(scans),
		"CriticalFindings": 0,
		"ComplianceScore":  0,
		"ActivePage":       "dashboard",
	}

	RenderPage(w, r, "dashboard", data)
}

// handleNewScanPage shows the form to start a new scan
func (s *Server) handleNewScanPage(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"Title":      "New Scan - KE-SCAN",
		"ActivePage": "scan",
	}

	RenderPage(w, r, "scan", data)
}

// handleStartScan initiates a new security scan
func (s *Server) handleStartScan(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}

	targetURL := r.FormValue("target_url")
	scanType := r.FormValue("scan_type")
	if scanType == "" {
		scanType = "full"
	}

	claims, _ := GetClaims(r)

	// Extract domain from the target URL for ownership verification
	targetDomain := extractDomainForCheck(targetURL)
	if targetDomain != "" {
		// Look up the domain in the domains table to verify ownership
		domain, err := s.DB.GetDomainByName(targetDomain)
		if err != nil {
			http.Error(w, "Domain not registered: you must add and verify this domain before scanning", http.StatusForbidden)
			return
		}
		if domain == nil {
			http.Error(w, "Domain not registered: you must add and verify this domain before scanning", http.StatusForbidden)
			return
		}
		if !domain.Verified {
			http.Error(w, "Domain not verified: please complete DNS TXT verification for "+targetDomain, http.StatusForbidden)
			return
		}
		if domain.TenantID != claims.TenantID {
			http.Error(w, "Domain belongs to another organization", http.StatusForbidden)
			return
		}
	}

	// Create scan record
	scan, err := s.DB.CreateScan(claims.TenantID, targetURL, scanType)
	if err != nil {
		http.Error(w, "Failed to create scan", http.StatusInternalServerError)
		return
	}

	// Start scan in background
	go s.Scanner.RunScan(scan.ID, targetURL, scanType)

	// HTMX response
	if r.Header.Get("HX-Request") == "true" {
		RenderPartialPage(w, r, "scan_result", map[string]interface{}{
			"Scan": scan,
		})
		return
	}

	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

// extractDomainForCheck extracts the hostname (domain) from a URL string for ownership verification
func extractDomainForCheck(rawURL string) string {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// handleScanStatus shows the status of a running scan
func (s *Server) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	scanID, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)

	scan, err := s.DB.GetScan(scanID)
	if err != nil || scan == nil {
		http.NotFound(w, r)
		return
	}

	// Get findings if scan is complete
	var findings []*db.Finding
	if scan.Status == "completed" {
		findings, _ = s.DB.GetFindingsByScanID(scanID)
	}

	data := map[string]interface{}{
		"Title":    fmt.Sprintf("Scan #%d - KE-SCAN", scanID),
		"Scan":     scan,
		"Findings": findings,
	}

	RenderPage(w, r, "scan_status", data)
}

// handleScanResults returns scan results as JSON or an HTMX scan-row partial for polling
func (s *Server) handleScanResults(w http.ResponseWriter, r *http.Request) {
	scanID, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)

	scan, err := s.DB.GetScan(scanID)
	if err != nil || scan == nil {
		http.Error(w, "Scan not found", http.StatusNotFound)
		return
	}

	if r.Header.Get("HX-Request") == "true" {
		RenderPartialPage(w, r, "scan_row", map[string]interface{}{
			"Scan": scan,
		})
		return
	}

	// Return full results as JSON for API clients
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(fmt.Sprintf(`{"status":"%s","progress":%d}`, scan.Status, scan.Progress)))
}

func wrapScans(scans []*db.Scan) []map[string]interface{} {
	wrapped := make([]map[string]interface{}, len(scans))
	for i, scan := range scans {
		wrapped[i] = map[string]interface{}{
			"Scan": scan,
		}
	}
	return wrapped
}
