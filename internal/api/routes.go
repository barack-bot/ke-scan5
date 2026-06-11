// Package api handles HTTP routes and request handling
package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"ke-scan/config"
	"ke-scan/internal/auth"
	"ke-scan/internal/db"
	"ke-scan/internal/mailer"
	"ke-scan/internal/mpesa"
	"ke-scan/internal/scanner"
)

// Server holds all dependencies for the API
type Server struct {
	DB         *db.DB
	JWTService *auth.JWTService
	Mailer     *mailer.Mailer
	Mpesa      *mpesa.MpesaService
	Scanner    *scanner.Engine
	Config     *config.Config
}

// NewServer creates a new API server
func NewServer(
	db *db.DB,
	jwtService *auth.JWTService,
	mailer *mailer.Mailer,
	mpesa *mpesa.MpesaService,
	scanner *scanner.Engine,
	config *config.Config,
) *Server {
	return &Server{
		DB:         db,
		JWTService: jwtService,
		Mailer:     mailer,
		Mpesa:      mpesa,
		Scanner:    scanner,
		Config:     config,
	}
}

// Routes returns the configured router
func (s *Server) Routes() http.Handler {
	r := chi.NewRouter()

	// Global middleware
	r.Use(middleware.Logger)    // Log requests
	r.Use(middleware.Recoverer) // Recover from panics
	r.Use(middleware.RequestID) // Add request ID to context
	r.Use(middleware.RealIP)    // Get real client IP
	r.Use(s.addHTMXHeaders)     // Custom HTMX headers

	// Static files (CSS, JS)
	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	// Public routes (no auth required)
	r.Group(func(r chi.Router) {
		r.Get("/", s.handleHome)
		r.Get("/login", s.handleLoginPage)
		r.Post("/login", s.handleLogin)
		r.Get("/register", s.handleRegisterPage)
		r.Post("/register", s.handleRegister)
		r.Get("/logout", s.handleLogout)
	})

	// Protected routes (auth required)
	r.Group(func(r chi.Router) {
		r.Use(s.requireAuth)

		r.Get("/dashboard", s.handleDashboard)
		r.Get("/scan/new", s.handleNewScanPage)
		r.Post("/scan", s.handleStartScan)
		r.Get("/scan/{id}", s.handleScanStatus)
		r.Get("/scan/{id}/results", s.handleScanResults)

		r.Get("/report/{id}", s.handleReportView)
		r.Get("/report/{id}/download", s.handleReportDownload)

		r.Get("/account", s.handleAccountPage)
		r.Post("/account", s.handleUpdateAccount)

		r.Get("/payments", s.handlePaymentsPage)
		r.Post("/payments/initiate", s.handleInitiatePayment)
	})

	// Admin routes
	r.Group(func(r chi.Router) {
		r.Use(s.requireAuth)
		r.Use(s.requireAdmin)

		r.Get("/admin", s.handleAdminDashboard)
		r.Get("/admin/users", s.handleAdminUsers)
		r.Get("/admin/tenants", s.handleAdminTenants)
	})

	return r
}
