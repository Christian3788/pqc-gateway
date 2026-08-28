package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/time/rate"
)

// Supported Post-Quantum / Hybrid Curve IDs
const (
	X25519MLKEM768 tls.CurveID = 0x11ec // Standardized X25519 + ML-KEM-768 (FIPS 203)
	X25519Kyber768 tls.CurveID = 0x6399 // Draft Kyber hybrid
)

// --- Prometheus Metrics Definition ---
var (
	tlsHandshakesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "gateway_tls_handshakes_total",
			Help: "Total count of TLS handshakes partitioned by version, cipher, and curve category.",
		},
		[]string{"version", "cipher", "crypto_category"},
	)
	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "gateway_http_requests_total",
			Help: "Total forwarded HTTP requests categorized by HTTP response status code.",
		},
		[]string{"status_code"},
	)
	upstreamDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "gateway_upstream_duration_seconds",
			Help:    "Latency duration for proxied upstream requests.",
			Buckets: prometheus.DefBuckets,
		},
	)
)

func init() {
	prometheus.MustRegister(tlsHandshakesTotal, httpRequestsTotal, upstreamDuration)
}

// --- Per-IP Token Bucket Rate Limiter ---
type IPRateLimiter struct {
	mu      sync.Mutex
	ips     map[string]*rate.Limiter
	r       rate.Limit
	b       int
	cleanup time.Duration
}

func NewIPRateLimiter(r rate.Limit, b int) *IPRateLimiter {
	limiter := &IPRateLimiter{
		ips:     make(map[string]*rate.Limiter),
		r:       r,
		b:       b,
		cleanup: 10 * time.Minute,
	}
	return limiter
}

func (i *IPRateLimiter) GetLimiter(ip string) *rate.Limiter {
	i.mu.Lock()
	defer i.mu.Unlock()

	limiter, exists := i.ips[ip]
	if !exists {
		limiter = rate.NewLimiter(i.r, i.b)
		i.ips[ip] = limiter
	}
	return limiter
}

func rateLimitMiddleware(limiter *IPRateLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}

		if !limiter.GetLimiter(ip).Allow() {
			http.Error(w, `{"error":"429 Too Many Requests - Rate Limit Exceeded"}`, http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Custom ResponseWriter to capture downstream status codes for Prometheus
type statusLoggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (w *statusLoggingResponseWriter) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

func main() {
	upstreamEnv := os.Getenv("UPSTREAM_URL")
	if upstreamEnv == "" {
		upstreamEnv = "http://127.0.0.1:8080"
	}

	upstreamURL, err := url.Parse(upstreamEnv)
	if err != nil {
		log.Fatalf("Invalid UPSTREAM_URL: %v", err)
	}

	// 1. Setup Reverse Proxy
	proxy := httputil.NewSingleHostReverseProxy(upstreamURL)
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Header.Set("X-Forwarded-Proto", "https")
		if req.TLS != nil {
			req.Header.Set("X-TLS-Version", tls.VersionName(req.TLS.Version))
			req.Header.Set("X-TLS-Cipher", tls.CipherSuiteName(req.TLS.CipherSuite))
		}
	}

	// 2. Gateway Core Router
	limiter := NewIPRateLimiter(20, 50) // 20 req/s, burst 50
	gatewayMux := http.NewServeMux()

	// Expose Prometheus Metrics over plain /metrics (or via dedicated internal port)
	gatewayMux.Handle("/metrics", promhttp.Handler())

	// Proxy handler
	gatewayMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusLoggingResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		if r.TLS != nil {
			category := "classical"
			// TLS 1.3 key exchange categorization
			cipher := tls.CipherSuiteName(r.TLS.CipherSuite)
			version := tls.VersionName(r.TLS.Version)

			tlsHandshakesTotal.WithLabelValues(version, cipher, category).Inc()

			log.Printf("[%s] Method: %s | Path: %s | TLS: %s | Cipher: %s",
				r.RemoteAddr, r.Method, r.URL.Path, version, cipher)
		}

		proxy.ServeHTTP(rw, r)

		upstreamDuration.Observe(time.Since(start).Seconds())
		httpRequestsTotal.WithLabelValues(fmt.Sprintf("%d", rw.statusCode)).Inc()
	})

	// 3. Configure TLS with Hybrid ML-KEM
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			X25519MLKEM768,
			X25519Kyber768,
			tls.X25519,
			tls.CurveP256,
		},
		PreferServerCipherSuites: true,
	}

	// 4. Start upstream mock server if running standalone
	if upstreamEnv == "http://127.0.0.1:8080" {
		go startUpstreamMock("8080")
	}

	// 5. Start Server
	server := &http.Server{
		Addr:         ":8443",
		Handler:      rateLimitMiddleware(limiter, gatewayMux),
		TLSConfig:    tlsConfig,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}

	log.Println("Hybrid PQC Reverse Proxy active on https://localhost:8443")
	log.Printf("Routing traffic downstream to: %s\n", upstreamURL)
	log.Println("Metrics available at https://localhost:8443/metrics")

	if err := server.ListenAndServeTLS("cert.pem", "key.pem"); err != nil {
		log.Fatalf("Gateway fatal error: %v", err)
	}
}

func startUpstreamMock(port string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","message":"Handled by Upstream Service","tls_version":"%s","cipher":"%s"}`+"\n",
			r.Header.Get("X-TLS-Version"), r.Header.Get("X-TLS-Cipher"))
	})
	log.Printf("Upstream mock active on :%s", port)
	_ = http.ListenAndServe(":"+port, mux)
}
