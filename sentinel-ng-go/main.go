package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ansrivas/fiberprometheus/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
	"github.com/joho/godotenv"
)

const serviceVersion = "2.10.3"

var botShield *BotShield

var (
	promOnce sync.Once
	prom     *fiberprometheus.FiberPrometheus
)

func envInt(key string, fallback int) int {
	if raw := os.Getenv(key); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return fallback
}

func publicPath(path string) bool {
	return path == "/health" || path == "/ready" || path == "/metrics"
}

// trustedProxies reads TRUSTED_PROXIES (comma-separated IPs/CIDRs).
func trustedProxies() []string {
	trusted := []string{}
	for _, p := range strings.Split(os.Getenv("TRUSTED_PROXIES"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			trusted = append(trusted, p)
		}
	}
	return trusted
}

// newApp builds the HTTP service. It is separate from main so tests can drive it.
func newApp(apiKeys ...string) *fiber.App {
	// Behind the gateway every request comes from nginx, so the real client IP is
	// read from X-Real-IP (set by nginx to $remote_addr, which clients cannot
	// spoof) - and only when the request actually came from a trusted proxy.
	trusted := trustedProxies()
	proxyHeader := "" // direct exposure: use the socket address
	if len(trusted) > 0 {
		proxyHeader = "X-Real-IP" // fiber has no constant for this header
	}

	app := fiber.New(fiber.Config{
		AppName:                 "SentinelNG Go Edge " + serviceVersion,
		ReadTimeout:             5 * time.Second,
		WriteTimeout:            10 * time.Second,
		IdleTimeout:             60 * time.Second,
		BodyLimit:               64 * 1024,
		ProxyHeader:             proxyHeader,
		EnableIPValidation:      true,
		EnableTrustedProxyCheck: len(trusted) > 0,
		TrustedProxies:          trusted,
		ErrorHandler: func(c *fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			if e, ok := err.(*fiber.Error); ok {
				code = e.Code
			}
			detail := err.Error()
			if code >= fiber.StatusInternalServerError {
				// Internal errors (database, driver) stay in the log; the caller gets the request ID to quote
				log.Printf("request %v failed: %v", c.Locals("requestid"), err)
				detail = "Internal error"
			}
			return c.Status(code).JSON(fiber.Map{"detail": detail, "request_id": c.Locals("requestid")})
		},
	})

	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(logger.New(logger.Config{
		Format: "${time} ${locals:requestid} ${ip} ${status} ${method} ${path} ${latency}\n",
	}))

	// The Prometheus collectors register globally, so they are created once per process.
	promOnce.Do(func() {
		// The default registry: it also serves the edge gauges (metrics.go) and the Go process metrics.
		prom = fiberprometheus.NewWithDefaultRegistry("sentinel_go")
		registerEdgeMetrics()
	})
	prom.RegisterAt(app, "/metrics")
	app.Use(prom.Middleware)

	// Per-client rate limit (default 600/min). Health and metrics are exempt.
	app.Use(limiter.New(limiter.Config{
		Max:        envInt("EDGE_RATE_LIMIT_PER_MINUTE", 600),
		Expiration: time.Minute,
		Next:       func(c *fiber.Ctx) bool { return publicPath(c.Path()) },
		KeyGenerator: func(c *fiber.Ctx) string {
			return c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"detail": "Rate limit exceeded. Try again later."})
		},
	}))

	// API key authentication (constant-time; an empty key never matches). Repeated failures feed BotShield.
	app.Use(func(c *fiber.Ctx) error {
		if publicPath(c.Path()) {
			return c.Next()
		}
		if !anyKeyMatches(c.Get("X-Sentinel-Key"), apiKeys) {
			if blocked, err := botShield.TrackFailure(c.UserContext(), c.IP()); err == nil && blocked {
				log.Printf("BotShield blocked subnet of %s after repeated auth failures", c.IP())
			}
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"detail": "Could not validate API Key"})
		}
		return c.Next()
	})

	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy", "service": "sentinel-ng-go", "version": serviceVersion})
	})

	// Readiness: the database is required (no database, no scoring). Redis and NATS are
	// reported: BotShield fails open and alerts wait in the outbox, so their outage
	// degrades the edge without taking it out of rotation.
	app.Get("/ready", func(c *fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.UserContext(), 2*time.Second)
		defer cancel()
		checks := fiber.Map{"database": false, "redis": false, "nats": BrokerConnected()}
		if DB != nil {
			checks["database"] = pingDB(ctx) == nil
			// A bank added after start-up while EDGE_TENANT_ID is unset: the edge stops applying bank data
			checks["bank"] = checkEdgeBank(DB) == nil
		}
		if RDB != nil {
			checks["redis"] = RDB.Ping(ctx).Err() == nil
		}
		body := fiber.Map{"checks": checks, "outbox_backlog": OutboxBacklog(DB), "rescore_backlog": RescoreBacklog(DB)}
		if core != nil {
			checks["core"] = core.available()
		}
		switch {
		case checks["database"] != true:
			body["status"] = "not_ready"
			return c.Status(fiber.StatusServiceUnavailable).JSON(body)
		case checks["redis"] != true || checks["nats"] != true || (core != nil && checks["core"] != true) ||
			checks["bank"] == false:
			body["status"] = "degraded"
		default:
			body["status"] = "ready"
		}
		return c.JSON(body)
	})

	v1 := app.Group("/v1")
	v1.Post("/score", handleScoreTransaction)
	return app
}

func main() {
	_ = godotenv.Load()
	if err := loadSecretFiles(); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(runMigrate())
	}
	if err := validateRuntimeConfig(); err != nil {
		log.Fatal(err)
	}

	apiKeys := edgeAPIKeys()
	switch {
	case len(apiKeys) == 0:
		apiKeys = []string{"sentinel-dev-key"} // validateRuntimeConfig refuses this path in production
		log.Println("Warning: using development API key")
	case strings.TrimSpace(os.Getenv("EDGE_API_KEYS")) == "":
		log.Println("Warning: the edge accepts the core master key (SENTINEL_API_KEY); set EDGE_API_KEYS to a key of its own")
	}

	riskConfig = RiskConfigFromEnv()
	InitDB()
	if err := checkEdgeBank(DB); err != nil {
		if isProduction() {
			log.Fatal(err)
		}
		log.Printf("Warning: %v", err)
	}
	InitRedis()
	botShield = NewBotShield(RDB)
	InitBroker()

	flushCtx, stopFlusher := context.WithCancel(context.Background())
	go RunOutboxFlusher(flushCtx, DB, 2*time.Second)
	core = coreFromEnv()
	if core == nil {
		log.Println("CORE_SCORE_URL not set: the edge decides with its rules only (no mule, consortium or scam checks)")
	} else {
		go RunRescoreFlusher(flushCtx, DB, core, 5*time.Second)
	}

	app := newApp(apiKeys...)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}
	host := os.Getenv("HOST")

	go func() {
		log.Printf("SentinelNG Go edge %s listening on %s:%s", serviceVersion, host, port)
		if err := app.Listen(host + ":" + port); err != nil {
			log.Fatalf("server error: %v", err)
		}
	}()

	// Graceful shutdown: finish in-flight requests, drain the outbox once more, then flush the broker.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down...")
	if err := app.ShutdownWithTimeout(15 * time.Second); err != nil {
		log.Printf("shutdown error: %v", err)
	}
	stopFlusher()
	FlushOutbox(context.Background(), DB, 1000)
	CloseBroker()
}
