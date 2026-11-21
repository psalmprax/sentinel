package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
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

const serviceVersion = "2.5.0"

var botShield *BotShield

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

func main() {
	_ = godotenv.Load()

	apiKey := os.Getenv("SENTINEL_API_KEY")
	if apiKey == "" {
		if os.Getenv("ENV") == "production" {
			log.Fatal("SENTINEL_API_KEY must be set in production")
		}
		apiKey = "sentinel-dev-key"
		log.Println("Warning: using development API key")
	}

	riskConfig = RiskConfigFromEnv()
	InitDB()
	InitRedis()
	botShield = NewBotShield(RDB)
	InitBroker()

	// Behind the gateway every request comes from nginx, so the real client IP is
	// read from X-Real-IP (set by nginx to $remote_addr, which clients cannot
	// spoof) - and only when the request actually came from a trusted proxy.
	trusted := []string{}
	if raw := os.Getenv("TRUSTED_PROXIES"); raw != "" {
		for _, p := range strings.Split(raw, ",") {
			if p = strings.TrimSpace(p); p != "" {
				trusted = append(trusted, p)
			}
		}
	}

	proxyHeader := "" // direct exposure: use the socket address
	if len(trusted) > 0 {
		proxyHeader = fiber.HeaderXRealIP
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
			return c.Status(code).JSON(fiber.Map{"detail": err.Error()})
		},
	})

	app.Use(recover.New())
	app.Use(requestid.New())
	app.Use(logger.New(logger.Config{
		Format: "${time} ${locals:requestid} ${ip} ${status} ${method} ${path} ${latency}\n",
	}))

	prometheus := fiberprometheus.New("sentinel_go")
	prometheus.RegisterAt(app, "/metrics")
	app.Use(prometheus.Middleware)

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

	// API key authentication (constant-time). Repeated failures feed BotShield.
	app.Use(func(c *fiber.Ctx) error {
		if publicPath(c.Path()) {
			return c.Next()
		}
		if !SecureEqual(c.Get("X-Sentinel-Key"), apiKey) {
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

	app.Get("/ready", func(c *fiber.Ctx) error {
		ctx, cancel := context.WithTimeout(c.UserContext(), 2*time.Second)
		defer cancel()
		if err := pingDB(ctx); err != nil {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"status": "unavailable", "database": err.Error()})
		}
		return c.JSON(fiber.Map{"status": "ready", "database": "connected", "nats": BrokerConnected()})
	})

	v1 := app.Group("/v1")
	v1.Post("/score", handleScoreTransaction)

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

	// Graceful shutdown: finish in-flight requests, then flush the broker.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down...")
	if err := app.ShutdownWithTimeout(15 * time.Second); err != nil {
		log.Printf("shutdown error: %v", err)
	}
	CloseBroker()
}
