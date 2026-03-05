package main

import (
	"log"
	"os"

	"time"

	"github.com/ansrivas/fiberprometheus/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/joho/godotenv"
)

var botShield *BotShield

func main() {
	// Load environment variables
	_ = godotenv.Load()

	InitDB()
	InitRedis()
	botShield = NewBotShield(RDB)
	InitBroker()
	defer CloseBroker()

	// Initialize Fiber app
	app := fiber.New(fiber.Config{
		AppName: "SentinelNG Go Ingestion",
	})

	// Middleware
	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${ip}]:${port} ${status} - ${method} ${path}\n",
	}))

	// Prometheus Metrics
	prometheus := fiberprometheus.New("sentinel_go")
	prometheus.RegisterAt(app, "/metrics")
	app.Use(prometheus.Middleware)

	// Rate Limiting (5 requests per minute per IP)
	app.Use(limiter.New(limiter.Config{
		Max:        5,
		Expiration: 1 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string {
			return c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Rate limit exceeded. Try again later.",
			})
		},
	}))

	// API Key Middleware
	apiKey := os.Getenv("SENTINEL_API_KEY")
	if apiKey == "" && os.Getenv("ENV") == "production" {
		log.Fatal("SENTINEL_API_KEY must be set in production")
	}
	if apiKey == "" {
		apiKey = "sentinel-dev-key"
	}

	app.Use(func(c *fiber.Ctx) error {
		if c.Path() == "/health" || c.Path() == "/ready" || c.Path() == "/metrics" {
			return c.Next()
		}

		key := c.Get("X-Sentinel-Key")
		if key != apiKey {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"detail": "Could not validate API Key",
			})
		}
		return c.Next()
	})

	// Routes
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy", "service": "sentinel-ng-go"})
	})

	app.Get("/ready", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ready"})
	})

	// Placeholder for Score Route
	v1 := app.Group("/v1")
	v1.Post("/score", handleScoreTransaction)

	// Start server
	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}
	log.Printf("Starting High-Throughput Ingestion Service on port %s", port)
	log.Fatal(app.Listen(":" + port))
}
