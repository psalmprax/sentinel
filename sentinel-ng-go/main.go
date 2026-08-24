package main

import (
	"context"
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

func newApp(apiKey string) *fiber.App {
	app := fiber.New(fiber.Config{AppName: "SentinelNG Go Ingestion"})

	app.Use(recover.New())
	app.Use(logger.New(logger.Config{
		Format: "[${ip}]:${port} ${status} - ${method} ${path}\n",
	}))

	prometheus := fiberprometheus.New("sentinel_go")
	prometheus.RegisterAt(app, "/metrics")
	app.Use(prometheus.Middleware)

	app.Use(limiter.New(limiter.Config{
		Max:          5,
		Expiration:   1 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string { return c.IP() },
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Rate limit exceeded. Try again later.",
			})
		},
	}))

	app.Use(func(c *fiber.Ctx) error {
		if c.Path() == "/health" || c.Path() == "/ready" || c.Path() == "/metrics" {
			return c.Next()
		}
		if apiKey == "" || c.Get("X-Sentinel-Key") != apiKey {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"detail": "Could not validate API Key",
			})
		}
		return c.Next()
	})

	app.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "healthy", "service": "sentinel-ng-go"})
	})

	app.Get("/ready", func(c *fiber.Ctx) error {
		checks := fiber.Map{"database": false, "redis": false, "nats": nc != nil && nc.IsConnected()}
		if DB != nil {
			checks["database"] = DB.Exec("SELECT 1").Error == nil
		}
		if RDB != nil {
			checks["redis"] = RDB.Ping(context.Background()).Err() == nil
		}
		ready := checks["database"] == true && checks["redis"] == true && checks["nats"] == true
		if !ready {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"status": "not_ready", "checks": checks})
		}
		return c.JSON(fiber.Map{"status": "ready", "checks": checks})
	})

	v1 := app.Group("/v1")
	v1.Post("/score", handleScoreTransaction)
	return app
}

func main() {
	_ = godotenv.Load()
	if err := validateRuntimeConfig(); err != nil {
		log.Fatal(err)
	}

	InitDB()
	InitRedis()
	botShield = NewBotShield(RDB)
	InitBroker()
	defer CloseBroker()

	app := newApp(os.Getenv("SENTINEL_API_KEY"))
	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}
	log.Printf("Starting High-Throughput Ingestion Service on port %s", port)
	log.Fatal(app.Listen(":" + port))
}
