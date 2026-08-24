package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/redis/go-redis/v9"
)

var ctx = context.Background()

type BotShield struct {
	Redis *redis.Client
}

func NewBotShield(r *redis.Client) *BotShield {
	return &BotShield{Redis: r}
}

// TrackCredentialStuffing monitors global login failure surges across the entire institution.
func (bs *BotShield) TrackCredentialStuffing(ip string) (bool, error) {
	if bs == nil || bs.Redis == nil {
		return false, fmt.Errorf("Redis is unavailable")
	}
	// Parse IP to get /24 subnet (institutional block)
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false, fmt.Errorf("invalid IP")
	}

	subnet := parsedIP.Mask(net.CIDRMask(24, 32)).String()
	key := fmt.Sprintf("sentinel:botshield:%s", subnet)

	// Increment attempt counter for this subnet
	count, err := bs.Redis.Incr(ctx, key).Result()
	if err != nil {
		return false, err
	}

	// Set expiry if new key
	if count == 1 {
		bs.Redis.Expire(ctx, key, 30*time.Second)
	}

	// If subnet hits more than 100 failed attempts in 30s, block it.
	if count > 100 {
		bs.Redis.Set(ctx, fmt.Sprintf("sentinel:blacklist:%s", subnet), "blocked", 10*time.Minute)
		return true, nil
	}

	return false, nil
}

// IsBlocked checks if a subnet is currently blacklisted.
func (bs *BotShield) IsBlocked(ip string) bool {
	if bs == nil || bs.Redis == nil {
		return false
	}
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}
	subnet := parsedIP.Mask(net.CIDRMask(24, 32)).String()

	val, _ := bs.Redis.Exists(ctx, fmt.Sprintf("sentinel:blacklist:%s", subnet)).Result()
	return val > 0
}
