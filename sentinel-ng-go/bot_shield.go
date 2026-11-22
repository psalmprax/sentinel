package main

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// BotShield blocks subnets that generate abusive request bursts.
// It fails open: if Redis is unavailable no traffic is blocked.
type BotShield struct {
	Redis     *redis.Client
	Threshold int64
	Window    time.Duration
	BlockFor  time.Duration
}

func NewBotShield(r *redis.Client) *BotShield {
	return &BotShield{
		Redis:     r,
		Threshold: int64(envInt("BOTSHIELD_THRESHOLD", 100)),
		Window:    30 * time.Second,
		BlockFor:  10 * time.Minute,
	}
}

// TrackFailure records a failed/abusive attempt (e.g. bad API key) from ip's
// subnet and blocks the subnet once the threshold is crossed in the window.
func (bs *BotShield) TrackFailure(ctx context.Context, ip string) (bool, error) {
	if bs == nil || bs.Redis == nil {
		return false, nil
	}
	subnet := SubnetKey(ip)
	if subnet == "" {
		return false, fmt.Errorf("invalid IP %q", ip)
	}
	key := "sentinel:botshield:" + subnet

	pipe := bs.Redis.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.ExpireNX(ctx, key, bs.Window) // fixed window: only set on first hit
	if _, err := pipe.Exec(ctx); err != nil {
		return false, err
	}
	if incr.Val() > bs.Threshold {
		if err := bs.Redis.Set(ctx, "sentinel:blacklist:"+subnet, "blocked", bs.BlockFor).Err(); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// IsBlocked checks if ip's subnet is currently blacklisted.
func (bs *BotShield) IsBlocked(ctx context.Context, ip string) bool {
	if bs == nil || bs.Redis == nil {
		return false
	}
	subnet := SubnetKey(ip)
	if subnet == "" {
		return false
	}
	n, err := bs.Redis.Exists(ctx, "sentinel:blacklist:"+subnet).Result()
	return err == nil && n > 0
}
