package llm

import (
	"context"
	"strings"
	"time"

	"go.uber.org/zap"
)

func retry(ctx context.Context, fn func() error) error {
	var err error
	baseDelay := 2 * time.Second
	for i := 0; i < 7; i++ {
		err = fn()
		if err == nil {
			return nil
		}
		if !isRateLimit(err) {
			return err
		}
		delay := baseDelay * time.Duration(1<<i)
		zap.L().Debug("rate limit hit, retrying", zap.Int("attempt", i+1), zap.Duration("delay", delay), zap.Error(err))
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func isRateLimit(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "rate limit") || strings.Contains(lower, "too many requests") || strings.Contains(lower, "429")
}
