package main

import (
	"context"
	"testing"
	"time"
)

// P1-2: ожидание капчи не должно висеть до 60-120 с под vkRequestMu, если
// подключение отменено.
func TestRequestWebViewCaptchaRespectsCanceledCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	captchaErr := &VkCaptchaError{RedirectURI: "https://vk.example/captcha", SessionToken: "session-token"}
	start := time.Now()
	var err error
	_ = captureStdout(t, func() {
		_, err = requestWebViewCaptcha(ctx, 1, captchaErr, "auto", time.Minute)
	})
	if err == nil {
		t.Fatal("ожидалась ошибка отмены ожидания капчи")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("отменённое ожидание капчи заняло %v", elapsed)
	}
}
