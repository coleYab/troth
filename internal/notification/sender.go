package notification

import (
	"context"
	"errors"
	"fmt"
)

var (
	ErrProviderUnavailable = errors.New("provider temporarily unavailable")
	ErrInvalidRecipient    = errors.New("invalid recipient address")
)

type PushSender interface {
	Send(ctx context.Context, deviceToken string, title string, body string) error
}

type SMSSender interface {
	Send(ctx context.Context, phoneNumber string, message string) error
}

type NotificationSender interface {
	Send(ctx context.Context, providerType string, recipient string, title string, body string) error
}

type SenderConfig struct {
	PushProvider PushSender
	SMSProvider  SMSSender
}

type compositeSender struct {
	push PushSender
	sms  SMSSender
}

func NewNotificationSender(cfg SenderConfig) NotificationSender {
	return &compositeSender{
		push: cfg.PushProvider,
		sms:  cfg.SMSProvider,
	}
}

func (s *compositeSender) Send(ctx context.Context, providerType string, recipient string, title string, body string) error {
	switch providerType {
	case "push":
		if s.push == nil {
			return fmt.Errorf("push provider not configured")
		}
		return s.push.Send(ctx, recipient, title, body)
	case "sms":
		if s.sms == nil {
			return fmt.Errorf("sms provider not configured")
		}
		return s.sms.Send(ctx, recipient, body)
	default:
		return fmt.Errorf("unknown provider type: %s", providerType)
	}
}

type MockPushSender struct {
	SendFunc func(ctx context.Context, deviceToken, title, body string) error
}

func (m *MockPushSender) Send(ctx context.Context, deviceToken, title, body string) error {
	if m.SendFunc != nil {
		return m.SendFunc(ctx, deviceToken, title, body)
	}
	return nil
}

type MockSMSSender struct {
	SendFunc func(ctx context.Context, phoneNumber, message string) error
}

func (m *MockSMSSender) Send(ctx context.Context, phoneNumber, message string) error {
	if m.SendFunc != nil {
		return m.SendFunc(ctx, phoneNumber, message)
	}
	return nil
}
