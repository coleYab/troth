package notification

import (
	"context"
	"errors"
	"testing"
)

func TestCompositeSender_Push_Success(t *testing.T) {
	var sent bool
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			sent = true
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	err := sender.Send(context.Background(), "push", "token-1", "Title", "Body")
	if err != nil {
		t.Fatal(err)
	}
	if !sent {
		t.Error("expected push sender to be called")
	}
}

func TestCompositeSender_SMS_Success(t *testing.T) {
	var sent bool
	sms := &MockSMSSender{
		SendFunc: func(_ context.Context, _, _ string) error {
			sent = true
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{SMSProvider: sms})
	err := sender.Send(context.Background(), "sms", "+1234567890", "Title", "Body")
	if err != nil {
		t.Fatal(err)
	}
	if !sent {
		t.Error("expected sms sender to be called")
	}
}

func TestCompositeSender_UnknownProvider(t *testing.T) {
	sender := NewNotificationSender(SenderConfig{})
	err := sender.Send(context.Background(), "email", "a@b.com", "Title", "Body")
	if err == nil {
		t.Fatal("expected error for unknown provider")
	}
}

func TestCompositeSender_PushNotConfigured(t *testing.T) {
	sender := NewNotificationSender(SenderConfig{})
	err := sender.Send(context.Background(), "push", "token-1", "Title", "Body")
	if err == nil {
		t.Fatal("expected error when push not configured")
	}
}

func TestCompositeSender_SMSNotConfigured(t *testing.T) {
	sender := NewNotificationSender(SenderConfig{})
	err := sender.Send(context.Background(), "sms", "+12345", "Title", "Body")
	if err == nil {
		t.Fatal("expected error when sms not configured")
	}
}

func TestMockPushSender_Default(t *testing.T) {
	push := &MockPushSender{}
	err := push.Send(context.Background(), "token", "Title", "Body")
	if err != nil {
		t.Fatal(err)
	}
}

func TestMockSMSSender_Default(t *testing.T) {
	sms := &MockSMSSender{}
	err := sms.Send(context.Background(), "+12345", "Body")
	if err != nil {
		t.Fatal(err)
	}
}

func TestMockPushSender_PropagatesError(t *testing.T) {
	want := errors.New("push failed")
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			return want
		},
	}
	got := push.Send(context.Background(), "token", "Title", "Body")
	if !errors.Is(got, want) {
		t.Errorf("expected %v, got %v", want, got)
	}
}

func TestCompositeSender_PushProviderFailure(t *testing.T) {
	want := errors.New("fcm unavailable")
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			return want
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	got := sender.Send(context.Background(), "push", "token-1", "Title", "Body")
	if !errors.Is(got, want) {
		t.Errorf("expected %v, got %v", want, got)
	}
}
