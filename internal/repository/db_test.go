package repository

import (
	"context"
	"testing"
)

func TestConnect_InvalidDSN(t *testing.T) {
	_, err := Connect(context.Background(), "postgres://invalid:invalid@localhost:1/test")
	if err == nil {
		t.Fatal("expected error for invalid DSN, got nil")
	}
}

func TestPing_NilDB(t *testing.T) {
	db := &DB{db: nil}
	err := db.Ping(context.Background())
	if err == nil {
		t.Fatal("expected error for nil DB, got nil")
	}
}

func TestNew(t *testing.T) {
	db := New(nil)
	if db == nil {
		t.Fatal("expected non-nil DB")
	}
}
