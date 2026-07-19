package consent

import (
	"testing"
)

func TestStripPII_NilInput(t *testing.T) {
	result := StripPII(nil)
	if result != nil {
		t.Fatal("expected nil for nil input")
	}
}

func TestStripPII_NoPII(t *testing.T) {
	input := map[string]interface{}{
		"name":  "test-user",
		"email": "user@example.com",
		"age":   25,
	}
	result := StripPII(input)
	if len(result) != 3 {
		t.Errorf("expected 3 fields, got %d", len(result))
	}
	if result["name"] != "test-user" {
		t.Error("expected name preserved")
	}
}

func TestStripPII_StripsDOB(t *testing.T) {
	input := map[string]interface{}{
		"name": "test-user",
		"dob":  "1990-01-15",
	}
	result := StripPII(input)
	if len(result) != 1 {
		t.Errorf("expected 1 field, got %d: %v", len(result), result)
	}
	if _, ok := result["dob"]; ok {
		t.Error("dob should have been stripped")
	}
	if result["name"] != "test-user" {
		t.Error("name should be preserved")
	}
}

func TestStripPII_StripsFIN(t *testing.T) {
	input := map[string]interface{}{
		"name": "test-user",
		"fin":  "FIN-123456",
	}
	result := StripPII(input)
	if len(result) != 1 {
		t.Errorf("expected 1 field, got %d: %v", len(result), result)
	}
	if _, ok := result["fin"]; ok {
		t.Error("fin should have been stripped")
	}
}

func TestStripPII_StripsAllPIIVariants(t *testing.T) {
	variants := []struct {
		key   string
		label string
	}{
		{"dob", "DOB"},
		{"date_of_birth", "DOB"},
		{"birth_date", "DOB"},
		{"birthdate", "DOB"},
		{"fin", "FIN"},
		{"fayda_fin", "FIN"},
		{"national_id", "FIN"},
		{"national_id_number", "FIN"},
	}
	for _, v := range variants {
		input := map[string]interface{}{v.key: "sensitive-value", "safe": "ok"}
		result := StripPII(input)
		if _, ok := result[v.key]; ok {
			t.Errorf("%s should have been stripped", v.key)
		}
		if result["safe"] != "ok" {
			t.Errorf("safe field should be preserved when stripping %s", v.key)
		}
	}
}

func TestStripPII_CaseInsensitive(t *testing.T) {
	input := map[string]interface{}{
		"DOB":      "1990-01-01",
		"Date_Of_Birth": "1990-01-01",
		"FIN":      "FIN123",
		"safe":     "ok",
	}
	result := StripPII(input)
	if _, ok := result["DOB"]; ok {
		t.Error("DOB (uppercase) should have been stripped")
	}
	if _, ok := result["Date_Of_Birth"]; ok {
		t.Error("Date_Of_Birth should have been stripped")
	}
	if _, ok := result["FIN"]; ok {
		t.Error("FIN (uppercase) should have been stripped")
	}
	if result["safe"] != "ok" {
		t.Error("safe field should be preserved")
	}
}

func TestStripPII_DOBSmugglingAttempt(t *testing.T) {
	smugglingAttempts := []map[string]interface{}{
		{"dob": "1990-01-01", "name": "test"},
		{"date_of_birth": "1990-01-01"},
		{"birth_date": "1990-01-01"},
		{"birthdate": "1990-01-01"},
		{"fin": "FIN-123456"},
		{"fayda_fin": "FAYDA-FIN-123"},
		{"national_id": "NID-12345"},
		{"national_id_number": "NIN-12345"},
		{"DOB": "1990-01-01", "Name": "test"},
		{"FIN": "FIN123"},
	}
	for i, attempt := range smugglingAttempts {
		result := StripPII(attempt)
		if len(result) != len(attempt)-1 {
			t.Errorf("smuggling attempt %d: expected %d fields stripped, got %d fields remaining: %v",
				i, 1, len(result), result)
		}
	}
}

func TestStripPII_MultiplePII(t *testing.T) {
	input := map[string]interface{}{
		"dob":    "1990-01-01",
		"fin":    "FIN123",
		"name":   "test",
		"email":  "test@example.com",
	}
	result := StripPII(input)
	if len(result) != 2 {
		t.Errorf("expected 2 fields, got %d: %v", len(result), result)
	}
}

func TestStripPIIFromConsent_Nil(t *testing.T) {
	result := StripPIIFromConsent(nil)
	if result != nil {
		t.Fatal("expected nil for nil input")
	}
}

func TestStripPIIFromConsent_Passthrough(t *testing.T) {
	preview := &ConsentPreview{
		MerchantName:    "Test Merchant",
		RequestedScopes: []string{"openid", "profile"},
		DOBNotIncluded:  true,
		FINNotIncluded:  true,
	}
	result := StripPIIFromConsent(preview)
	if result != preview {
		t.Fatal("expected same pointer back")
	}
	if result.MerchantName != "Test Merchant" {
		t.Error("merchant name should be preserved")
	}
}
