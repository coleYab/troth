package consent

import (
	"log/slog"
	"strings"
)

var piiFields = []struct {
	key      string
	label    string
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

func StripPII(data map[string]interface{}) map[string]interface{} {
	if data == nil {
		return nil
	}
	result := make(map[string]interface{}, len(data))
	stripped := make(map[string]string)
	for k, v := range data {
		lower := strings.ToLower(k)
		found := false
		for _, pf := range piiFields {
			if lower == pf.key {
				stripped[pf.label] = k
				found = true
				break
			}
		}
		if !found {
			result[k] = v
		}
	}
	if len(stripped) > 0 {
		fields := make([]string, 0, len(stripped))
		for label, original := range stripped {
			fields = append(fields, label)
			slog.Warn("PII field stripped from response payload",
				"pii_type", label,
				"original_key", original,
			)
		}
	}
	return result
}

func StripPIIFromConsent(consent *ConsentPreview) *ConsentPreview {
	if consent == nil {
		return nil
	}
	return consent
}

type ConsentPreview struct {
	MerchantName          string   `json:"merchant_name"`
	MerchantID            string   `json:"merchant_id"`
	RequestedScopes       []string `json:"requested_scopes"`
	DOBNotIncluded        bool     `json:"dob_not_included"`
	FINNotIncluded        bool     `json:"fin_not_included"`
	ExistingConsentID     string   `json:"existing_consent_id,omitempty"`
	ExistingScopesGranted []string `json:"existing_scopes_granted,omitempty"`
}
