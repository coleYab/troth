package domain

import (
	"reflect"
	"strings"
	"testing"
)

var piiFieldNames = map[string]bool{
	"dob":         true,
	"dateofbirth": true,
	"date_of_birth": true,
	"fin":         true,
	"ssn":         true,
	"passport":    true,
	"national_id": true,
}

func TestUserStruct_NoPlaintextPIIColumns(t *testing.T) {
	typ := reflect.TypeOf(User{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		lower := strings.ToLower(f.Name)
		if piiFieldNames[lower] {
			t.Errorf("User.%s is a plaintext PII field; must be removed or encrypted", f.Name)
		}
	}
}

func TestAgeAssertionStruct_NoPlaintextPIIColumns(t *testing.T) {
	typ := reflect.TypeOf(AgeAssertion{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		lower := strings.ToLower(f.Name)
		if piiFieldNames[lower] {
			t.Errorf("AgeAssertion.%s is a plaintext PII field; must be removed or encrypted", f.Name)
		}
	}
}

func TestAllDomainStructs_NoPlaintextDOBOrFIN(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeOf(User{}),
		reflect.TypeOf(AgeAssertion{}),
		reflect.TypeOf(Merchant{}),
		reflect.TypeOf(AuthorizationCode{}),
		reflect.TypeOf(Token{}),
		reflect.TypeOf(Consent{}),
		reflect.TypeOf(AuditLog{}),
		reflect.TypeOf(DeveloperApp{}),
		reflect.TypeOf(Notification{}),
		reflect.TypeOf(AuthMethodCredential{}),
		reflect.TypeOf(RateLimitEntry{}),
		reflect.TypeOf(AdminUser{}),
	}

	for _, typ := range types {
		for i := range typ.NumField() {
			f := typ.Field(i)
			lower := strings.ToLower(f.Name)
			if piiFieldNames[lower] {
				t.Errorf("%s.%s is a plaintext PII field; must be removed or encrypted", typ.Name(), f.Name)
			}
		}
	}
}
