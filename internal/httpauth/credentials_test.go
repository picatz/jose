package httpauth

import "testing"

func TestCredential(t *testing.T) {
	for _, scheme := range []string{"DPoP", "Bearer"} {
		for _, bad := range []string{"", "a,b", "a b", "a\tb", "a\r\nb", "a\x00", "=", "x=y", "á"} {
			if value, ok := Credential([]string{scheme + " " + bad}, scheme); ok || value != "" {
				t.Errorf("accepted %q", bad)
			}
		}
		field := scheme + "   azAZ09-._~+/=="
		if got, ok := Credential([]string{field}, scheme); !ok || got != "azAZ09-._~+/==" {
			t.Errorf("invalid result for %q", field)
		}
		if _, ok := Credential([]string{field, field}, scheme); ok {
			t.Errorf("accepted duplicate %s fields", scheme)
		}
	}
}
