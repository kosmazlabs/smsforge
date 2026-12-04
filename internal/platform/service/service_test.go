package service

import "testing"

func TestInventoryContainsExactlySevenUniqueServices(t *testing.T) {
	t.Parallel()

	all := All()
	if len(all) != 7 {
		t.Fatalf("len(All()) = %d, want 7", len(all))
	}
	seen := make(map[string]struct{}, len(all))
	for _, descriptor := range all {
		if err := descriptor.Validate(); err != nil {
			t.Errorf("%q failed validation: %v", descriptor.Name, err)
		}
		if _, exists := seen[descriptor.Name]; exists {
			t.Errorf("duplicate service %q", descriptor.Name)
		}
		seen[descriptor.Name] = struct{}{}
	}

	mutated := ControlAPI
	mutated.DefaultHTTPAddress = ":9999"
	if err := mutated.Validate(); err == nil {
		t.Fatal("mutated descriptor unexpectedly validated")
	}
}
