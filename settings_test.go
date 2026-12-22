package main

import "testing"

func TestCPULimitGuardValidate(t *testing.T) {
	s := appSettings{Theme: "auto", AutoUpdateTime: "03:30"}
	if err := validateSettings(&s); err != nil || s.CPULimitGuardPct != 26 {
		t.Fatalf("default guard=%v err=%v", s.CPULimitGuardPct, err)
	}
	s.CPULimitGuardPct = 100
	if err := validateSettings(&s); err != nil || s.CPULimitGuardPct != 100 {
		t.Fatalf("jio guard=%v err=%v", s.CPULimitGuardPct, err)
	}
	s.CPULimitGuardPct = 1001
	if err := validateSettings(&s); err == nil {
		t.Fatal("guard >1000 should fail")
	}
}
