package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigFromTaskRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"backup_vault":"backup-vault-abc123","key_rotation_days":7}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LAMBDA_TASK_ROOT", dir)
	c := loadConfig()
	if c.BackupVault != "backup-vault-abc123" || c.KeyRotationDays != 7 {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestMissingTicketAsksForOne(t *testing.T) {
	resp, err := handle(context.Background(), request{})
	if err != nil || resp.Code != "MissingParameter" || !strings.Contains(resp.Message, "ticket_id") {
		t.Fatalf("unexpected response: %+v, %v", resp, err)
	}
}

func TestTicketIsDeniedAndTruncated(t *testing.T) {
	resp, err := handle(context.Background(), request{TicketID: strings.Repeat("A", 500)})
	if err != nil || resp.Code != "TicketNotApproved" {
		t.Fatalf("unexpected response: %+v, %v", resp, err)
	}
	if !strings.Contains(resp.Message, `"`+strings.Repeat("A", 64)+`"`) {
		t.Fatalf("ticket id not truncated: %s", resp.Message)
	}
}
