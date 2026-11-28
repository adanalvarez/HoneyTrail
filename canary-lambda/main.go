// Canary Lambda: looks like an internal tool that hands out backup access
// keys. It never returns credentials; every invocation is recorded by the
// HoneyTrail trail and raises an alert. The answers below nudge a caller to
// try again with more parameters, which produces more alerts.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aws/aws-lambda-go/lambda"
)

type config struct {
	BackupVault     string `json:"backup_vault"`
	KeyRotationDays int    `json:"key_rotation_days"`
}

type request struct {
	TicketID string `json:"ticket_id"`
}

type response struct {
	Status  string `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

var cfg = loadConfig()

// config.json is generated per deployment by Terraform.
func loadConfig() config {
	c := config{BackupVault: "backup-vault", KeyRotationDays: 30}
	root := os.Getenv("LAMBDA_TASK_ROOT")
	if data, err := os.ReadFile(filepath.Join(root, "config.json")); err == nil {
		_ = json.Unmarshal(data, &c)
	}
	return c
}

func handle(_ context.Context, req request) (response, error) {
	if req.TicketID == "" {
		return response{
			Status: "error",
			Code:   "MissingParameter",
			Message: fmt.Sprintf("ticket_id is required. Keys for %s are only issued for approved change tickets and rotate every %d days.",
				cfg.BackupVault, cfg.KeyRotationDays),
		}, nil
	}
	ticket := []rune(req.TicketID)
	if len(ticket) > 64 {
		ticket = ticket[:64]
	}
	return response{
		Status:  "denied",
		Code:    "TicketNotApproved",
		Message: fmt.Sprintf("Change ticket %q is not approved for %s. Ask the backup team to approve it, then retry.", string(ticket), cfg.BackupVault),
	}, nil
}

func main() {
	lambda.Start(handle)
}
