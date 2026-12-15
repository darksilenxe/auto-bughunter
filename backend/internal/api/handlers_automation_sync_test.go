package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"auto-bughunter/backend/internal/storage"
)

type programSyncResponse struct {
	Status      string   `json:"status"`
	Created     int      `json:"created"`
	Updated     int      `json:"updated"`
	Skipped     int      `json:"skipped"`
	CampaignIDs []string `json:"campaignIds"`
	Errors      []struct {
		Program string `json:"program"`
		Target  string `json:"target"`
		Error   string `json:"error"`
	} `json:"errors"`
}

func TestHandleAutomationProgramSync_CreatesCampaignsFromProgramTargets(t *testing.T) {
	repo := storage.NewMemoryStore()
	srv := &Server{
		repo:                       repo,
		defaultMinROI:              75,
		defaultDailyScanLimit:      30,
		defaultDailyRuntimeMinutes: 240,
		defaultDailyProbeLimit:     5000,
	}
	body := map[string]any{
		"defaultIntervalMin":              180,
		"defaultCampaignDispatchStrategy": "oldest-last-run",
		"programs": []map[string]any{
			{
				"name":             "Acme Program",
				"allowedTargets":   "acme.example.com, https://api.acme.example.com",
				"excludeHosts":     "login.acme.example.com",
				"excludePaths":     "/logout, /healthz",
				"programRules":     "no automated account takeover\nno dos testing",
				"allowDestructive": false,
			},
		},
	}
	raw, _ := json.Marshal(body)
	req := authRequest(http.MethodPost, "/api/automation/program-sync", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	srv.handleAutomationProgramSync(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp programSyncResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("expected valid JSON response: %v", err)
	}
	if resp.Created != 2 || resp.Updated != 0 || resp.Skipped != 0 {
		t.Fatalf("unexpected sync counts: %+v", resp)
	}
	if len(resp.Errors) != 0 {
		t.Fatalf("expected no sync errors, got %+v", resp.Errors)
	}
	items, err := repo.ListAutomationCampaigns(context.Background(), "default", false, 10)
	if err != nil {
		t.Fatalf("list campaigns: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 campaigns, got %d", len(items))
	}
	for _, campaign := range items {
		if campaign.ProgramName != "Acme Program" {
			t.Fatalf("expected program name propagated, got %q", campaign.ProgramName)
		}
		if campaign.Active {
			t.Fatalf("expected synced campaigns inactive by default")
		}
		if campaign.Options.CampaignDispatchStrategy != "oldest_last_run" {
			t.Fatalf("expected oldest_last_run dispatch strategy, got %q", campaign.Options.CampaignDispatchStrategy)
		}
		if campaign.Options.UseSQLMapIntegration || campaign.Options.UseCommixIntegration || campaign.Options.UseXSSMapIntegration {
			t.Fatalf("expected destructive integrations disabled by allowDestructive=false")
		}
	}
}

func TestHandleAutomationProgramSync_UpdatesExistingCampaignDeterministically(t *testing.T) {
	repo := storage.NewMemoryStore()
	srv := &Server{
		repo:                       repo,
		defaultMinROI:              75,
		defaultDailyScanLimit:      30,
		defaultDailyRuntimeMinutes: 240,
		defaultDailyProbeLimit:     5000,
	}
	firstBody := map[string]any{
		"defaultIntervalMin": 60,
		"programs": []map[string]any{
			{
				"name":           "Acme Program",
				"allowedTargets": []string{"https://one.acme.example.com"},
			},
		},
	}
	firstRaw, _ := json.Marshal(firstBody)
	firstReq := authRequest(http.MethodPost, "/api/automation/program-sync", bytes.NewReader(firstRaw))
	firstReq.Header.Set("Content-Type", "application/json")
	firstRec := httptest.NewRecorder()
	srv.handleAutomationProgramSync(firstRec, firstReq)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("first sync expected 200, got %d body=%s", firstRec.Code, firstRec.Body.String())
	}
	var firstResp programSyncResponse
	_ = json.Unmarshal(firstRec.Body.Bytes(), &firstResp)
	if firstResp.Created != 1 || firstResp.Updated != 0 {
		t.Fatalf("unexpected first sync counts: %+v", firstResp)
	}

	secondBody := map[string]any{
		"defaultIntervalMin": 60,
		"programs": []map[string]any{
			{
				"name":           "Acme Program",
				"allowedTargets": []string{"https://one.acme.example.com"},
				"intervalMin":    240,
			},
		},
	}
	secondRaw, _ := json.Marshal(secondBody)
	secondReq := authRequest(http.MethodPost, "/api/automation/program-sync", bytes.NewReader(secondRaw))
	secondReq.Header.Set("Content-Type", "application/json")
	secondRec := httptest.NewRecorder()
	srv.handleAutomationProgramSync(secondRec, secondReq)
	if secondRec.Code != http.StatusOK {
		t.Fatalf("second sync expected 200, got %d body=%s", secondRec.Code, secondRec.Body.String())
	}
	var secondResp programSyncResponse
	_ = json.Unmarshal(secondRec.Body.Bytes(), &secondResp)
	if secondResp.Created != 0 || secondResp.Updated != 1 {
		t.Fatalf("unexpected second sync counts: %+v", secondResp)
	}
	if len(firstResp.CampaignIDs) != 1 || len(secondResp.CampaignIDs) != 1 || firstResp.CampaignIDs[0] != secondResp.CampaignIDs[0] {
		t.Fatalf("expected deterministic campaign IDs across sync runs, first=%v second=%v", firstResp.CampaignIDs, secondResp.CampaignIDs)
	}
	items, err := repo.ListAutomationCampaigns(context.Background(), "default", false, 10)
	if err != nil {
		t.Fatalf("list campaigns: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 campaign after update, got %d", len(items))
	}
	if items[0].IntervalMin != 240 {
		t.Fatalf("expected interval updated to 240, got %d", items[0].IntervalMin)
	}
}

func TestHandleAutomationProgramSync_RejectsActiveCampaignWithoutAuthorization(t *testing.T) {
	repo := storage.NewMemoryStore()
	srv := &Server{
		repo:                       repo,
		defaultMinROI:              75,
		defaultDailyScanLimit:      30,
		defaultDailyRuntimeMinutes: 240,
		defaultDailyProbeLimit:     5000,
	}
	body := map[string]any{
		"defaultActive": true,
		"programs": []map[string]any{
			{
				"name":           "Acme Program",
				"allowedTargets": []string{"https://one.acme.example.com"},
			},
		},
	}
	raw, _ := json.Marshal(body)
	req := authRequest(http.MethodPost, "/api/automation/program-sync", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleAutomationProgramSync(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when active campaign lacks signed authorization, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp programSyncResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if len(resp.Errors) == 0 {
		t.Fatalf("expected validation errors in response, got %+v", resp)
	}
	items, err := repo.ListAutomationCampaigns(context.Background(), "default", false, 10)
	if err != nil {
		t.Fatalf("list campaigns: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected no campaigns persisted on validation failure, got %d", len(items))
	}
}

func TestHandleAutomationProgramSync_DefaultAuthProfileValidation(t *testing.T) {
	repo := storage.NewMemoryStore()
	srv := &Server{repo: repo}
	body := map[string]any{
		"defaultAuthProfile": map[string]any{
			"username": "alice",
		},
		"programs": []map[string]any{
			{
				"name":           "Acme Program",
				"allowedTargets": []string{"https://one.acme.example.com"},
			},
		},
	}
	raw, _ := json.Marshal(body)
	req := authRequest(http.MethodPost, "/api/automation/program-sync", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.handleAutomationProgramSync(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid defaultAuthProfile, got %d body=%s", rec.Code, rec.Body.String())
	}
}
