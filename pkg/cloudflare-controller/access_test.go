package cloudflarecontroller

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloudflare/cloudflare-go"
	"github.com/go-logr/logr"
	"github.com/mumeinosato/cloudflare-tunnel-ingress-controller/pkg/exposure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeCloudflare serves the API endpoints used by PutExposures and records the write requests.
type fakeCloudflare struct {
	applications string
	policies     string
	accessStatus int
	createStatus int
	writes       []string
	bodies       map[string]map[string]any
}

func (f *fakeCloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		request := r.Method + " " + r.URL.Path
		f.writes = append(f.writes, request)
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		f.bodies[request] = body
	}

	result, status := "{}", http.StatusOK
	switch {
	case strings.Contains(r.URL.Path, "/access/") && f.accessStatus != 0:
		status = f.accessStatus
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access/apps") && f.createStatus != 0:
		status = f.createStatus
	case r.Method != http.MethodGet:
	case strings.HasSuffix(r.URL.Path, "/access/apps"):
		result = f.applications
	case strings.HasSuffix(r.URL.Path, "/access/policies"):
		result = f.policies
	case r.URL.Path == "/zones":
		result = `[{"id":"zone","name":"example.com"}]`
	case strings.HasSuffix(r.URL.Path, "/dns_records"):
		result = "[]"
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status != http.StatusOK {
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000,"message":"failed"}]}`)
		return
	}
	_, _ = io.WriteString(w, `{"success":true,"errors":[],"messages":[],"result":`+result+`,"result_info":{"page":1,"per_page":25,"total_pages":1,"count":1,"total_count":1}}`)
}

func (f *fakeCloudflare) put(t *testing.T, exposures []exposure.Exposure, requirements []exposure.AccessRequirement) error {
	t.Helper()
	f.bodies = map[string]map[string]any{}
	if f.applications == "" {
		f.applications = "[]"
	}
	f.policies = `[{"id":"p1","name":"users"},{"id":"p2","name":"admins"},{"id":"p3","name":"twice"},{"id":"p4","name":"twice"}]`
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	client, err := cloudflare.NewWithAPIToken("token", cloudflare.BaseURL(server.URL), cloudflare.UsingRetryPolicy(0, 0, 0), cloudflare.UsingRateLimit(1000))
	require.NoError(t, err)
	return NewTunnelClient(logr.Discard(), client, "acc", "tunnel-id", "home").PutExposures(context.Background(), exposures, requirements)
}

func (f *fakeCloudflare) tunnelHostnames() []string {
	result := []string{}
	config, _ := f.bodies[writeTunnel]["config"].(map[string]any)
	rules, _ := config["ingress"].([]any)
	for _, rule := range rules {
		if hostname, ok := rule.(map[string]any)["hostname"].(string); ok && hostname != "" {
			result = append(result, hostname)
		}
	}
	return result
}

const (
	writeTunnel = "PUT /accounts/acc/cfd_tunnel/tunnel-id/configurations"
	writeDNS    = "POST /zones/zone/dns_records"
	createApp   = "POST /accounts/acc/access/apps"
	updateApp   = "PUT /accounts/acc/access/apps/a1"
	deleteApp   = "DELETE /accounts/acc/access/apps/a1"

	managedApp = `[{"id":"a1","type":"self_hosted","name":"mail.example.com [k8s:home]","domain":"mail.example.com","session_duration":"72h","allowed_idps":["idp"],"destinations":[{"type":"public","uri":"mail.example.com"}],"policies":[{"id":"p2","precedence":2},{"id":"p1","precedence":1}]}]`
	manualApp  = `[{"id":"a1","type":"self_hosted","name":"mail","domain":"mail.example.com","policies":[{"id":"p1","precedence":1}]}]`
)

func mailExposure() []exposure.Exposure {
	return []exposure.Exposure{{Hostname: "mail.example.com", ServiceTarget: "http://mail.default.svc.cluster.local:80", PathPrefix: "/"}}
}

func mailRequirement(policies ...string) []exposure.AccessRequirement {
	return []exposure.AccessRequirement{{Hostname: "mail.example.com", PolicyNames: policies}}
}

func TestPutExposuresAccess(t *testing.T) {
	published := []string{"mail.example.com"}

	for _, tc := range []struct {
		name          string
		fake          fakeCloudflare
		exposures     []exposure.Exposure
		requirements  []exposure.AccessRequirement
		wantWrites    []string
		wantHostnames []string
		wantFailure   string
		wantErr       bool
	}{
		{
			name:          "without_annotation",
			exposures:     mailExposure(),
			wantWrites:    []string{writeTunnel, writeDNS},
			wantHostnames: published,
		},
		{
			name:          "without_annotation_and_permission",
			fake:          fakeCloudflare{accessStatus: http.StatusForbidden},
			exposures:     mailExposure(),
			wantWrites:    []string{writeTunnel, writeDNS},
			wantHostnames: published,
		},
		{
			name:          "without_annotation_manual_application_is_kept",
			fake:          fakeCloudflare{applications: manualApp},
			exposures:     mailExposure(),
			wantWrites:    []string{writeTunnel, writeDNS},
			wantHostnames: published,
		},
		{
			name:          "created_before_exposing",
			exposures:     mailExposure(),
			requirements:  mailRequirement("users"),
			wantWrites:    []string{createApp, writeTunnel, writeDNS},
			wantHostnames: published,
		},
		{
			name:         "nothing_changes_without_permission",
			fake:         fakeCloudflare{accessStatus: http.StatusForbidden},
			exposures:    mailExposure(),
			requirements: mailRequirement("users"),
			wantErr:      true,
		},
		{
			name:         "not_exposed_if_creation_fails",
			fake:         fakeCloudflare{createStatus: http.StatusBadRequest},
			exposures:    mailExposure(),
			requirements: mailRequirement("users"),
			wantWrites:   []string{createApp, writeTunnel},
			wantFailure:  "create access application",
		},
		{
			name:         "not_exposed_if_policy_is_unknown",
			exposures:    mailExposure(),
			requirements: mailRequirement("typo"),
			wantWrites:   []string{writeTunnel},
			wantFailure:  "not found",
		},
		{
			name:         "not_exposed_if_policy_is_ambiguous",
			exposures:    mailExposure(),
			requirements: mailRequirement("twice"),
			wantWrites:   []string{writeTunnel},
			wantFailure:  "2 reusable access policies",
		},
		{
			name:         "not_exposed_if_annotation_is_empty",
			exposures:    mailExposure(),
			requirements: mailRequirement(),
			wantWrites:   []string{writeTunnel},
			wantFailure:  "no access policy",
		},
		{
			name:         "not_exposed_if_policies_conflict",
			exposures:    mailExposure(),
			requirements: append(mailRequirement("users"), mailRequirement("admins")...),
			wantWrites:   []string{writeTunnel},
			wantFailure:  "different access policies",
		},
		{
			name:          "unknown_policy_keeps_managed_application",
			fake:          fakeCloudflare{applications: managedApp},
			exposures:     mailExposure(),
			requirements:  mailRequirement("typo"),
			wantWrites:    []string{writeTunnel, writeDNS},
			wantHostnames: published,
			wantFailure:   "not found",
		},
		{
			name:          "up_to_date",
			fake:          fakeCloudflare{applications: managedApp},
			exposures:     mailExposure(),
			requirements:  mailRequirement("users", "admins"),
			wantWrites:    []string{writeTunnel, writeDNS},
			wantHostnames: published,
		},
		{
			name:          "updated",
			fake:          fakeCloudflare{applications: managedApp},
			exposures:     mailExposure(),
			requirements:  mailRequirement("admins"),
			wantWrites:    []string{updateApp, writeTunnel, writeDNS},
			wantHostnames: published,
		},
		{
			name:          "manual_application_is_untouched",
			fake:          fakeCloudflare{applications: manualApp},
			exposures:     mailExposure(),
			requirements:  mailRequirement("admins"),
			wantWrites:    []string{writeTunnel, writeDNS},
			wantHostnames: published,
			wantFailure:   "not managed by this controller",
		},
		{
			name:          "deleted_if_annotation_is_removed",
			fake:          fakeCloudflare{applications: managedApp},
			exposures:     mailExposure(),
			wantWrites:    []string{writeTunnel, writeDNS, deleteApp},
			wantHostnames: published,
		},
		{
			name:       "deleted_after_ingress_is_removed",
			fake:       fakeCloudflare{applications: managedApp},
			wantWrites: []string{writeTunnel, deleteApp},
		},
		{
			name:         "kept_if_service_is_missing",
			fake:         fakeCloudflare{applications: managedApp},
			requirements: mailRequirement("users", "admins"),
			wantWrites:   []string{writeTunnel},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fake.put(t, tc.exposures, tc.requirements)

			var accessErr *AccessError
			switch {
			case tc.wantErr:
				require.Error(t, err)
				assert.NotErrorAs(t, err, &accessErr)
			case tc.wantFailure != "":
				require.ErrorAs(t, err, &accessErr)
				assert.ErrorContains(t, accessErr.Failures["mail.example.com"], tc.wantFailure)
			default:
				require.NoError(t, err)
			}
			assert.Equal(t, tc.wantWrites, tc.fake.writes)
			assert.ElementsMatch(t, tc.wantHostnames, tc.fake.tunnelHostnames())
		})
	}
}

func TestAccessApplicationRequests(t *testing.T) {
	created := fakeCloudflare{}
	require.NoError(t, created.put(t, mailExposure(), mailRequirement("admins", "users")))
	body := created.bodies[createApp]
	assert.Equal(t, "mail.example.com [k8s:home]", body["name"])
	assert.Equal(t, "self_hosted", body["type"])
	assert.Equal(t, "mail.example.com", body["domain"])
	assert.Equal(t, []any{"p2", "p1"}, body["policies"])

	// settings changed in the dashboard survive a policy change
	updated := fakeCloudflare{applications: managedApp}
	require.NoError(t, updated.put(t, mailExposure(), mailRequirement("admins")))
	body = updated.bodies[updateApp]
	assert.Equal(t, []any{"p2"}, body["policies"])
	assert.Equal(t, "72h", body["session_duration"])
	assert.Equal(t, []any{"idp"}, body["allowed_idps"])
	assert.Equal(t, "mail.example.com [k8s:home]", body["name"])
}

func TestAccessApplicationOfOtherTunnelIsNotManaged(t *testing.T) {
	fake := fakeCloudflare{applications: strings.ReplaceAll(managedApp, "k8s:home", "k8s:other")}
	require.NoError(t, fake.put(t, mailExposure(), nil))
	assert.Equal(t, []string{writeTunnel, writeDNS}, fake.writes)
}
