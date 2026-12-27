package cloudflarecontroller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/cloudflare/cloudflare-go"
	"github.com/mumeinosato/cloudflare-tunnel-ingress-controller/pkg/exposure"
	"github.com/pkg/errors"
)

// managedAccessApplicationNameFormat marks the Access applications managed by this controller.
// The name is visible on the login page, so keep it short.
const managedAccessApplicationNameFormat = "%s [k8s:%s]"

// AccessError reports the hostnames for which Cloudflare Access could not be configured as required.
// All the other hostnames have been processed normally when this error is returned.
type AccessError struct {
	Failures map[string]error
}

func (e *AccessError) Error() string {
	var messages []string
	for hostname, err := range e.Failures {
		messages = append(messages, fmt.Sprintf("%s: %s", hostname, err))
	}
	slices.Sort(messages)
	return "configure cloudflare access: " + strings.Join(messages, "; ")
}

// accessPlan is the result of comparing the required protection with the existing Access applications.
type accessPlan struct {
	toCreate []accessApplicationCreate
	toUpdate []accessApplicationUpdate
	// toDelete are managed applications which are not required anymore.
	toDelete []cloudflare.AccessApplication
	// failures are hostnames whose requirement could not be satisfied.
	failures map[string]error
	// withheld are hostnames which must not be exposed, since nothing protects them.
	withheld map[string]struct{}
}

type accessApplicationCreate struct {
	Hostname  string
	PolicyIDs []string
}

type accessApplicationUpdate struct {
	Old       cloudflare.AccessApplication
	PolicyIDs []string
}

func planAccess(requirements []exposure.AccessRequirement, policies []cloudflare.AccessPolicy, applications []cloudflare.AccessApplication, tunnelName string) accessPlan {
	plan := accessPlan{
		failures: make(map[string]error),
		withheld: make(map[string]struct{}),
	}

	merged, conflicts := mergeAccessRequirements(requirements)

	for _, requirement := range merged {
		hostname := requirement.Hostname
		managed, unmanaged := findAccessApplications(applications, hostname, tunnelName)

		policyIDs, err := resolveAccessPolicyIDs(requirement.PolicyNames, policies)
		if _, conflicted := conflicts[hostname]; conflicted {
			err = errors.New("ingresses sharing this hostname specify different access policies")
		}

		switch {
		case err != nil:
			plan.failures[hostname] = err
			// an existing application keeps protecting the hostname, otherwise it must not be exposed.
			if managed == nil && unmanaged == nil {
				plan.withheld[hostname] = struct{}{}
			}
		case managed != nil:
			if !slices.Equal(policyIDs, accessApplicationPolicyIDs(*managed)) {
				plan.toUpdate = append(plan.toUpdate, accessApplicationUpdate{Old: *managed, PolicyIDs: policyIDs})
			}
		case unmanaged != nil:
			plan.failures[hostname] = errors.Errorf("access application %q is not managed by this controller, it is left untouched; delete it to let this controller manage the hostname", unmanaged.Name)
		default:
			plan.toCreate = append(plan.toCreate, accessApplicationCreate{Hostname: hostname, PolicyIDs: policyIDs})
		}
	}

	for _, application := range applications {
		if !isManagedAccessApplication(application, tunnelName) {
			continue
		}
		required := slices.ContainsFunc(merged, func(item exposure.AccessRequirement) bool {
			return item.Hostname == accessApplicationHostname(application.Domain)
		})
		if !required {
			plan.toDelete = append(plan.toDelete, application)
		}
	}

	return plan
}

// mergeAccessRequirements returns one requirement per hostname, and the hostnames with contradicting policies.
func mergeAccessRequirements(requirements []exposure.AccessRequirement) ([]exposure.AccessRequirement, map[string]struct{}) {
	var merged []exposure.AccessRequirement
	conflicts := make(map[string]struct{})
	for _, item := range requirements {
		item.Hostname = strings.ToLower(item.Hostname)
		index := slices.IndexFunc(merged, func(other exposure.AccessRequirement) bool {
			return other.Hostname == item.Hostname
		})
		if index < 0 {
			merged = append(merged, item)
		} else if !slices.Equal(merged[index].PolicyNames, item.PolicyNames) {
			conflicts[item.Hostname] = struct{}{}
		}
	}
	return merged, conflicts
}

func resolveAccessPolicyIDs(names []string, policies []cloudflare.AccessPolicy) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("no access policy is specified")
	}
	var result []string
	for _, name := range names {
		var ids []string
		for _, policy := range policies {
			if policy.Name == name {
				ids = append(ids, policy.ID)
			}
		}
		if len(ids) == 0 {
			return nil, errors.Errorf("reusable access policy %q not found", name)
		}
		if len(ids) > 1 {
			return nil, errors.Errorf("%d reusable access policies are named %q", len(ids), name)
		}
		if !slices.Contains(result, ids[0]) {
			result = append(result, ids[0])
		}
	}
	return result, nil
}

// findAccessApplications finds the applications which protect the whole hostname.
func findAccessApplications(applications []cloudflare.AccessApplication, hostname string, tunnelName string) (managed *cloudflare.AccessApplication, unmanaged *cloudflare.AccessApplication) {
	for i := range applications {
		application := &applications[i]
		if application.Type != cloudflare.SelfHosted {
			continue
		}
		covers := accessApplicationHostname(application.Domain) == hostname ||
			slices.ContainsFunc(application.Destinations, func(item cloudflare.AccessDestination) bool {
				return item.Type == cloudflare.AccessDestinationPublic && accessApplicationHostname(item.URI) == hostname
			})
		if !covers {
			continue
		}
		if isManagedAccessApplication(*application, tunnelName) {
			managed = application
		} else {
			unmanaged = application
		}
	}
	return managed, unmanaged
}

func isManagedAccessApplication(application cloudflare.AccessApplication, tunnelName string) bool {
	return application.Type == cloudflare.SelfHosted &&
		application.Name == renderAccessApplicationName(accessApplicationHostname(application.Domain), tunnelName)
}

func renderAccessApplicationName(hostname string, tunnelName string) string {
	return fmt.Sprintf(managedAccessApplicationNameFormat, hostname, tunnelName)
}

func accessApplicationHostname(domain string) string {
	return strings.ToLower(strings.TrimSuffix(domain, "/"))
}

func accessApplicationPolicyIDs(application cloudflare.AccessApplication) []string {
	policies := slices.Clone(application.Policies)
	slices.SortStableFunc(policies, func(a, b cloudflare.AccessPolicy) int {
		return a.Precedence - b.Precedence
	})
	var result []string
	for _, policy := range policies {
		result = append(result, policy.ID)
	}
	return result
}

// ensureAccessApplications creates and updates Access applications. It must be called before exposing the hostnames.
func (t *TunnelClient) ensureAccessApplications(ctx context.Context, requirements []exposure.AccessRequirement) (accessPlan, error) {
	account := cloudflare.AccountIdentifier(t.accountId)

	applications, _, err := t.cfClient.ListAccessApplications(ctx, account, cloudflare.ListAccessApplicationsParams{})
	if err != nil {
		if len(requirements) == 0 && isPermissionError(err) {
			// Access is optional, an API token without Access permissions is fine as long as nothing requires it.
			t.logger.V(1).Info("skip cloudflare access, no permission to list access applications", "error", err.Error())
			return accessPlan{}, nil
		}
		return accessPlan{}, errors.Wrap(err, "list access applications")
	}

	var policies []cloudflare.AccessPolicy
	if len(requirements) > 0 {
		policies, _, err = t.cfClient.ListAccessPolicies(ctx, account, cloudflare.ListAccessPoliciesParams{})
		if err != nil {
			return accessPlan{}, errors.Wrap(err, "list reusable access policies")
		}
	}

	plan := planAccess(requirements, policies, applications, t.tunnelName)

	for _, item := range plan.toCreate {
		t.logger.Info("create access application", "hostname", item.Hostname, "policy-ids", item.PolicyIDs)
		_, err := t.cfClient.CreateAccessApplication(ctx, account, cloudflare.CreateAccessApplicationParams{
			Name:         renderAccessApplicationName(item.Hostname, t.tunnelName),
			Type:         cloudflare.SelfHosted,
			Domain:       item.Hostname,
			Destinations: []cloudflare.AccessDestination{{Type: cloudflare.AccessDestinationPublic, URI: item.Hostname}},
			Policies:     item.PolicyIDs,
		})
		if err != nil {
			plan.failures[item.Hostname] = errors.Wrap(err, "create access application")
			plan.withheld[item.Hostname] = struct{}{}
		}
	}

	for _, item := range plan.toUpdate {
		hostname := accessApplicationHostname(item.Old.Domain)
		t.logger.Info("update access application", "id", item.Old.ID, "hostname", hostname, "policy-ids", item.PolicyIDs)
		_, err := t.cfClient.UpdateAccessApplication(ctx, account, updateAccessApplicationParams(item.Old, item.PolicyIDs))
		if err != nil {
			plan.failures[hostname] = errors.Wrap(err, "update access application")
		}
	}

	return plan, nil
}

// deleteAccessApplications must be called after the hostnames of deleted ingresses are not exposed anymore.
func (t *TunnelClient) deleteAccessApplications(ctx context.Context, applications []cloudflare.AccessApplication) error {
	for _, item := range applications {
		t.logger.Info("delete access application", "id", item.ID, "name", item.Name)
		err := t.cfClient.DeleteAccessApplication(ctx, cloudflare.AccountIdentifier(t.accountId), item.ID)
		if err != nil {
			return errors.Wrapf(err, "delete access application %s", item.Name)
		}
	}
	return nil
}

// updateAccessApplicationParams only changes the policies. The API replaces the whole application,
// so settings changed elsewhere, such as the session duration, have to be sent back.
func updateAccessApplicationParams(old cloudflare.AccessApplication, policyIDs []string) cloudflare.UpdateAccessApplicationParams {
	return cloudflare.UpdateAccessApplicationParams{
		ID:                             old.ID,
		AllowedIdps:                    old.AllowedIdps,
		AppLauncherVisible:             old.AppLauncherVisible,
		AutoRedirectToIdentity:         old.AutoRedirectToIdentity,
		CorsHeaders:                    old.CorsHeaders,
		CustomDenyMessage:              old.CustomDenyMessage,
		CustomDenyURL:                  old.CustomDenyURL,
		CustomNonIdentityDenyURL:       old.CustomNonIdentityDenyURL,
		Domain:                         old.Domain,
		EnableBindingCookie:            old.EnableBindingCookie,
		GatewayRules:                   old.GatewayRules,
		HttpOnlyCookieAttribute:        old.HttpOnlyCookieAttribute,
		LogoURL:                        old.LogoURL,
		Name:                           old.Name,
		PathCookieAttribute:            old.PathCookieAttribute,
		SameSiteCookieAttribute:        old.SameSiteCookieAttribute,
		Destinations:                   old.Destinations,
		ServiceAuth401Redirect:         old.ServiceAuth401Redirect,
		SessionDuration:                old.SessionDuration,
		SkipInterstitial:               old.SkipInterstitial,
		Type:                           old.Type,
		AllowAuthenticateViaWarp:       old.AllowAuthenticateViaWarp,
		OptionsPreflightBypass:         old.OptionsPreflightBypass,
		CustomPages:                    old.CustomPages,
		Tags:                           old.Tags,
		SCIMConfig:                     old.SCIMConfig,
		Policies:                       &policyIDs,
		AccessAppLauncherCustomization: old.AccessAppLauncherCustomization,
	}
}

func isPermissionError(err error) bool {
	var authentication *cloudflare.AuthenticationError
	var authorization *cloudflare.AuthorizationError
	return errors.As(err, &authentication) || errors.As(err, &authorization)
}
