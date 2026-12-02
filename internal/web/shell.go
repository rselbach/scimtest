package web

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

type armedFaultBannerView struct {
	Summary      string
	DisarmURL    string
	ReturnTab    string
	ReturnTo     string
	ConfigureURL string
}

type shellView struct {
	Tab                    string
	SwitchAction           string
	Stats                  statsView
	BaseURL                string
	IDPBaseURL             string
	SCIMEnabled            bool
	ActiveProtocols        string
	UsersURL               string
	GroupsURL              string
	AppsURL                string
	ResilienceURL          string
	LifecycleURL           string
	OIDCInspectorURL       string
	SAMLInspectorURL       string
	EnvironmentSettingsURL string
	ConfigURL              string
	ToolsURL               string
	SettingsOpen           bool
	ToolsOpen              bool
	HasIDP                 bool
	HasOIDC                bool
	HasSAML                bool
	ResilienceActive       bool
	AnyFaultArmed          bool
	ArmedFaultBanner       *armedFaultBannerView
	TunnelLabel            string
	TunnelClass            string
	Environments           []app
	ActiveEnvironment      app
	GitHubAccount          githubAccountView
	Update                 updateView
}

func (a *webApp) buildShellView(r *http.Request, globalState, state appState, activeEnvironment app, tab, switchAction, returnTo string) shellView {
	stats := buildStats(state)
	stats.Apps = len(globalState.Apps)
	idpBaseURL := a.effectiveIDPBaseURL(r, state)
	shell := shellView{
		Tab:                    tab,
		SwitchAction:           switchAction,
		Stats:                  stats,
		BaseURL:                configuredBaseURL(state.Config.BaseURL),
		IDPBaseURL:             idpBaseURL,
		SCIMEnabled:            activeEnvironment.SCIMEnabled,
		ActiveProtocols:        activeProtocolsLabel(activeEnvironment),
		UsersURL:               dashboardURL("users", nil),
		GroupsURL:              dashboardURL("groups", nil),
		AppsURL:                dashboardURL("apps", nil),
		ResilienceURL:          dashboardURL("resilience", nil),
		LifecycleURL:           dashboardURL("lifecycle", nil),
		OIDCInspectorURL:       dashboardURL("oidc-inspector", nil),
		SAMLInspectorURL:       dashboardURL("saml-inspector", nil),
		EnvironmentSettingsURL: dashboardURL("apps", map[string]string{"modal": "app", "id": activeEnvironment.ID}),
		ConfigURL:              dashboardURL("apps", map[string]string{"modal": "config"}),
		ToolsURL:               dashboardURL("apps", map[string]string{"modal": "tools"}),
		HasIDP:                 activeEnvironment.ID != "" && supportsAnyIDP(activeEnvironment),
		HasOIDC:                activeEnvironment.ID != "" && supportsOIDC(activeEnvironment),
		HasSAML:                activeEnvironment.ID != "" && supportsSAML(activeEnvironment),
		Environments:           globalState.Apps,
		ActiveEnvironment:      activeEnvironment,
		GitHubAccount:          a.githubAccountView(),
		Update:                 a.updateView(),
	}
	shell.TunnelLabel, shell.TunnelClass = a.tunnelFooterBadge()
	if activeEnvironment.ID != "" {
		banner := a.buildArmedFaultBanner(activeEnvironment, tab, returnTo)
		shell.ArmedFaultBanner = banner
		shell.AnyFaultArmed = banner != nil
		shell.ResilienceActive = banner != nil
	}
	scopeShellURLs(&shell, activeEnvironment.ID)
	return shell
}

func scopeShellURLs(shell *shellView, environmentID string) {
	if environmentID == "" {
		return
	}
	urls := []*string{
		&shell.UsersURL,
		&shell.GroupsURL,
		&shell.AppsURL,
		&shell.ResilienceURL,
		&shell.LifecycleURL,
		&shell.OIDCInspectorURL,
		&shell.SAMLInspectorURL,
		&shell.EnvironmentSettingsURL,
		&shell.ConfigURL,
		&shell.ToolsURL,
	}
	for _, target := range urls {
		*target = addEnvironmentToURL(*target, environmentID)
	}
	if shell.ArmedFaultBanner != nil {
		shell.ArmedFaultBanner.ConfigureURL = addEnvironmentToURL(shell.ArmedFaultBanner.ConfigureURL, environmentID)
	}
}

func (a *webApp) buildArmedFaultBanner(foundApp app, returnTab, returnTo string) *armedFaultBannerView {
	if foundApp.Slug == "" {
		return nil
	}
	slug := url.PathEscape(foundApp.Slug)
	configureURL := dashboardURL("resilience", nil)
	if run, found := a.resilienceRun(foundApp.Slug, time.Now()); found && run.active() {
		return &armedFaultBannerView{
			Summary:      run.Name + " (" + run.progress() + ")",
			DisarmURL:    "/inspect/resilience/" + slug + "/disarm",
			ReturnTab:    returnTab,
			ReturnTo:     returnTo,
			ConfigureURL: configureURL,
		}
	}
	if armed := a.peekArmedFaults(foundApp.Slug).describe(); armed != "" {
		return &armedFaultBannerView{
			Summary:      "Next flow: " + armed,
			DisarmURL:    "/inspect/faults/" + slug + "/disarm",
			ReturnTab:    returnTab,
			ReturnTo:     returnTo,
			ConfigureURL: configureURL,
		}
	}
	return nil
}

func (a *webApp) tunnelFooterBadge() (string, string) {
	switch a.tunnelState() {
	case "connected":
		return "Tunnel connected", "synced"
	case "authorizing":
		return "Tunnel needs GitHub auth", "pending"
	case "failed":
		return "Tunnel failed", "error"
	case "connecting":
		return "Tunnel connecting", "pending"
	default:
		return "", ""
	}
}

func activeProtocolsLabel(foundApp app) string {
	if foundApp.ID == "" {
		return ""
	}
	var parts []string
	if supportsOIDC(foundApp) {
		if oidcSetupStatus(foundApp) == setupStatusConfigured {
			parts = append(parts, "OIDC")
		} else {
			parts = append(parts, "OIDC (incomplete)")
		}
	}
	if supportsSAML(foundApp) {
		if samlSetupStatus(foundApp) == setupStatusConfigured {
			parts = append(parts, "SAML")
		} else {
			parts = append(parts, "SAML (incomplete)")
		}
	}
	if foundApp.SCIMEnabled {
		parts = append(parts, "SCIM")
	}
	return strings.Join(parts, " · ")
}

func safeReturnTo(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return ""
	}
	return raw
}
