package web

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	scimtestclient "github.com/rselbach/scimtest/client"
	"github.com/rselbach/scimtest/internal/update"
)

//go:embed templates/*.html assets/*
var templateFS embed.FS

var pageTemplate = template.Must(template.New("index.html").Funcs(template.FuncMap{
	"join":            strings.Join,
	"tamperFaultsFor": tamperFaultsFor,
}).ParseFS(templateFS, "templates/*.html"))

type webApp struct {
	// mu serializes the read-modify-write state sections of the admin
	// handlers. Long-running remote walks (sync, import preview) must not
	// hold it: they snapshot state, run unlocked, and re-lock to merge.
	mu                   sync.Mutex
	signingKey           *rsa.PrivateKey
	certDER              []byte
	debugRP              atomic.Bool
	debugSecrets         atomic.Bool
	trafficRecord        atomic.Bool
	traffic              trafficLog
	localPort            int
	adminHost            string
	adminURL             string
	instanceToken        string
	requireGitHubAccount bool
	updater              *update.Updater
	tunnelStart          tunnelStarter
	tunnelSupported      bool
	tunnel               tunnelLifecycle
	browserOpen          browserOpener
	noOpen               bool
	faultMu              sync.Mutex
	armedFaults          map[string]faultOptions
	resilienceMu         sync.Mutex
	resilienceRuns       map[string]resilienceRun
	// syncMutationMu keeps admitted mutations ahead of the next sync snapshot.
	syncMutationMu sync.Mutex
	syncJobMu      sync.Mutex
	syncJobs       map[string]*syncJob
	// oidcMu guards authCodes, accessTokens, and refreshTokens so sign-in
	// flows never contend with admin handlers holding mu.
	oidcMu           sync.Mutex
	authCodes        map[string]authCode
	accessTokens     map[string]accessToken
	refreshTokens    map[string]refreshToken
	sessionMu           sync.Mutex                    // guards idpSessions and logoutConfirmTokens
	idpSessions         map[string]idpSession         // by session ID
	logoutConfirmTokens map[string]logoutConfirmToken // single-use logout confirmation tokens
	logoutDeliveries sync.WaitGroup        // in-flight back-channel logout requests
	logoutResultMu   sync.Mutex
	logoutResults    map[string][]backchannelLogoutResult // by session ID
	lifecycleMu      sync.Mutex
	lifecycleRuns    map[string][]lifecycleRun // by environment slug, newest first
	lifecycleWork    sync.WaitGroup            // in-flight lifecycle SCIM pushes
	oidcInspectorMu  sync.Mutex
	oidcInspections  map[string][]oidcInspection
	samlInspectorMu  sync.Mutex
	samlLogoutMu     sync.Mutex              // guards samlLogoutLog
	samlLogoutLog    map[string][]samlLogout // IdP-initiated LogoutRequests by environment slug, newest first
	samlInspections  map[string][]samlInspection
	flowLogMu        sync.Mutex
	flowLog          map[string][]flowEvent
	traceMu          sync.Mutex
	lastTraces       map[string][]syncTraceEntry
	lastTraceContent map[string]string
	formDraftMu      sync.Mutex
	formDrafts       map[string]formDraft
	importPreviewMu  sync.Mutex
	importPreviews   map[string]importPreview
}

type importPreview struct {
	State          appState
	Traces         []syncTraceEntry
	Status         string
	Added          int
	Updated        int
	Removed        int
	BaselineDigest [32]byte
	CreatedAt      time.Time
}

type importPreviewView struct {
	Added   int
	Updated int
	Removed int
}

type tunnelStarter func(context.Context, scimtestclient.Config) (*startedTunnel, error)

type startedTunnel struct {
	PublicURL    string
	ClientIP     string
	GitHubUserID int64
	GitHubLogin  string
	Tunnel       tunnelCloser
}

type tunnelCloser interface {
	Close() error
}

type tunnelWaiter interface {
	Wait() error
}

// waitableTunnel unwraps closer decorators until it finds a tunnel whose run
// loop can be waited on. Not every tunnelCloser can report its own death;
// those tunnels simply go unwatched.
func waitableTunnel(tunnel tunnelCloser) (tunnelWaiter, bool) {
	switch v := tunnel.(type) {
	case cancelingTunnelCloser:
		return waitableTunnel(v.tunnel)
	case tunnelWaiter:
		return v, true
	}
	return nil, false
}

type cancelingTunnelCloser struct {
	tunnel tunnelCloser
	cancel context.CancelFunc
}

func (c cancelingTunnelCloser) Close() error {
	c.cancel()
	if c.tunnel == nil {
		return nil
	}

	return c.tunnel.Close()
}

type activeTunnel struct {
	PathPrefix   string
	PublicURL    string
	ClientIP     string
	GitHubUserID int64
	GitHubLogin  string
	Tunnel       tunnelCloser
	attempt      *automaticTunnelStart
}

type automaticTunnelStart struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type tunnelView struct {
	PublicURL string
	ClientIP  string
}

type githubAccountView struct {
	Linked bool
	Login  string
}

type tunnelApplicationIdentity struct {
	profileID string
}

const (
	tunnelServerBaseURL     = "https://scimtest.rselbach.com"
	tunnelEnrollmentTimeout = 11 * time.Minute
)

var (
	tunnelApplicationProfileID   string
	tunnelReleaseProfileRequired string
)

type flashMessage struct {
	Kind    string
	Message string
}

type formDraft struct {
	Modal     string
	Values    url.Values
	Error     string
	CreatedAt time.Time
}

type syncJobSnapshot struct {
	ID              string         `json:"id"`
	EnvironmentName string         `json:"environmentName"`
	Phase           syncJobPhase   `json:"phase"`
	TraceAvailable  bool           `json:"traceAvailable"`
	Total           int            `json:"total"`
	Processed       int            `json:"processed"`
	Percent         int            `json:"percent"`
	Message         string         `json:"message"`
	Error           string         `json:"error"`
	Current         string         `json:"current"`
	RateLimited     bool           `json:"rateLimited"`
	StartedAt       string         `json:"startedAt"`
	FinishedAt      string         `json:"finishedAt,omitempty"`
	LatestSequence  int            `json:"latestSequence"`
	Events          []syncJobEvent `json:"events,omitempty"`
}

// Remaining reports how many operations have not finished yet.
func (j *syncJobSnapshot) Remaining() int {
	remaining := j.Total - j.Processed
	if remaining < 0 {
		return 0
	}
	return remaining
}

type syncJobEvent struct {
	Sequence     int    `json:"sequence"`
	ID           string `json:"id"`
	ResourceType string `json:"resourceType"`
	ResourceID   string `json:"resourceID"`
	Label        string `json:"label"`
	Operation    string `json:"operation"`
	Phase        string `json:"phase"`
	Detail       string `json:"detail,omitempty"`
}

type statsView struct {
	Users       int
	DirtyUsers  int
	Groups      int
	DirtyGroups int
	Apps        int
}

type userRowView struct {
	ID         string
	Name       string
	Username   string
	Email      string
	Active     string
	Status     string
	RemoteID   string
	Deleted    bool
	EditURL    string
	HistoryURL string
	HasError   bool
}

type groupRowView struct {
	ID             string
	Name           string
	MembersSummary string
	MemberCount    int
	Status         string
	RemoteID       string
	Deleted        bool
	EditURL        string
	HistoryURL     string
	HasError       bool
}

type appRowView struct {
	ID                string
	Name              string
	Slug              string
	OIDCClientID      string
	OIDCDiscovery     string
	SAMLMetadata      string
	EditURL           string
	OIDCTestURL       string
	OIDCPlaygroundURL string
	OIDCInspectorURL  string
	SAMLInspectorURL  string
	ResilienceURL     string
	SAMLTestURL       string
	SCIMEnabled       bool
	OIDCStatus        setupStatusView
	SAMLStatus        setupStatusView
	SCIMStatus        setupStatusView
	HasSetup          bool
	Active            bool
	OpenURL           string
}

type setupStatusView struct {
	Label      string
	Class      string
	Started    bool
	Configured bool
}

type historyEntryView struct {
	Timestamp string
	Summary   string
	Kind      string
	Detail    string
	HasDetail bool
}

type historyView struct {
	Title string
	Close string
	Items []historyEntryView
}

type syncErrorView struct {
	Message string
	URL     string
}

type paginationView struct {
	Page            int
	PageSize        int
	SearchQuery     string
	StatusFilter    string
	SortOrder       string
	ActiveFilters   bool
	TotalPages      int
	Summary         string
	PreviousURL     string
	NextURL         string
	HasPrevious     bool
	HasNext         bool
	PageSizeOptions []pageSizeOptionView
	StatusOptions   []directoryOptionView
	SortOptions     []directoryOptionView
}

type pageSizeOptionView struct {
	Size     int
	Label    string
	Selected bool
}

type directoryOptionView struct {
	Value    string
	Label    string
	Selected bool
}

type userFormView struct {
	Title      string
	ID         string
	User       user
	Attributes string
	Managers   []managerOptionView
	Close      string
}

type managerOptionView struct {
	ID       string
	Label    string
	Selected bool
}

type memberOptionView struct {
	ID      string
	Label   string
	Meta    string
	Checked bool
}

type groupFormView struct {
	Title   string
	ID      string
	Group   group
	Members []memberOptionView
	Close   string
}

type appFormView struct {
	Title                        string
	App                          app
	OIDCRedirectURIs             string
	OIDCIssuer                   string
	OIDCDiscoveryURL             string
	OIDCAuthorizeURL             string
	OIDCTokenURL                 string
	OIDCJWKSURL                  string
	SAMLCertificatePEM           string
	SAMLIDPEntityID              string
	SAMLIDPSSO                   string
	SAMLIDPSLO                   string
	Close                        string
	AllowAnyOIDCRedirectDisabled bool
	Section                      string
	OIDCStatus                   setupStatusView
	SAMLStatus                   setupStatusView
	SCIMStatus                   setupStatusView
}

type configFormView struct {
	Config             config
	Close              string
	IDPBaseURLValue    string
	IDPBaseURLDisabled bool
	Tunnel             *tunnelView
	// TunnelState is one of "connected", "failed", "connecting", or
	// "unavailable" (build has no application profile).
	TunnelState          string
	TunnelEnrollmentURL  string
	TunnelEnrollmentCode string
	TunnelError          string
	TunnelErrorDetail    string
}

type toolsFormView struct {
	Close       string
	Count       string
	EmailDomain string
}

type pageData struct {
	shellView
	Flash               flashMessage
	Users               []userRowView
	Groups              []groupRowView
	Apps                []appRowView
	Pagination          *paginationView
	Errors              []syncErrorView
	NewUserURL          string
	NewGroupURL         string
	NewAppURL           string
	TraceURL            string
	TraceCloseURL       string
	ShowTrace           bool
	HasTrace            bool
	TraceContent        string
	History             *historyView
	UserForm            *userFormView
	GroupForm           *groupFormView
	AppForm             *appFormView
	ConfigForm          *configFormView
	ToolsForm           *toolsFormView
	SyncJob             *syncJobSnapshot
	SyncPlanCount       int
	SyncPlanTitle       string
	ImportPreview       *importPreviewView
	ShowSetupGuide      bool
	HasLocalUsers       bool
	HasApps             bool
	Resilience          *resiliencePageData
	Lifecycle           *lifecyclePageData
	OIDCInspector       *oidcInspectorPageData
	SAMLInspector       *samlInspectorPageData
	HasSCIMEnvironments bool
	FormError           string
}

type RunOptions struct {
	Debug                bool
	DebugSecrets         bool
	NoOpen               bool
	Port                 string
	Context              context.Context
	OpenURL              func(string) error
	RequireGitHubAccount bool
	// Updater offers desktop updates; nil disables them.
	Updater *update.Updater
	// OnPrimaryInstance runs once after this process acquires the primary
	// instance lease, and is skipped when handing off to an already-running
	// instance.
	OnPrimaryInstance func()
	browserOpen       browserOpener
}

// ignoredHandoffFlags lists the flags a second launch cannot apply because
// it hands off to an already-running instance instead of starting one.
func ignoredHandoffFlags(opts RunOptions) []string {
	var ignored []string
	if strings.TrimSpace(opts.Port) != "" {
		ignored = append(ignored, "--port")
	}
	if opts.Debug {
		ignored = append(ignored, "--debug")
	}
	if opts.DebugSecrets {
		ignored = append(ignored, "--debug-secrets")
	}
	return ignored
}

type serverError struct {
	name string
	err  error
}

const defaultListPageSize = 15
const maxToolCreateUsers = 10000

var listPageSizeOptions = []int{15, 25, 50, 100}

var toolUserNames = []struct {
	given  string
	family string
}{
	{given: "Troy", family: "Barnes"},
	{given: "Abed", family: "Nadir"},
	{given: "Annie", family: "Edison"},
	{given: "Britta", family: "Perry"},
	{given: "Shirley", family: "Bennett"},
	{given: "Jeff", family: "Winger"},
	{given: "Dean", family: "Pelton"},
	{given: "Señor", family: "Chang"},
	{given: "Leonard", family: "Rodriguez"},
	{given: "Magnitude", family: "PopPop"},
}

func Run(options ...RunOptions) error {
	var opts RunOptions
	if len(options) > 0 {
		opts = options[0]
	}
	identity, err := loadTunnelApplicationIdentity()
	if err != nil {
		return err
	}
	if opts.RequireGitHubAccount && identity == nil {
		return errors.New("GitHub account sign-in requires a release application profile")
	}
	opener := opts.browserOpen
	if opts.OpenURL != nil {
		opener = browserOpener(opts.OpenURL)
	}
	statePath, err := stateFilePath()
	if err != nil {
		return fmt.Errorf("resolve state file for instance lock: %w", err)
	}
	lease, acquired, err := acquireInstanceLease(statePath)
	if err != nil {
		return err
	}
	if !acquired {
		ctx, cancel := context.WithTimeout(context.Background(), instanceHandoffTimeout)
		defer cancel()
		metadata, tookOver, waitErr := waitForRunningInstance(ctx, lease)
		if waitErr != nil {
			if closeErr := lease.Close(); closeErr != nil {
				return fmt.Errorf("%w; close instance lock file: %v", waitErr, closeErr)
			}
			return waitErr
		}
		if !tookOver {
			if opts.RequireGitHubAccount && !metadata.GitHubAccountRequired {
				if err := lease.Close(); err != nil {
					return err
				}
				return errors.New("scimtest is already running in browser mode; stop it before launching the desktop app")
			}
			if err := lease.Close(); err != nil {
				return err
			}
			log.Printf("scimtest is already running at %s", metadata.URL)
			if ignored := ignoredHandoffFlags(opts); len(ignored) > 0 {
				log.Printf("warning: %s only apply to a new instance and were ignored; stop the running instance first, or set SCIMTEST_STATE_FILE to run a second one", strings.Join(ignored, ", "))
			}
			maybeOpenBrowser(metadata.URL, opts.NoOpen, opener)
			// A desktop handoff opens another native window around the running
			// server. Keep its Run call alive until that window cancels the
			// context instead of immediately terminating it.
			if opts.RequireGitHubAccount && opts.Context != nil {
				<-opts.Context.Done()
			}
			return nil
		}
	}
	defer func() {
		if err := lease.Close(); err != nil {
			log.Printf("close instance lock: %v", err)
		}
	}()

	lastPort, err := lastAdminPort()
	if err != nil {
		log.Printf("load last admin port: %v", err)
	}
	port, portSpecified := resolveAdminPort(opts.Port, lastPort)

	key, certDER, err := loadOrCreateSigningMaterial()
	if err != nil {
		return err
	}

	idpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen for tunneled IDP traffic: %w", err)
	}
	idpAddress, ok := idpListener.Addr().(*net.TCPAddr)
	if !ok {
		if closeErr := idpListener.Close(); closeErr != nil {
			return fmt.Errorf("get tunneled IDP listener address; close listener: %v", closeErr)
		}
		return fmt.Errorf("get tunneled IDP listener address")
	}

	app := &webApp{
		signingKey:           key,
		certDER:              certDER,
		localPort:            idpAddress.Port,
		tunnelStart:          startTunnel,
		tunnelSupported:      identity != nil,
		browserOpen:          opener,
		noOpen:               opts.NoOpen,
		requireGitHubAccount: opts.RequireGitHubAccount,
		updater:              opts.Updater,
		authCodes:            make(map[string]authCode),
		accessTokens:         make(map[string]accessToken),
		refreshTokens:        make(map[string]refreshToken),
	}
	if app.updater != nil {
		app.updater.SetRestartGuard(app.restartGuard)
	}
	if opts.OnPrimaryInstance != nil {
		opts.OnPrimaryInstance()
	}
	app.debugRP.Store(opts.Debug)
	app.debugSecrets.Store(opts.DebugSecrets)
	// The Traffic view records into a bounded in-memory ring on a loopback
	// tool, so recording defaults to on; --debug additionally prints
	// transcripts to stdout.
	app.trafficRecord.Store(true)
	app.instanceToken, err = newInstanceToken()
	if err != nil {
		if closeErr := idpListener.Close(); closeErr != nil {
			return fmt.Errorf("%w; close tunneled IDP listener: %v", err, closeErr)
		}
		return err
	}
	listener, err := listenForAdmin(defaultHost, port, !portSpecified)
	if err != nil {
		if closeErr := idpListener.Close(); closeErr != nil {
			return fmt.Errorf("%w; close tunneled IDP listener: %v", err, closeErr)
		}
		return err
	}
	localURL, err := listenerURL(listener)
	if err != nil {
		adminCloseErr := listener.Close()
		idpCloseErr := idpListener.Close()
		return fmt.Errorf("%w; close admin listener: %v; close tunneled IDP listener: %v", err, adminCloseErr, idpCloseErr)
	}
	parsedLocalURL, err := url.Parse(localURL)
	if err != nil {
		adminCloseErr := listener.Close()
		idpCloseErr := idpListener.Close()
		return fmt.Errorf("parse admin listener URL: %w; close admin listener: %v; close tunneled IDP listener: %v", err, adminCloseErr, idpCloseErr)
	}
	app.adminHost = parsedLocalURL.Host
	app.adminURL = localURL
	if boundPort := parsedLocalURL.Port(); boundPort != port {
		log.Printf("warning: port %s is in use; scimtest started on port %s instead — issuer and metadata URLs pasted into relying parties now use the new port", port, boundPort)
	}
	if err := rememberAdminPort(parsedLocalURL.Port()); err != nil {
		log.Printf("persist admin port: %v", err)
	}
	if err := lease.Publish(instanceMetadata{URL: localURL, Token: app.instanceToken, GitHubAccountRequired: opts.RequireGitHubAccount}); err != nil {
		adminCloseErr := listener.Close()
		idpCloseErr := idpListener.Close()
		return fmt.Errorf("%w; close admin listener: %v; close tunneled IDP listener: %v", err, adminCloseErr, idpCloseErr)
	}
	tunnelNote := "unavailable in this build (OIDC and SAML are served locally only)"
	if identity != nil {
		tunnelNote = "connecting to " + tunnelServerBaseURL
	}
	log.Printf("scimtest is running\n  Admin UI:   %s\n  State file: %s\n  Tunnel:     %s", localURL, statePath, tunnelNote)
	if opts.Debug {
		if _, err := fmt.Fprintln(os.Stdout, "RP debug logging enabled"); err != nil {
			adminCloseErr := listener.Close()
			idpCloseErr := idpListener.Close()
			switch {
			case adminCloseErr != nil && idpCloseErr != nil:
				return fmt.Errorf("write debug status: %w; close admin listener: %v; close tunneled IDP listener: %v", err, adminCloseErr, idpCloseErr)
			case adminCloseErr != nil:
				return fmt.Errorf("write debug status: %w; close admin listener: %v", err, adminCloseErr)
			case idpCloseErr != nil:
				return fmt.Errorf("write debug status: %w; close tunneled IDP listener: %v", err, idpCloseErr)
			}
			return fmt.Errorf("write debug status: %w", err)
		}
	}

	parentContext := opts.Context
	if parentContext == nil {
		parentContext = context.Background()
	}
	signalCtx, stopSignals := signal.NotifyContext(parentContext, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	adminServer := &http.Server{Handler: app.routes(), ReadHeaderTimeout: 10 * time.Second}
	idpServer := &http.Server{Handler: app.tunneledIDPRoutes(), ReadHeaderTimeout: 10 * time.Second}
	serveErrors := make(chan serverError, 2)
	go func() {
		serveErrors <- serverError{name: "admin", err: adminServer.Serve(listener)}
	}()
	go func() {
		serveErrors <- serverError{name: "tunneled IDP", err: idpServer.Serve(idpListener)}
	}()
	if identity != nil {
		go app.startAutomaticTunnel(*identity)
	}
	if identity == nil {
		log.Printf("automatic tunnel disabled: build has no application profile")
	}
	maybeOpenBrowser(localURL, opts.NoOpen, opener)

	var result serverError
	select {
	case <-signalCtx.Done():
		stopSignals()
		log.Printf("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var problems []error
		if err := adminServer.Shutdown(shutdownCtx); err != nil {
			problems = append(problems, fmt.Errorf("shut down admin server: %w", err))
		}
		if err := idpServer.Shutdown(shutdownCtx); err != nil {
			problems = append(problems, fmt.Errorf("shut down tunneled IDP server: %w", err))
		}
		if err := app.closeAutomaticTunnel(); err != nil {
			problems = append(problems, fmt.Errorf("close tunnel: %w", err))
		}
		<-serveErrors
		<-serveErrors
		return errors.Join(problems...)
	case result = <-serveErrors:
	}

	otherServer := idpServer
	if result.name == "tunneled IDP" {
		otherServer = adminServer
	}
	otherCloseErr := otherServer.Close()
	tunnelCloseErr := app.closeAutomaticTunnel()
	switch {
	case otherCloseErr != nil && tunnelCloseErr != nil:
		return fmt.Errorf("serve %s: %w; close other server: %v; close tunnel: %v", result.name, result.err, otherCloseErr, tunnelCloseErr)
	case otherCloseErr != nil:
		return fmt.Errorf("serve %s: %w; close other server: %v", result.name, result.err, otherCloseErr)
	case tunnelCloseErr != nil:
		return fmt.Errorf("serve %s: %w; close tunnel: %v", result.name, result.err, tunnelCloseErr)
	}
	return fmt.Errorf("serve %s: %w", result.name, result.err)
}

func (a *webApp) routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", a.adminRoutes())
	a.registerIDPRoutes(mux)
	handler := http.Handler(mux)
	if a.requireGitHubAccount {
		handler = a.githubAccountGate(handler)
	}
	return recoverPanics(handler)
}

// recoverPanics keeps a handler panic from tearing down the connection with
// no explanation: the request gets a 500 and the panic is logged with its
// stack. http.ErrAbortHandler keeps its meaning.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			recovered := recover()
			if recovered == nil {
				return
			}
			if err, ok := recovered.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(recovered)
			}
			log.Printf("panic serving %s %s: %v\n%s", r.Method, r.URL.Path, recovered, debug.Stack())
			http.Error(w, fmt.Sprintf("internal error: %v", recovered), http.StatusInternalServerError)
		}()
		next.ServeHTTP(w, r)
	})
}

const environmentCookieName = "scimtest_environment"
const legacySyncAppCookieName = "scimtest_sync_app"

// requestEnvironmentID resolves the environment addressed by the request. An
// explicitly requested environment that no longer exists is an error so a
// stale reference can never fall through to another environment's data.
func requestEnvironmentID(r *http.Request, state appState) (string, error) {
	requested := strings.TrimSpace(r.FormValue("environment"))
	if requested == "" {
		requested = strings.TrimSpace(r.FormValue("app"))
	}
	if requested != "" {
		if selected, ok := appByID(state.Apps, requested); ok {
			return selected.ID, nil
		}
		if requested != defaultEnvironmentID {
			return "", fmt.Errorf("environment %q does not exist; it may have been deleted", requested)
		}
	}

	for _, cookieName := range []string{environmentCookieName, legacySyncAppCookieName} {
		cookie, err := r.Cookie(cookieName)
		if err != nil {
			continue
		}
		if selected, ok := appByID(state.Apps, strings.TrimSpace(cookie.Value)); ok {
			return selected.ID, nil
		}
	}

	if len(state.Apps) > 0 {
		return state.Apps[0].ID, nil
	}
	return "", nil
}

func requestSyncAppID(r *http.Request, state appState) string {
	environmentID, err := requestEnvironmentID(r, state)
	if err != nil {
		return ""
	}
	selected, ok := appByID(state.Apps, environmentID)
	if ok && selected.SCIMEnabled {
		return selected.ID
	}
	return ""
}

func loadRequestState(r *http.Request) (appState, error) {
	globalState, err := loadState()
	if err != nil {
		return appState{}, err
	}
	environmentID, err := requestEnvironmentID(r, globalState)
	if err != nil {
		return appState{}, err
	}
	if environmentID == "" {
		return globalState, nil
	}
	return loadStateForApp(environmentID)
}

// saveRequestState persists a single environment's state, then ends the IdP
// sessions of users it deactivated or removed. Whole-database writes are
// reserved for the legacy-state migration: refusing them here keeps a
// mis-scoped request from rewriting every environment.
func (a *webApp) saveRequestState(state appState) error {
	_, err := a.saveRequestStateEndingSessions(state)
	return err
}

// saveRequestStateEndingSessions is saveRequestState, and also returns the
// sessions it ended.
func (a *webApp) saveRequestStateEndingSessions(state appState) ([]idpSession, error) {
	if state.Environment.ID == "" {
		return nil, errors.New("no environment selected")
	}
	if err := saveEnvironmentState(state); err != nil {
		return nil, err
	}
	return a.endInactiveUserSessions(state), nil
}

func rememberEnvironment(w http.ResponseWriter, environmentID string) {
	if environmentID == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: environmentCookieName, Value: environmentID, Path: "/", MaxAge: 365 * 24 * 60 * 60, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (a *webApp) adminRoutes() http.Handler {
	mux := http.NewServeMux()
	a.registerAdminRoutes(mux)
	api := a.apiHandler()
	crossOrigin := http.NewCrossOriginProtection()
	crossOrigin.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1") {
			apiError(w, http.StatusForbidden, "cross-origin API request rejected")
			return
		}
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
	}))
	handler := crossOrigin.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if isAPIRequest(r) {
			api.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	if a.adminHost == "" {
		return handler
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != a.adminHost {
			if strings.HasPrefix(r.URL.Path, "/api/v1") {
				apiError(w, http.StatusMisdirectedRequest, "unrecognized admin host")
				return
			}
			http.Error(w, "unrecognized admin host", http.StatusMisdirectedRequest)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func (a *webApp) idpRoutes() http.Handler {
	mux := http.NewServeMux()
	a.registerIDPRoutes(mux)
	return mux
}

type publicRequestURIContextKey struct{}

func (a *webApp) tunneledIDPRoutes() http.Handler {
	routes := a.idpRoutes()
	return recoverPanics(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := a.tunnelPathPrefix()
		if prefix == "" || !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), publicRequestURIContextKey{}, r.URL.RequestURI())
		http.StripPrefix(prefix, routes).ServeHTTP(w, r.WithContext(ctx))
	}))
}

func publicRequestURI(r *http.Request) string {
	if value, ok := r.Context().Value(publicRequestURIContextKey{}).(string); ok {
		return value
	}
	return r.URL.RequestURI()
}

func isTunneledRequest(r *http.Request) bool {
	_, ok := r.Context().Value(publicRequestURIContextKey{}).(string)
	return ok
}

func (a *webApp) registerAdminRoutes(mux *http.ServeMux) {
	assets := http.FileServer(http.FS(templateFS))
	mux.Handle("GET /assets/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		assets.ServeHTTP(w, r)
	}))
	mux.HandleFunc("GET /", a.handleIndex)
	mux.HandleFunc("GET "+instanceReadyPath, a.handleInstanceReady)
	mux.HandleFunc("POST /users/save", a.rejectWhileSyncing(a.handleUserSave))
	mux.HandleFunc("POST /users/{id}/toggle-active", a.rejectWhileSyncing(a.handleUserToggleActive))
	mux.HandleFunc("POST /users/delete", a.rejectWhileSyncing(a.handleUsersDelete))
	mux.HandleFunc("POST /users/{id}/delete", a.rejectWhileSyncing(a.handleUserDelete))
	mux.HandleFunc("POST /users/{id}/restore", a.rejectWhileSyncing(a.handleUserRestore))
	mux.HandleFunc("POST /groups/save", a.rejectWhileSyncing(a.handleGroupSave))
	mux.HandleFunc("POST /groups/delete", a.rejectWhileSyncing(a.handleGroupsDelete))
	mux.HandleFunc("POST /groups/{id}/delete", a.rejectWhileSyncing(a.handleGroupDelete))
	mux.HandleFunc("POST /groups/{id}/restore", a.rejectWhileSyncing(a.handleGroupRestore))
	mux.HandleFunc("POST /apps/save", a.rejectWhileSyncing(a.handleAppSave))
	mux.HandleFunc("GET /apps/{id}/config.json", a.handleAppConfigJSON)
	mux.HandleFunc("POST /apps/{id}/delete", a.rejectWhileSyncing(a.handleAppDelete))
	mux.HandleFunc("POST /apps/{id}/discover-scim", a.handleAppDiscoverSCIM)
	mux.HandleFunc("POST /apps/test-scim", a.handleAppTestSCIM)
	mux.HandleFunc("POST /config/save", a.rejectWhileSyncing(a.handleConfigSave))
	mux.HandleFunc("POST /config/tunnel/retry", a.handleAutomaticTunnelRetry)
	mux.HandleFunc("GET /config/tunnel/retry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("POST /desktop/auth/start", a.handleDesktopAuthStart)
	mux.HandleFunc("POST /desktop/auth/retry", a.handleDesktopAuthRetry)
	mux.HandleFunc("POST /desktop/auth/logout", a.handleDesktopAuthLogout)
	mux.HandleFunc("POST /desktop/update/restart", a.handleUpdateRestart)
	mux.HandleFunc("POST /desktop/update/check", a.handleUpdateCheck)
	mux.HandleFunc("POST /desktop/update/open", a.handleUpdateOpen)
	mux.HandleFunc("GET /desktop/auth/logout", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("POST /tools/delete-all", a.rejectWhileSyncing(a.handleToolsDeleteAll))
	mux.HandleFunc("POST /tools/clear-directory-local", a.rejectWhileSyncing(a.handleToolsClearDirectoryLocal))
	mux.HandleFunc("POST /tools/deactivate-all", a.rejectWhileSyncing(a.handleToolsDeactivateAll))
	mux.HandleFunc("POST /tools/activate-all", a.rejectWhileSyncing(a.handleToolsActivateAll))
	mux.HandleFunc("POST /tools/create-users", a.rejectWhileSyncing(a.handleToolsCreateUsers))
	mux.HandleFunc("POST /tools/seed-sample", a.rejectWhileSyncing(a.handleToolsSeedSample))
	mux.HandleFunc("GET /backup", a.handleBackupDownload)
	mux.HandleFunc("GET /traffic", a.handleTraffic)
	mux.HandleFunc("POST /traffic/settings", a.handleTrafficSettings)
	mux.HandleFunc("POST /traffic/clear", a.handleTrafficClear)
	mux.HandleFunc("GET /inspect/oidc/{slug}", a.handleOIDCInspector)
	mux.HandleFunc("GET /inspect/oidc/{slug}/playground", a.handleOIDCPlayground)
	mux.HandleFunc("GET /inspect/oidc/{slug}/playground/callback", a.handleOIDCPlaygroundCallback)
	mux.HandleFunc("POST /inspect/oidc/{slug}/playground/refresh", a.handleOIDCPlaygroundRefresh)
	mux.HandleFunc("POST /inspect/oidc/{slug}/revoke", a.handleOIDCTokenRevoke)
	mux.HandleFunc("POST /inspect/oidc/{slug}/sessions/end", a.handleOIDCSessionEnd)
	mux.HandleFunc("GET /inspect/saml/{slug}", a.handleSAMLInspector)
	mux.HandleFunc("POST /inspect/saml/{slug}/sessions/logout", a.handleSAMLSessionLogout)
	mux.HandleFunc("GET /inspect/resilience/{slug}", a.handleResilience)
	mux.HandleFunc("POST /inspect/resilience/{slug}/arm", a.handleResilienceArm)
	mux.HandleFunc("POST /inspect/resilience/{slug}/disarm", a.handleResilienceDisarm)
	mux.HandleFunc("GET /inspect/lifecycle/{slug}", a.handleLifecycle)
	mux.HandleFunc("POST /inspect/lifecycle/{slug}/run", a.rejectWhileSyncing(a.handleLifecycleRun))
	mux.HandleFunc("POST /inspect/lifecycle/{slug}/saml-logout", a.handleLifecycleSAMLLogout)
	mux.HandleFunc("POST /inspect/faults/{slug}/arm", a.handleFaultArm)
	mux.HandleFunc("POST /inspect/faults/{slug}/disarm", a.handleFaultDisarm)
	mux.HandleFunc("POST /inspect/signing-keys/{slug}/rotate", a.rejectWhileSyncing(a.handleSigningKeyRotate))
	mux.HandleFunc("POST /restore", a.rejectWhileSyncing(a.handleBackupRestore))
	mux.HandleFunc("GET /sync/status", a.handleSyncStatus)
	mux.HandleFunc("POST /sync", a.handleSync)
	mux.HandleFunc("GET /sync/plan", a.handleSyncPlan)
	mux.HandleFunc("POST /sync/cancel", a.handleSyncCancel)
	mux.HandleFunc("POST /users/{id}/sync", a.handleUserPush)
	mux.HandleFunc("POST /groups/{id}/sync", a.handleGroupPush)
	mux.HandleFunc("POST /reconcile", a.handleReconcile)
	mux.HandleFunc("POST /import", a.handleImport)
	mux.HandleFunc("POST /reset", a.rejectWhileSyncing(a.handleReset))
}

func (a *webApp) rejectWhileSyncing(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.syncMutationMu.Lock()
		defer a.syncMutationMu.Unlock()
		if a.anySyncRunning() {
			if wantsJSON(r) {
				writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "sync is running; wait for it to finish"})
				return
			}
			a.redirectError(w, r, normalizedTab(r.FormValue("tab")), fmt.Errorf("sync is running; wait for it to finish"))
			return
		}
		next(w, r)
	}
}

func (a *webApp) anySyncRunning() bool {
	a.syncJobMu.Lock()
	defer a.syncJobMu.Unlock()
	for _, job := range a.syncJobs {
		if job != nil && job.Running() {
			return true
		}
	}
	return false
}

func (a *webApp) registerIDPRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /oidc/{slug}/.well-known/openid-configuration", a.debugRPHandler(a.handleOIDCDiscovery))
	// RFC 8414 path-insertion form: clients that derive the metadata URL by
	// inserting /.well-known/openid-configuration before the issuer path
	// request this shape instead of the appended one.
	mux.HandleFunc("GET /.well-known/openid-configuration/oidc/{slug}", a.debugRPHandler(a.handleOIDCDiscovery))
	mux.HandleFunc("GET /oidc/{slug}/jwks", a.debugRPHandler(a.handleOIDCJWKS))
	mux.HandleFunc("GET /oidc/{slug}/authorize", a.debugRPHandler(a.handleOIDCAuthorize))
	mux.HandleFunc("POST /oidc/{slug}/authorize", a.debugRPHandler(a.handleOIDCAuthorizePost))
	mux.HandleFunc("POST /oidc/{slug}/token", a.debugRPHandler(a.handleOIDCToken))
	mux.HandleFunc("GET /oidc/{slug}/userinfo", a.debugRPHandler(a.handleOIDCUserinfo))
	mux.HandleFunc("POST /oidc/{slug}/userinfo", a.debugRPHandler(a.handleOIDCUserinfo))
	mux.HandleFunc("POST /oidc/{slug}/users/{oid}/getMemberObjects", a.debugRPHandler(a.handleEntraMemberObjects))
	mux.HandleFunc("POST /oidc/{slug}/introspect", a.debugRPHandler(a.handleOIDCIntrospect))
	mux.HandleFunc("POST /oidc/{slug}/revoke", a.debugRPHandler(a.handleOIDCRevoke))
	mux.HandleFunc("GET /oidc/{slug}/logout", a.debugRPHandler(a.handleOIDCLogout))
	mux.HandleFunc("POST /oidc/{slug}/logout", a.debugRPHandler(a.handleOIDCLogout))
	mux.HandleFunc("GET /saml/{slug}/metadata", a.debugRPHandler(a.handleSAMLMetadata))
	mux.HandleFunc("GET /saml/{slug}/certificate.pem", a.debugRPHandler(a.handleSAMLCertificate))
	mux.HandleFunc("GET /saml/{slug}/sso", a.debugRPHandler(a.handleSAMLSSO))
	mux.HandleFunc("POST /saml/{slug}/sso", a.debugRPHandler(a.handleSAMLSSOPost))
	mux.HandleFunc("GET /saml/{slug}/slo", a.debugRPHandler(a.handleSAMLSLO))
	mux.HandleFunc("POST /saml/{slug}/slo", a.debugRPHandler(a.handleSAMLSLO))
}

func (a *webApp) handleIndex(w http.ResponseWriter, r *http.Request) {
	globalState, err := loadState()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// A first run has nothing to show on the directory tabs; land on the
	// environment wizard instead of an empty users table. A directory
	// without environments (the legacy default) keeps the normal tabs.
	if len(globalState.Apps) == 0 && len(globalState.Users) == 0 && len(globalState.Groups) == 0 {
		query := r.URL.Query()
		if normalizedTab(query.Get("tab")) != "apps" && query.Get("modal") == "" && query.Get("partial") == "" {
			http.Redirect(w, r, dashboardURL("apps", map[string]string{"modal": "app"}), http.StatusSeeOther)
			return
		}
	}
	environmentID, err := requestEnvironmentID(r, globalState)
	if err != nil {
		// redirect without redirectWithFlash: it would re-append the stale
		// environment parameter and loop
		setFlashCookie(w, flashMessage{Kind: "error", Message: err.Error()})
		http.Redirect(w, r, dashboardURL(normalizedTab(r.URL.Query().Get("tab")), nil), http.StatusSeeOther)
		return
	}
	state := globalState
	var activeEnvironment app
	if environmentID != "" {
		activeEnvironment, _ = appByID(globalState.Apps, environmentID)
		state, err = loadStateForApp(environmentID)
		if err == nil {
			state, err = stateForApp(state, environmentID)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rememberEnvironment(w, environmentID)
	} else {
		state.Config.SCIMDisabled = true
	}

	rawTab := strings.TrimSpace(r.URL.Query().Get("tab"))
	tab := normalizedTab(rawTab)
	modal := r.URL.Query().Get("modal")
	showTrace := r.URL.Query().Get("showTrace") == "1"
	switch rawTab {
	case "settings":
		if modal == "" && activeEnvironment.ID != "" {
			tab = "apps"
			modal = "app"
		}
	case "tools":
		if modal == "" {
			tab = "users"
			modal = "tools"
		}
	case "trace":
		showTrace = true
	}
	if activeEnvironment.ID != "" && tab == "resilience" && !supportsAnyIDP(activeEnvironment) {
		tab = "users"
	}
	page := requestPage(r.URL.Query().Get("page"))
	pageSize := requestPageSize(r.URL.Query().Get("pageSize"))
	search := searchQuery(r.URL.Query().Get("q"))
	statusFilter := normalizedStatusFilter(tab, r.URL.Query().Get("status"))
	if state.Config.SCIMDisabled && statusFilter != "active" && statusFilter != "inactive" {
		statusFilter = ""
	}
	sortOrder := normalizedSortOrder(r.URL.Query().Get("sort"))
	flash := consumeFlash(w, r)
	if flash.Message == "" {
		flash = a.updatedFlash()
	}
	if consumeShowTrace(w, r) {
		showTrace = true
	}

	users := directoryUserRows(state, tab, page, pageSize, search, statusFilter, sortOrder)
	groups := directoryGroupRows(state, tab, page, pageSize, search, statusFilter, sortOrder)
	var pagination *paginationView
	switch tab {
	case "groups":
		total := len(groups)
		page = currentListPage(total, page, pageSize)
		groups = directoryGroupRows(state, tab, page, pageSize, search, statusFilter, sortOrder)
		groups = slicePage(groups, page, pageSize)
		pagination = buildPagination(total, tab, page, pageSize, search, statusFilter, sortOrder, state.Config.SCIMDisabled)
	case "users":
		total := len(users)
		page = currentListPage(total, page, pageSize)
		users = directoryUserRows(state, tab, page, pageSize, search, statusFilter, sortOrder)
		users = slicePage(users, page, pageSize)
		pagination = buildPagination(total, tab, page, pageSize, search, statusFilter, sortOrder, state.Config.SCIMDisabled)
	default:
		page = 1
	}

	shell := a.buildShellView(r, globalState, state, activeEnvironment, tab, "/", r.URL.RequestURI())
	shell.EnvironmentSettingsURL = dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "app", "id": environmentID})
	shell.ConfigURL = dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "config"})
	shell.ToolsURL = dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "tools"})
	data := pageData{
		shellView:           shell,
		Flash:               flash,
		Users:               users,
		Groups:              groups,
		Apps:                buildAppRows(globalState, environmentID, shell.IDPBaseURL),
		Pagination:          pagination,
		Errors:              buildErrorList(state, tab, page, pageSize, search, statusFilter, sortOrder),
		NewUserURL:          dashboardURLWithDirectory("users", page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "user"}),
		NewGroupURL:         dashboardURLWithDirectory("groups", page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "group"}),
		NewAppURL:           dashboardURL("apps", map[string]string{"modal": "app"}),
		TraceURL:            dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"showTrace": "1"}),
		TraceCloseURL:       dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil),
		ShowTrace:           showTrace && a.hasTrace(environmentID),
		HasTrace:            a.hasTrace(environmentID),
		TraceContent:        a.traceContent(environmentID),
		SyncJob:             a.currentSyncJob(environmentID),
		ImportPreview:       a.importPreviewView(environmentID),
		ShowSetupGuide:      tab != "resilience" && tab != "lifecycle" && tab != "oidc-inspector" && tab != "saml-inspector" && (len(state.Users) == 0 || len(globalState.Apps) == 0),
		HasLocalUsers:       len(state.Users) > 0,
		HasApps:             len(globalState.Apps) > 0,
		HasSCIMEnvironments: scimTracksDirectory(state),
	}
	if tab == "resilience" && data.HasIDP {
		data.Resilience = a.buildResiliencePageData(activeEnvironment, strings.TrimSpace(r.URL.Query().Get("error")))
	}
	if tab == "lifecycle" && activeEnvironment.ID != "" {
		data.Lifecycle = a.buildLifecyclePageData(activeEnvironment, state, r.URL.Query().Get("error"))
	}
	if (tab == "oidc-inspector" && data.HasOIDC) || (tab == "saml-inspector" && data.HasSAML) {
		signingKeys, err := a.signingKeyViews(state, time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		switch tab {
		case "oidc-inspector":
			data.OIDCInspector = a.buildOIDCInspectorPageData(activeEnvironment, state.Users)
			data.OIDCInspector.SigningKeys = signingKeys
		case "saml-inspector":
			data.SAMLInspector = a.buildSAMLInspectorPageData(activeEnvironment)
			data.SAMLInspector.SigningKeys = signingKeys
		}
	}
	if !data.SCIMEnabled {
		data.Errors = nil
		data.ShowTrace = false
		data.HasTrace = false
	}
	if tab == "resilience" || tab == "lifecycle" || tab == "oidc-inspector" || tab == "saml-inspector" {
		data.Errors = nil
	}
	if data.SCIMEnabled {
		plan := planSync(state)
		data.SyncPlanCount = len(plan)
		data.SyncPlanTitle = syncPlanTitle(plan)
	}

	if r.URL.Query().Get("partial") == "list" {
		scopePageDataURLs(&data, environmentID)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := pageTemplate.ExecuteTemplate(w, "list-card.html", data); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}

	if history := buildHistoryView(state, tab, page, pageSize, search, statusFilter, sortOrder, r.URL.Query()); history != nil {
		data.History = history
	}

	switch modal {
	case "user":
		if form, formErr := buildUserFormView(state, tab, page, pageSize, search, statusFilter, sortOrder, r.URL.Query().Get("id")); formErr == nil {
			data.UserForm = form
		}
	case "group":
		if form, formErr := buildGroupFormView(state, tab, page, pageSize, search, statusFilter, sortOrder, r.URL.Query().Get("id")); formErr == nil {
			data.GroupForm = form
		}
	case "app":
		formState := globalState
		appID := r.URL.Query().Get("id")
		if appID == "" && rawTab == "settings" {
			appID = activeEnvironment.ID
		}
		if appID != "" {
			if selectedState, loadErr := loadStateForApp(appID); loadErr == nil {
				formState = selectedState
			}
		}
		// formState is the edited environment's own state, or the global
		// state for a new environment, which signs with the shared key.
		key, err := a.activeSigningKey(formState)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if form, formErr := buildAppFormView(formState, tab, page, pageSize, search, statusFilter, sortOrder, appID, data.IDPBaseURL, certificatePEM(key.CertDER)); formErr == nil {
			form.AllowAnyOIDCRedirectDisabled = a.tunnelPublicURL() != ""
			data.AppForm = form
			data.SettingsOpen = appID != "" && appID == activeEnvironment.ID
		}
	case "config":
		data.ConfigForm = a.buildConfigFormView(globalState.Config, tab, page, pageSize, search, statusFilter, sortOrder)
	case "tools":
		data.ToolsForm = &toolsFormView{Close: dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil), Count: "10"}
		data.ToolsOpen = true
	}
	if draft := a.consumeFormDraft(w, r); draft != nil {
		applyFormDraft(&data, *draft)
		data.FormError = draft.Error
	}
	scopePageDataURLs(&data, environmentID)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.ExecuteTemplate(w, "index.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (a *webApp) handleConfigSave(w http.ResponseWriter, r *http.Request) {
	tab := normalizedTab(r.FormValue("tab"))
	idpBaseURL := strings.TrimSpace(r.FormValue("idp_base_url"))
	if err := validateHTTPBaseURL("IDP base URL", idpBaseURL, false); err != nil {
		a.redirectFormError(w, r, tab, "config", err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := loadRequestState(r)
	if err != nil {
		a.redirectError(w, r, tab, err)
		return
	}
	state.Config = config{
		IDPBaseURL:            idpBaseURL,
		TrustForwardedHeaders: r.FormValue("trust_forwarded_headers") == "on",
		TunnelInstanceID:      state.Config.TunnelInstanceID,
		SigningPrivateKeyPEM:  state.Config.SigningPrivateKeyPEM,
		SigningCertificatePEM: state.Config.SigningCertificatePEM,
	}
	if publicURL := a.tunnelPublicURL(); publicURL != "" {
		state.Config.IDPBaseURL = publicURL
	}

	if err := saveGlobalConfig(state.Config); err != nil {
		a.redirectError(w, r, tab, err)
		return
	}

	redirectWithFlash(w, r, dashboardURLWithDirectory(tab, formPage(r), formPageSize(r), formSearch(r), formStatus(tab, r), formSort(r), nil), flashMessage{Kind: "success", Message: "config saved"})
}

func (a *webApp) handleAutomaticTunnelRetry(w http.ResponseWriter, r *http.Request) {
	tab := normalizedTab(r.FormValue("tab"))
	a.retryAutomaticTunnel()
	redirectWithFlash(w, r, dashboardURLWithDirectory(tab, formPage(r), formPageSize(r), formSearch(r), formStatus(tab, r), formSort(r), map[string]string{"modal": "config"}), flashMessage{})
}

func (a *webApp) retryAutomaticTunnel() {
	if !a.tunnelRetryAvailable() {
		return
	}

	identity, err := loadTunnelApplicationIdentity()
	if err != nil {
		a.setTunnelError(fmt.Sprintf("retry automatic tunnel: load application profile: %v", err))
		return
	}
	if identity == nil {
		a.setTunnelError("retry automatic tunnel: application profile is unavailable")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	attempt := &automaticTunnelStart{cancel: cancel, done: make(chan struct{})}
	a.tunnel.mu.Lock()
	if !a.tunnel.start(attempt) {
		a.tunnel.mu.Unlock()
		cancel()
		close(attempt.done)
		return
	}
	a.tunnel.mu.Unlock()
	go a.runAutomaticTunnelAttempt(ctx, attempt, *identity)
}

func (a *webApp) startAutomaticTunnel(identity tunnelApplicationIdentity) {
	ctx, cancel := context.WithCancel(context.Background())
	attempt := &automaticTunnelStart{cancel: cancel, done: make(chan struct{})}
	a.tunnel.mu.Lock()
	if !a.tunnel.start(attempt) {
		a.tunnel.mu.Unlock()
		cancel()
		close(attempt.done)
		return
	}
	a.tunnel.mu.Unlock()
	a.runAutomaticTunnelAttempt(ctx, attempt, identity)
}

func (a *webApp) runAutomaticTunnelAttempt(ctx context.Context, attempt *automaticTunnelStart, identity tunnelApplicationIdentity) {
	defer func() {
		a.tunnel.mu.Lock()
		a.tunnel.finishStart(attempt)
		a.tunnel.mu.Unlock()
		close(attempt.done)
	}()

	instanceID, err := ensureTunnelInstanceID()
	if err != nil {
		a.setTunnelError(fmt.Sprintf("load tunnel instance identity: %v", err))
		log.Printf("start tunnel: load instance identity: %v", err)
		return
	}
	instanceKey, err := ensureTunnelInstanceKey()
	if err != nil {
		a.setTunnelError(fmt.Sprintf("load tunnel instance key: %v", err))
		log.Printf("start tunnel: load instance key: %v", err)
		return
	}
	log.Printf(
		"starting tunnel: server=%s profile_id=%s installation=%s local_port=%d",
		tunnelServerBaseURL,
		identity.profileID,
		instanceFingerprint(instanceKey),
		a.localPort,
	)
	starter := a.tunnelStart
	if starter == nil {
		starter = startTunnel
	}
	started, err := startTunnelWithTimeout(ctx, starter, scimtestclient.Config{
		ServerBaseURL:        tunnelServerBaseURL,
		ApplicationProfileID: identity.profileID,
		InstanceID:           instanceID,
		InstancePrivateKey:   instanceKey,
		LocalPort:            a.localPort,
		Logger:               slog.Default(),
		OnRegistered: func(registration scimtestclient.Registration) {
			a.updateAutomaticTunnelRegistration(attempt, registration)
		},
		OnEnrollmentRequired: func(enrollment scimtestclient.Enrollment) {
			a.handleTunnelEnrollmentRequired(attempt, enrollment)
		},
	}, 20*time.Second)
	if err != nil {
		a.setTunnelEnrollmentURL("")
		if errors.Is(err, context.Canceled) {
			return
		}
		a.setTunnelError(fmt.Sprintf("start automatic tunnel: %v", err))
		log.Printf("start tunnel: %v", err)
		return
	}
	if started == nil || started.Tunnel == nil || strings.TrimSpace(started.PublicURL) == "" {
		a.setTunnelEnrollmentURL("")
		err := fmt.Errorf("tunnel did not return a public URL")
		if started != nil && started.Tunnel != nil {
			if closeErr := started.Tunnel.Close(); closeErr != nil {
				err = fmt.Errorf("%w; close tunnel: %v", err, closeErr)
			}
		}
		a.setTunnelError(err.Error())
		log.Printf("start tunnel: %v", err)
		return
	}
	publicURL := strings.TrimRight(strings.TrimSpace(started.PublicURL), "/")
	pathPrefix, err := tunnelPathPrefix(publicURL)
	if err != nil {
		a.setTunnelEnrollmentURL("")
		if closeErr := started.Tunnel.Close(); closeErr != nil {
			err = fmt.Errorf("%w; close tunnel: %v", err, closeErr)
		}
		a.setTunnelError(err.Error())
		log.Printf("start tunnel: %v", err)
		return
	}

	entry := &activeTunnel{
		attempt:      attempt,
		PathPrefix:   pathPrefix,
		PublicURL:    publicURL,
		ClientIP:     strings.TrimSpace(started.ClientIP),
		GitHubUserID: started.GitHubUserID,
		GitHubLogin:  strings.TrimSpace(started.GitHubLogin),
		Tunnel:       started.Tunnel,
	}
	a.tunnel.mu.Lock()
	if ctx.Err() != nil || a.tunnel.mode != tunnelOpen {
		a.tunnel.mu.Unlock()
		if closeErr := started.Tunnel.Close(); closeErr != nil {
			log.Printf("close canceled tunnel start: %v", closeErr)
		}
		return
	}
	a.tunnel.connect(entry)
	a.tunnel.mu.Unlock()
	go a.watchAutomaticTunnel(entry)
	if a.requireGitHubAccount && a.adminURL != "" {
		maybeOpenBrowser(a.adminURL, false, a.browserOpen)
	}
	log.Printf("tunnel established at %s (chooser restricted to %s)", publicURL, strings.TrimSpace(started.ClientIP))
}

// watchAutomaticTunnel clears the stored tunnel when its run loop exits so
// the UI stops advertising a dead public URL, falls back to the configured
// IDP base URL, and offers a retry.
func (a *webApp) watchAutomaticTunnel(entry *activeTunnel) {
	waiter, ok := waitableTunnel(entry.Tunnel)
	if !ok {
		return
	}
	err := waiter.Wait()

	message := "tunnel connection closed"
	if err != nil {
		message = fmt.Sprintf("tunnel connection closed: %v", err)
	}
	a.tunnel.mu.Lock()
	a.tunnel.disconnect(entry, message)
	a.tunnel.mu.Unlock()
	log.Printf("automatic tunnel closed: err=%v", err)
}

func (a *webApp) updateAutomaticTunnelRegistration(attempt *automaticTunnelStart, registration scimtestclient.Registration) {
	publicURL := strings.TrimRight(strings.TrimSpace(registration.PublicURL), "/")
	pathPrefix, err := tunnelPathPrefix(publicURL)
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	if !a.tunnel.accepts(attempt) || a.tunnel.active == nil {
		return
	}
	if err != nil {
		a.tunnel.fail(fmt.Sprintf("update automatic tunnel registration: %v", err))
		log.Printf("update tunnel registration: %v", err)
		return
	}

	a.tunnel.active.PathPrefix = pathPrefix
	a.tunnel.active.PublicURL = publicURL
	a.tunnel.active.ClientIP = strings.TrimSpace(registration.ClientIP)
	a.tunnel.active.GitHubUserID = registration.GitHubUserID
	a.tunnel.active.GitHubLogin = strings.TrimSpace(registration.GitHubLogin)
	a.tunnel.connect(a.tunnel.active)
	log.Printf("tunnel re-established at %s (chooser restricted to %s)", publicURL, a.tunnel.active.ClientIP)
}

func (a *webApp) handleTunnelEnrollmentRequired(attempt *automaticTunnelStart, enrollment scimtestclient.Enrollment) {
	value := strings.TrimSpace(enrollment.URL)
	if value == "" {
		return
	}
	if a.requireGitHubAccount {
		if handoffURL := strings.TrimSpace(enrollment.BrowserHandoffURL); handoffURL != "" {
			value = handoffURL
		} else {
			value = desktopEnrollmentURL(value)
		}
	}
	a.tunnel.mu.Lock()
	if !a.tunnel.accepts(attempt) {
		a.tunnel.mu.Unlock()
		return
	}
	a.tunnel.enroll(value, strings.TrimSpace(enrollment.VerificationCode))
	a.tunnel.mu.Unlock()
	if a.requireGitHubAccount {
		log.Printf("GitHub authorization is ready to open in the default browser")
		return
	}
	log.Printf("authorize this scimtest installation in GitHub: %s (verification code %s)", value, enrollment.VerificationCode)
	maybeOpenBrowser(value, a.noOpen, a.browserOpen)
}

func (a *webApp) closeAutomaticTunnel() error {
	a.tunnel.mu.Lock()
	attempt, tunnel := a.tunnel.close()
	a.tunnel.mu.Unlock()
	if attempt != nil {
		attempt.cancel()
		<-attempt.done
	}
	if tunnel == nil || tunnel.Tunnel == nil {
		return nil
	}
	return tunnel.Tunnel.Close()
}

func startTunnel(ctx context.Context, cfg scimtestclient.Config) (*startedTunnel, error) {
	tunnel, err := scimtestclient.Start(ctx, cfg)
	if err != nil {
		return nil, err
	}
	registration := tunnel.Registration()
	return &startedTunnel{
		PublicURL:    tunnel.PublicURL,
		ClientIP:     registration.ClientIP,
		GitHubUserID: registration.GitHubUserID,
		GitHubLogin:  registration.GitHubLogin,
		Tunnel:       tunnel,
	}, nil
}

func startTunnelWithTimeout(parent context.Context, starter tunnelStarter, cfg scimtestclient.Config, timeout time.Duration) (*startedTunnel, error) {
	ctx, cancel := context.WithCancel(parent)
	enrollmentRequired := make(chan struct{}, 1)
	onEnrollmentRequired := cfg.OnEnrollmentRequired
	cfg.OnEnrollmentRequired = func(enrollment scimtestclient.Enrollment) {
		if onEnrollmentRequired != nil {
			onEnrollmentRequired(enrollment)
		}
		select {
		case enrollmentRequired <- struct{}{}:
		default:
		}
	}
	result := make(chan struct {
		tunnel *startedTunnel
		err    error
	}, 1)

	go func() {
		tunnel, err := starter(ctx, cfg)
		result <- struct {
			tunnel *startedTunnel
			err    error
		}{tunnel: tunnel, err: err}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	activeTimeout := timeout
	for {
		select {
		case outcome := <-result:
			if outcome.err != nil {
				cancel()
				return nil, outcome.err
			}
			return startedTunnelWithCancel(outcome.tunnel, cancel), nil
		case <-enrollmentRequired:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			activeTimeout = tunnelEnrollmentTimeout
			timer.Reset(activeTimeout)
		case <-timer.C:
			cancel()
			return nil, fmt.Errorf("timed out after %s waiting for tunnel registration", activeTimeout)
		case <-ctx.Done():
			cancel()
			return nil, ctx.Err()
		}
	}
}

func startedTunnelWithCancel(started *startedTunnel, cancel context.CancelFunc) *startedTunnel {
	if started == nil || started.Tunnel == nil {
		cancel()
		return started
	}

	started.Tunnel = cancelingTunnelCloser{tunnel: started.Tunnel, cancel: cancel}
	return started
}

func tunnelPathPrefix(publicURL string) (string, error) {
	parsed, err := url.Parse(publicURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("tunnel returned invalid public URL %q", publicURL)
	}
	pathPrefix := strings.TrimRight(parsed.Path, "/")
	if pathPrefix == "" || pathPrefix == "/" || strings.Contains(strings.TrimPrefix(pathPrefix, "/"), "/") {
		return "", fmt.Errorf("tunnel returned invalid public URL %q", publicURL)
	}
	return pathPrefix, nil
}

var tunnelApplicationProfilePattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

func loadTunnelApplicationIdentity() (*tunnelApplicationIdentity, error) {
	profileID := strings.TrimSpace(tunnelApplicationProfileID)
	required := strings.EqualFold(strings.TrimSpace(tunnelReleaseProfileRequired), "true")
	if profileID == "" && !required {
		return nil, nil
	}
	if !tunnelApplicationProfilePattern.MatchString(profileID) {
		return nil, fmt.Errorf("tunnel application profile id must be 32 lowercase hexadecimal characters")
	}
	return &tunnelApplicationIdentity{
		profileID: profileID,
	}, nil
}

func (a *webApp) buildConfigFormView(cfg config, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string) *configFormView {
	closeURL := dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil)
	form := &configFormView{
		Config:               cfg,
		Close:                closeURL,
		IDPBaseURLValue:      cfg.IDPBaseURL,
		TunnelState:          a.tunnelState(),
		TunnelEnrollmentURL:  a.tunnelEnrollmentURLValue(),
		TunnelEnrollmentCode: a.tunnelEnrollmentCodeValue(),
	}
	if raw := a.tunnelError(); raw != "" {
		form.TunnelError = humanTunnelError(raw)
		if form.TunnelError != raw {
			form.TunnelErrorDetail = raw
		}
	}
	if tunnel := a.tunnelView(); tunnel != nil {
		form.Tunnel = tunnel
		form.IDPBaseURLValue = tunnel.PublicURL
		form.IDPBaseURLDisabled = true
	}
	return form
}

// tunnelState reports the automatic tunnel lifecycle for display:
// "connected", "authorizing", "failed", "connecting", or "unavailable" when the build
// carries no application profile and a tunnel can never start.
func (a *webApp) tunnelState() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	return a.tunnel.displayState(a.tunnelSupported)
}

// instanceFingerprint derives the identity the server assigns this
// installation: unpadded base64url of the public key's SHA-256.
func instanceFingerprint(key ed25519.PrivateKey) string {
	sum := sha256.Sum256(key.Public().(ed25519.PublicKey))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// humanTunnelError maps raw tunnel client errors to actionable messages.
// Unrecognized errors pass through unchanged.
func humanTunnelError(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "installation revoked"):
		return "the tunnel operator revoked this installation; scimtest keeps working locally"
	case strings.Contains(lower, "too many new installations"):
		return "the tunnel server is limiting new installations from your network; try again later"
	case strings.Contains(lower, "bad handshake") || strings.Contains(lower, "403"):
		return "the tunnel server rejected this build's identity; upgrading scimtest usually fixes this"
	case strings.Contains(lower, "context deadline exceeded") || strings.Contains(lower, "timeout"):
		return "the tunnel server did not respond in time; scimtest keeps working locally"
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "connection refused") || strings.Contains(lower, "dial tcp"):
		return "could not reach the tunnel server; check your network connection"
	default:
		return raw
	}
}

func (a *webApp) effectiveIDPBaseURL(r *http.Request, state appState) string {
	if publicURL := a.tunnelPublicURL(); publicURL != "" {
		return publicURL
	}
	return effectiveIDPBaseURL(r, state)
}

func (a *webApp) tunnelPublicURL() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	if a.tunnel.active == nil {
		return ""
	}
	return a.tunnel.active.PublicURL
}

func (a *webApp) tunnelPathPrefix() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	if a.tunnel.active == nil {
		return ""
	}
	return a.tunnel.active.PathPrefix
}

func (a *webApp) tunnelView() *tunnelView {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	if a.tunnel.active == nil {
		return nil
	}
	return &tunnelView{
		PublicURL: a.tunnel.active.PublicURL,
		ClientIP:  a.tunnel.active.ClientIP,
	}
}

func (a *webApp) tunnelChooserClientIP() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	if a.tunnel.active == nil {
		return ""
	}
	return a.tunnel.active.ClientIP
}

// allowTunneledChooser restricts the OIDC/SAML sign-in chooser on the public
// tunnel to the egress IP observed when this installation registered. Local
// (non-tunneled) IDP routes remain unrestricted. Visitor IP comes from
// X-Forwarded-For, which the tunnel server sets and the local forwarder
// preserves; it is only consulted for tunneled requests.
func (a *webApp) allowTunneledChooser(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := r.Context().Value(publicRequestURIContextKey{}).(string); !ok {
		return true
	}
	allowed := strings.TrimSpace(a.tunnelChooserClientIP())
	visitor := forwardedClientIP(r)
	if allowed == "" || visitor == "" || !sameIP(allowed, visitor) {
		http.Error(w, "Sign-in is limited to the network where scimtest is running", http.StatusForbidden)
		return false
	}
	return true
}

func forwardedClientIP(r *http.Request) string {
	raw := strings.TrimSpace(strings.Join(r.Header.Values("X-Forwarded-For"), ","))
	if raw == "" {
		return ""
	}
	return strings.TrimSpace(strings.Split(raw, ",")[0])
}

func sameIP(a, b string) bool {
	left := net.ParseIP(a)
	right := net.ParseIP(b)
	if left == nil || right == nil {
		return false
	}
	return left.Equal(right)
}

func (a *webApp) tunnelRetryAvailable() bool {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	return a.tunnel.retryAvailable()
}

func (a *webApp) setTunnelError(message string) {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	a.tunnel.fail(message)
}

func (a *webApp) setTunnelEnrollmentURL(value string) {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	if value == "" {
		a.tunnel.clearEnrollment()
		return
	}
	a.tunnel.enroll(value, "")
}

func (a *webApp) tunnelEnrollmentCodeValue() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	return a.tunnel.enrollmentCode
}

func (a *webApp) tunnelEnrollmentURLValue() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	return a.tunnel.enrollmentURL
}

func (a *webApp) tunnelError() string {
	a.tunnel.mu.Lock()
	defer a.tunnel.mu.Unlock()
	return a.tunnel.lastError
}

func (a *webApp) handleToolsDeleteAll(w http.ResponseWriter, r *http.Request) {
	tab := normalizedTab(r.FormValue("tab"))
	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := loadRequestState(r)
	if err != nil {
		a.redirectError(w, r, tab, err)
		return
	}

	changed := 0
	message := "no users changed"
	if scimTracksDirectory(state) {
		for i := range state.Users {
			if state.Users[i].Deleted {
				continue
			}
			state.Users[i].Deleted = true
			state.Users[i].Dirty = true
			state.Users[i].LastError = ""
			markUserDirty(&state, state.Users[i].ID, true)
			appendLocalOperationLog(&state, "user", state.Users[i].ID, "Marked for deletion by tools")
			changed++
		}
		if changed > 0 {
			message = fmt.Sprintf("marked %d users for deletion", changed)
		}
	} else {
		changed = len(state.Users)
		state.Users = nil
		for i := range state.Groups {
			state.Groups[i].MemberIDs = nil
		}
		if changed > 0 {
			message = fmt.Sprintf("deleted %d users", changed)
		}
	}

	if changed > 0 {
		if err := a.saveRequestState(state); err != nil {
			a.redirectError(w, r, tab, err)
			return
		}
	}

	redirectWithFlash(w, r, dashboardURL("users", nil), flashMessage{Kind: "success", Message: message})
}

func (a *webApp) handleToolsClearDirectoryLocal(w http.ResponseWriter, r *http.Request) {
	tab := normalizedTab(r.FormValue("tab"))
	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := loadRequestState(r)
	if err != nil {
		a.redirectError(w, r, tab, err)
		return
	}
	clearedUsers := len(state.Users)
	clearedGroups := len(state.Groups)
	state.Users = nil
	state.Groups = nil
	state.UserOperations = make(map[string][]operationLog)
	state.GroupOperations = make(map[string][]operationLog)
	state.UserSync = nil
	state.GroupSync = nil
	if err := a.saveRequestState(state); err != nil {
		a.redirectError(w, r, tab, err)
		return
	}

	message := fmt.Sprintf("cleared %d local users and %d local groups without syncing", clearedUsers, clearedGroups)
	redirectWithFlash(w, r, dashboardURL("users", nil), flashMessage{Kind: "success", Message: message})
}

func (a *webApp) handleToolsDeactivateAll(w http.ResponseWriter, r *http.Request) {
	a.handleToolsSetAllActive(w, r, false)
}

func (a *webApp) handleToolsActivateAll(w http.ResponseWriter, r *http.Request) {
	a.handleToolsSetAllActive(w, r, true)
}

func (a *webApp) handleToolsSetAllActive(w http.ResponseWriter, r *http.Request, active bool) {
	tab := normalizedTab(r.FormValue("tab"))
	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := loadRequestState(r)
	if err != nil {
		a.redirectError(w, r, tab, err)
		return
	}

	changed := 0
	for i := range state.Users {
		if state.Users[i].Deleted || state.Users[i].Active == active {
			continue
		}
		state.Users[i].Active = active
		state.Users[i].Dirty = true
		state.Users[i].LastError = ""
		markUserDirty(&state, state.Users[i].ID, false)
		appendLocalOperationLog(&state, "user", state.Users[i].ID, summarizeActiveToggle(active))
		changed++
	}

	if changed > 0 {
		if err := a.saveRequestState(state); err != nil {
			a.redirectError(w, r, tab, err)
			return
		}
	}

	verb := "activated"
	if !active {
		verb = "deactivated"
	}
	message := "no users changed"
	if changed > 0 {
		message = fmt.Sprintf("%s %d users", verb, changed)
	}
	redirectWithFlash(w, r, dashboardURL("users", nil), flashMessage{Kind: "success", Message: message})
}

func (a *webApp) handleToolsCreateUsers(w http.ResponseWriter, r *http.Request) {
	tab := normalizedTab(r.FormValue("tab"))
	count, err := toolUserCount(r.FormValue("count"))
	if err != nil {
		a.redirectToolsError(w, r, tab, err)
		return
	}
	domain, err := toolEmailDomain(r.FormValue("email_domain"))
	if err != nil {
		a.redirectToolsError(w, r, tab, err)
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	state, err := loadRequestState(r)
	if err != nil {
		a.redirectError(w, r, tab, err)
		return
	}

	firstNewUser := len(state.Users)
	created, err := appendToolUsers(&state, count, domain)
	if err != nil {
		a.redirectToolsError(w, r, tab, err)
		return
	}
	for _, createdUser := range state.Users[firstNewUser:] {
		markUserDirty(&state, createdUser.ID, false)
	}
	if err := a.saveRequestState(state); err != nil {
		a.redirectError(w, r, tab, err)
		return
	}

	message := fmt.Sprintf("created %d users for %s", created, domain)
	redirectWithFlash(w, r, dashboardURL("users", nil), flashMessage{Kind: "success", Message: message})
}

func (a *webApp) redirectToolsError(w http.ResponseWriter, r *http.Request, tab string, err error) {
	a.redirectFormError(w, r, tab, "tools", err)
}

const formDraftCookieName = "scimtest_form_draft"

func (a *webApp) redirectFormError(w http.ResponseWriter, r *http.Request, tab string, modal string, err error) {
	if _, ok := apiEnvironmentRequestFrom(r); ok {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	values := make(url.Values, len(r.Form))
	for key, entries := range r.Form {
		if key == "bearer_token" || key == "scim_bearer_token" || key == "oidc_client_secret" {
			continue
		}
		values[key] = append([]string(nil), entries...)
	}
	token, tokenErr := randomSecret(18)
	if tokenErr != nil {
		a.redirectError(w, r, tab, fmt.Errorf("%v; preserve form: %w", err, tokenErr))
		return
	}
	a.formDraftMu.Lock()
	if a.formDrafts == nil {
		a.formDrafts = make(map[string]formDraft)
	}
	cutoff := time.Now().Add(-5 * time.Minute)
	for existingToken, draft := range a.formDrafts {
		if draft.CreatedAt.Before(cutoff) {
			delete(a.formDrafts, existingToken)
		}
	}
	a.formDrafts[token] = formDraft{Modal: modal, Values: values, Error: err.Error(), CreatedAt: time.Now()}
	a.formDraftMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: formDraftCookieName, Value: token, Path: "/", MaxAge: 300, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	extra := map[string]string{"modal": modal}
	if id := values.Get("id"); id != "" {
		extra["id"] = id
	}
	redirectWithFlash(w, r, dashboardURLWithDirectory(tab, formPage(r), formPageSize(r), formSearch(r), formStatus(tab, r), formSort(r), extra), flashMessage{})
}

func (a *webApp) consumeFormDraft(w http.ResponseWriter, r *http.Request) *formDraft {
	cookie, err := r.Cookie(formDraftCookieName)
	if err != nil {
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: formDraftCookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	a.formDraftMu.Lock()
	defer a.formDraftMu.Unlock()
	draft, ok := a.formDrafts[cookie.Value]
	delete(a.formDrafts, cookie.Value)
	if !ok {
		return nil
	}
	return &draft
}

func applyFormDraft(data *pageData, draft formDraft) {
	values := draft.Values
	switch draft.Modal {
	case "user":
		if data.UserForm == nil {
			return
		}
		data.UserForm.ID = values.Get("id")
		data.UserForm.User.Username = values.Get("username")
		data.UserForm.User.Email = values.Get("email")
		data.UserForm.User.GivenName = values.Get("given_name")
		data.UserForm.User.FamilyName = values.Get("family_name")
		if values.Get("active_present") == "on" {
			data.UserForm.User.Active = values.Get("active") == "on"
		}
		data.UserForm.User.EmployeeNumber = values.Get("employee_number")
		data.UserForm.User.CostCenter = values.Get("cost_center")
		data.UserForm.User.Organization = values.Get("organization")
		data.UserForm.User.Division = values.Get("division")
		data.UserForm.User.Department = values.Get("department")
		data.UserForm.Attributes = values.Get("attributes")
		managerID := values.Get("manager_id")
		for i := range data.UserForm.Managers {
			data.UserForm.Managers[i].Selected = data.UserForm.Managers[i].ID == managerID
		}
	case "group":
		if data.GroupForm == nil {
			return
		}
		data.GroupForm.ID = values.Get("id")
		data.GroupForm.Group.DisplayName = values.Get("display_name")
		selected := values["member_ids"]
		for i := range data.GroupForm.Members {
			data.GroupForm.Members[i].Checked = slices.Contains(selected, data.GroupForm.Members[i].ID)
		}
	case "app":
		if data.AppForm == nil {
			return
		}
		data.AppForm.App.ID = values.Get("id")
		data.AppForm.App.Name = values.Get("name")
		data.AppForm.App.Slug = values.Get("slug")
		if values.Get("protocol_switches_present") == "true" {
			var protocols []string
			if values.Get("oidc_enabled") == "on" {
				protocols = append(protocols, "oidc")
			}
			if values.Get("saml_enabled") == "on" {
				protocols = append(protocols, "saml")
			}
			switch len(protocols) {
			case 2:
				data.AppForm.App.Protocol = "both"
			case 1:
				data.AppForm.App.Protocol = protocols[0]
			default:
				data.AppForm.App.Protocol = "none"
			}
			data.AppForm.App.SCIMEnabled = values.Get("scim_enabled") == "on"
		}
		data.AppForm.App.OIDCClientID = values.Get("oidc_client_id")
		data.AppForm.OIDCRedirectURIs = values.Get("oidc_redirect_uris")
		data.AppForm.App.OIDCRedirectURIs = lines(values.Get("oidc_redirect_uris"))
		data.AppForm.App.OIDCPublicClient = values.Get("oidc_public_client") == "on"
		data.AppForm.App.AllowAnyOIDCRedirect = values.Get("allow_any_oidc_redirect") == "on"
		data.AppForm.App.OIDCBackchannelLogoutURI = values.Get("oidc_backchannel_logout_uri")
		data.AppForm.App.OIDCBackchannelLogoutSessionRequired = values.Get("oidc_backchannel_logout_session_required") == "on"
		data.AppForm.App.OIDCJWTAccessTokens = values.Get("oidc_jwt_access_tokens") == "on"
		data.AppForm.App.OIDCAccessTokenAudience = values.Get("oidc_access_token_audience")
		data.AppForm.App.SAMLEntityID = values.Get("saml_entity_id")
		data.AppForm.App.SAMLACSURL = values.Get("saml_acs_url")
		data.AppForm.App.SAMLSLOURL = values.Get("saml_slo_url")
		data.AppForm.App.SAMLAudience = values.Get("saml_audience")
		data.AppForm.App.SAMLNameIDField = values.Get("saml_name_id_field")
		data.AppForm.App.SAMLEmailAttributeName = values.Get("saml_email_attribute_name")
		data.AppForm.App.SAMLRequestCertPEM = values.Get("saml_request_certificate_pem")
		data.AppForm.App.SAMLEncryptionCertPEM = values.Get("saml_encryption_certificate_pem")
		data.AppForm.App.SAMLEncryptionAlgorithm = values.Get("saml_encryption_algorithm")
		data.AppForm.App.SAMLSigningMode = values.Get("saml_signing_mode")
		data.AppForm.App.OIDCClaimMappings = oidcClaimMappings{
			Name: values.Get("oidc_claim_name"), GivenName: values.Get("oidc_claim_given_name"),
			FamilyName: values.Get("oidc_claim_family_name"), Username: values.Get("oidc_claim_username"),
			Email: values.Get("oidc_claim_email"), Groups: values.Get("oidc_claim_groups"),
		}
		data.AppForm.App.SAMLAttributeMappings = samlAttributeMappings{
			GivenName: values.Get("saml_attribute_given_name"), FamilyName: values.Get("saml_attribute_family_name"),
			Username: values.Get("saml_attribute_username"), Email: values.Get("saml_email_attribute_name"), Groups: values.Get("saml_attribute_groups"),
		}
		data.AppForm.App.IncludeGroupsClaim = values.Get("include_groups_claim") == "on"
		data.AppForm.App.ChooserMode = normalizeChooserMode(values.Get("chooser_mode"))
		data.AppForm.App.Persona = normalizePersona(values.Get("persona"))
		if threshold, err := strconv.Atoi(strings.TrimSpace(values.Get("groups_overage_threshold"))); err == nil {
			data.AppForm.App.GroupsOverageThreshold = threshold
		}
		data.AppForm.App.SCIMBaseURL = values.Get("scim_base_url")
		data.AppForm.App.SCIMAutoOpenTrace = values.Get("scim_auto_open_trace") == "on"
		data.AppForm.Section = normalizeSetupSection(values.Get("setup_section"))
		populateAppFormStatuses(data.AppForm)
	case "config":
		if data.ConfigForm == nil {
			return
		}
		data.ConfigForm.Config.IDPBaseURL = values.Get("idp_base_url")
		data.ConfigForm.Config.TrustForwardedHeaders = values.Get("trust_forwarded_headers") == "on"
		data.ConfigForm.IDPBaseURLValue = values.Get("idp_base_url")
	case "tools":
		if data.ToolsForm == nil {
			return
		}
		data.ToolsForm.Count = values.Get("count")
		data.ToolsForm.EmailDomain = values.Get("email_domain")
	}
}

func (a *webApp) redirectError(w http.ResponseWriter, r *http.Request, tab string, err error) {
	if _, ok := apiEnvironmentRequestFrom(r); ok {
		apiError(w, apiMutationStatus(err), err.Error())
		return
	}
	redirectWithFlash(w, r, dashboardURLWithDirectory(tab, formPage(r), formPageSize(r), formSearch(r), formStatus(tab, r), formSort(r), nil), flashMessage{Kind: "error", Message: err.Error()})
}

func (a *webApp) rememberTrace(appID string, traces []syncTraceEntry) {
	a.traceMu.Lock()
	defer a.traceMu.Unlock()
	if a.lastTraces == nil {
		a.lastTraces = make(map[string][]syncTraceEntry)
		a.lastTraceContent = make(map[string]string)
	}
	a.lastTraces[appID] = append([]syncTraceEntry(nil), traces...)
	a.lastTraceContent[appID] = formatSyncTraces(traces)
}

func (a *webApp) hasTrace(appID string) bool {
	a.traceMu.Lock()
	defer a.traceMu.Unlock()
	return len(a.lastTraces[appID]) > 0
}

func (a *webApp) traceContent(appID string) string {
	a.traceMu.Lock()
	defer a.traceMu.Unlock()
	return a.lastTraceContent[appID]
}

func buildStats(state appState) statsView {
	stats := statsView{Apps: len(state.Apps)}
	for _, u := range state.Users {
		if state.Config.SCIMDisabled && u.Deleted {
			continue
		}
		stats.Users++
		if !state.Config.SCIMDisabled && u.Dirty {
			stats.DirtyUsers++
		}
	}
	for _, g := range state.Groups {
		if state.Config.SCIMDisabled && g.Deleted {
			continue
		}
		stats.Groups++
		if !state.Config.SCIMDisabled && g.Dirty {
			stats.DirtyGroups++
		}
	}
	return stats
}

func scimEnabled(state appState) bool {
	for _, candidate := range state.Apps {
		if candidate.SCIMEnabled {
			return true
		}
	}
	return false
}

// scimTracksDirectory includes paused apps so remembered deletions can resume.
func scimTracksDirectory(state appState) bool {
	for _, candidate := range state.Apps {
		if candidate.SCIMEnabled || appHasSyncState(state, candidate.ID) {
			return true
		}
	}
	return false
}

func buildUserRows(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string) []userRowView {
	rows := make([]userRowView, 0, len(state.Users))
	for _, u := range state.Users {
		if state.Config.SCIMDisabled && u.Deleted {
			continue
		}
		remoteID := u.RemoteID
		if remoteID == "" {
			remoteID = "-"
		}
		rows = append(rows, userRowView{
			ID:         u.ID,
			Name:       userLabel(u),
			Username:   u.Username,
			Email:      u.Email,
			Active:     activeStatus(u),
			Status:     syncStatus(u),
			RemoteID:   remoteID,
			Deleted:    u.Deleted,
			EditURL:    dashboardURLWithDirectory("users", page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "user", "id": u.ID}),
			HistoryURL: dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"historyType": "user", "historyID": u.ID}),
			HasError:   u.LastError != "",
		})
	}
	return rows
}

func buildGroupRows(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string) []groupRowView {
	rows := make([]groupRowView, 0, len(state.Groups))
	for _, g := range state.Groups {
		if state.Config.SCIMDisabled && g.Deleted {
			continue
		}
		remoteID := g.RemoteID
		if remoteID == "" {
			remoteID = "-"
		}
		rows = append(rows, groupRowView{
			ID:             g.ID,
			Name:           g.DisplayName,
			MembersSummary: groupMembersSummary(state.Users, g),
			MemberCount:    groupMemberCount(state.Users, g),
			Status:         groupSyncStatus(g),
			RemoteID:       remoteID,
			Deleted:        g.Deleted,
			EditURL:        dashboardURLWithDirectory("groups", page, pageSize, search, statusFilter, sortOrder, map[string]string{"modal": "group", "id": g.ID}),
			HistoryURL:     dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"historyType": "group", "historyID": g.ID}),
			HasError:       g.LastError != "",
		})
	}
	return rows
}

func filterUserRows(rows []userRowView, query string) []userRowView {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return rows
	}

	filtered := make([]userRowView, 0, len(rows))
	for _, row := range rows {
		if strings.Contains(strings.ToLower(row.Name), query) ||
			strings.Contains(strings.ToLower(row.Username), query) ||
			strings.Contains(strings.ToLower(row.Email), query) {
			filtered = append(filtered, row)
		}
	}

	return filtered
}

func filterGroupRows(rows []groupRowView, query string) []groupRowView {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return rows
	}

	filtered := make([]groupRowView, 0, len(rows))
	for _, row := range rows {
		if strings.Contains(strings.ToLower(row.Name), query) {
			filtered = append(filtered, row)
		}
	}

	return filtered
}

func directoryUserRows(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string) []userRowView {
	rows := filterUserRows(buildUserRows(state, tab, page, pageSize, search, statusFilter, sortOrder), search)
	rows = filterUserRowsByStatus(rows, statusFilter)
	sortUserRows(rows, sortOrder)
	return rows
}

func directoryGroupRows(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string) []groupRowView {
	rows := filterGroupRows(buildGroupRows(state, tab, page, pageSize, search, statusFilter, sortOrder), search)
	rows = filterGroupRowsByStatus(rows, statusFilter)
	sortGroupRows(rows, sortOrder)
	return rows
}

func filterUserRowsByStatus(rows []userRowView, statusFilter string) []userRowView {
	if statusFilter == "" {
		return rows
	}

	filtered := make([]userRowView, 0, len(rows))
	for _, row := range rows {
		matches := false
		switch statusFilter {
		case "active":
			matches = row.Active == "active" && !row.Deleted
		case "inactive":
			matches = row.Active == "inactive" && !row.Deleted
		case "synced":
			matches = row.Status == "synced"
		case "pending":
			matches = strings.HasPrefix(row.Status, "pending")
		case "error":
			matches = row.Status == "sync error"
		case "deleted":
			matches = row.Deleted
		}
		if matches {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

func filterGroupRowsByStatus(rows []groupRowView, statusFilter string) []groupRowView {
	if statusFilter == "" {
		return rows
	}

	filtered := make([]groupRowView, 0, len(rows))
	for _, row := range rows {
		matches := false
		switch statusFilter {
		case "synced":
			matches = row.Status == "synced"
		case "pending":
			matches = strings.HasPrefix(row.Status, "pending")
		case "error":
			matches = row.Status == "sync error"
		case "deleted":
			matches = row.Deleted
		}
		if matches {
			filtered = append(filtered, row)
		}
	}
	return filtered
}

func sortUserRows(rows []userRowView, sortOrder string) {
	slices.SortStableFunc(rows, func(a userRowView, b userRowView) int {
		switch sortOrder {
		case "name-desc":
			return cmp.Compare(strings.ToLower(b.Name), strings.ToLower(a.Name))
		case "status":
			if result := cmp.Compare(a.Status, b.Status); result != 0 {
				return result
			}
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
}

func sortGroupRows(rows []groupRowView, sortOrder string) {
	slices.SortStableFunc(rows, func(a groupRowView, b groupRowView) int {
		switch sortOrder {
		case "name-desc":
			return cmp.Compare(strings.ToLower(b.Name), strings.ToLower(a.Name))
		case "status":
			if result := cmp.Compare(a.Status, b.Status); result != 0 {
				return result
			}
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
}

func buildAppRows(state appState, environmentID string, base string) []appRowView {
	rows := make([]appRowView, 0, len(state.Apps))
	for _, app := range state.Apps {
		oidcStatus := newSetupStatusView(oidcSetupStatus(app))
		samlStatus := newSetupStatusView(samlSetupStatus(app))
		scimStatus := newSetupStatusView(scimSetupStatus(app))
		row := appRowView{
			ID:           app.ID,
			Name:         app.Name,
			Slug:         app.Slug,
			OIDCClientID: app.OIDCClientID,
			EditURL:      dashboardURL("apps", map[string]string{"modal": "app", "id": app.ID}),
			SCIMEnabled:  app.SCIMEnabled,
			OIDCStatus:   oidcStatus,
			SAMLStatus:   samlStatus,
			SCIMStatus:   scimStatus,
			HasSetup:     oidcStatus.Started || samlStatus.Started || scimStatus.Started,
			Active:       app.ID == environmentID,
			OpenURL:      addEnvironmentToURL(dashboardURL("users", nil), app.ID),
		}
		if row.OIDCStatus.Configured {
			row.OIDCDiscovery = base + "/oidc/" + app.Slug + "/.well-known/openid-configuration"
			row.OIDCInspectorURL = dashboardURL("oidc-inspector", map[string]string{"environment": app.ID})
			row.OIDCPlaygroundURL = "/inspect/oidc/" + url.PathEscape(app.Slug) + "/playground"
			if app.OIDCPublicClient {
				row.OIDCTestURL = row.OIDCPlaygroundURL
			} else if len(app.OIDCRedirectURIs) > 0 {
				query := url.Values{
					"response_type": {"code"},
					"client_id":     {app.OIDCClientID},
					"redirect_uri":  {app.OIDCRedirectURIs[0]},
					"scope":         {"openid profile email groups"},
				}
				// Include state and nonce so the two checks RPs most often
				// get wrong are exercised; ignore generation errors and omit
				// rather than fail the whole page.
				if stateValue, err := randomSecret(12); err == nil {
					query.Set("state", stateValue)
				}
				if nonce, err := randomSecret(12); err == nil {
					query.Set("nonce", nonce)
				}
				row.OIDCTestURL = base + "/oidc/" + app.Slug + "/authorize?" + query.Encode()
			}
		}
		if row.SAMLStatus.Configured {
			row.SAMLMetadata = base + "/saml/" + app.Slug + "/metadata"
			row.SAMLTestURL = base + "/saml/" + app.Slug + "/sso"
			row.SAMLInspectorURL = dashboardURL("saml-inspector", map[string]string{"environment": app.ID})
		}
		if row.OIDCStatus.Configured || row.SAMLStatus.Configured {
			row.ResilienceURL = dashboardURL("resilience", map[string]string{"environment": app.ID})
		}
		rows = append(rows, row)
	}
	return rows
}

func buildErrorList(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string) []syncErrorView {
	var errors []syncErrorView
	for _, u := range state.Users {
		if u.LastError != "" {
			errors = append(errors, syncErrorView{
				Message: fmt.Sprintf("user %s: %s", userLabel(u), readableLastError(u.LastError)),
				URL:     dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"historyType": "user", "historyID": u.ID}),
			})
		}
	}
	for _, g := range state.Groups {
		if g.LastError != "" {
			errors = append(errors, syncErrorView{
				Message: fmt.Sprintf("group %s: %s", g.DisplayName, readableLastError(g.LastError)),
				URL:     dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, map[string]string{"historyType": "group", "historyID": g.ID}),
			})
		}
	}
	return errors
}

func readableLastError(message string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return ""
	}
	if strings.HasPrefix(message, "SCIM server rate limit hit") {
		return message
	}
	if !strings.Contains(message, "429 Too Many Requests") {
		return message
	}

	retryAfter := legacyRetryAfter(message)
	if retryAfter == "" {
		return "SCIM server rate limit hit (429 Too Many Requests). Try again later."
	}

	return "SCIM server rate limit hit (429 Too Many Requests). Try again " + retryAfter + "."
}

func legacyRetryAfter(message string) string {
	const marker = "retry after "
	index := strings.Index(message, marker)
	if index < 0 {
		return ""
	}

	value := strings.TrimSpace(message[index+len(marker):])
	if colon := strings.Index(value, ":"); colon >= 0 {
		value = value[:colon]
	}
	value = strings.Trim(strings.TrimSpace(value), ".")
	if value == "" {
		return ""
	}

	return parseRetryAfter(value, time.Now())
}

func buildHistoryView(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string, values url.Values) *historyView {
	resourceType := strings.TrimSpace(values.Get("historyType"))
	resourceID := strings.TrimSpace(values.Get("historyID"))
	if resourceType == "" || resourceID == "" {
		return nil
	}

	view := &historyView{Close: dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil)}
	var entries []operationLog
	if resourceType == "user" {
		u, ok := userByID(state.Users, resourceID)
		if !ok {
			return nil
		}
		view.Title = "User History: " + userLabel(u)
		entries = state.UserOperations[resourceID]
	}
	if resourceType == "group" {
		g, ok := groupByID(state.Groups, resourceID)
		if !ok {
			return nil
		}
		view.Title = "Group History: " + g.DisplayName
		entries = state.GroupOperations[resourceID]
	}
	if view.Title == "" {
		return nil
	}

	if len(entries) == 0 {
		view.Items = []historyEntryView{{Timestamp: "-", Summary: "No operations recorded yet"}}
		return view
	}

	view.Items = make([]historyEntryView, 0, len(entries))
	for _, entry := range entries {
		item := historyEntryView{
			Timestamp: formatHistoryTimestamp(entry.CreatedAt),
			Summary:   entry.Summary,
			Kind:      entry.Kind,
		}
		if entry.Kind == "sync" {
			item.Detail = formatOperationDetail(entry)
			item.HasDetail = true
		}
		view.Items = append(view.Items, item)
	}

	return view
}

func buildUserFormView(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string, id string) (*userFormView, error) {
	form := &userFormView{Title: "Add User", Close: dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil)}
	if strings.TrimSpace(id) != "" {
		u, ok := userByID(state.Users, id)
		if !ok {
			return nil, fmt.Errorf("user %s not found", id)
		}
		form.Title = "Edit User"
		form.ID = id
		form.User = u
		form.Attributes = formatCustomAttributes(u.Attributes)
	}
	form.Managers = managerOptions(state.Users, form.ID, form.User.ManagerID)
	return form, nil
}

// managerOptions lists users who can manage userID. A current manager that
// was deleted stays listed so saving the form keeps it.
func managerOptions(users []user, userID string, managerID string) []managerOptionView {
	options := make([]managerOptionView, 0, len(users))
	for _, u := range users {
		if u.ID == userID || (u.Deleted && u.ID != managerID) {
			continue
		}
		label := userLabel(u) + " (" + u.Email + ")"
		if u.Deleted {
			label += " — deleted"
		}
		options = append(options, managerOptionView{ID: u.ID, Label: label, Selected: u.ID == managerID})
	}
	slices.SortStableFunc(options, func(a, b managerOptionView) int {
		return cmp.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label))
	})
	return options
}

func buildGroupFormView(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string, id string) (*groupFormView, error) {
	form := &groupFormView{Title: "Add Group", Close: dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil)}
	selected := map[string]struct{}{}
	if strings.TrimSpace(id) != "" {
		g, ok := groupByID(state.Groups, id)
		if !ok {
			return nil, fmt.Errorf("group %s not found", id)
		}
		form.Title = "Edit Group"
		form.ID = id
		form.Group = g
		for _, memberID := range g.MemberIDs {
			selected[memberID] = struct{}{}
		}
	}

	for _, u := range state.Users {
		_, checked := selected[u.ID]
		metaParts := []string{u.Email, activeStatus(u)}
		if !state.Config.SCIMDisabled {
			metaParts = append(metaParts, syncStatus(u))
		}
		meta := strings.TrimSpace(strings.Join(metaParts, " • "))
		form.Members = append(form.Members, memberOptionView{
			ID:      u.ID,
			Label:   userLabel(u),
			Meta:    meta,
			Checked: checked,
		})
	}
	slices.SortStableFunc(form.Members, func(a, b memberOptionView) int {
		if a.Checked != b.Checked {
			if a.Checked {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Label), strings.ToLower(b.Label))
	})

	return form, nil
}

func buildAppFormView(state appState, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string, id string, baseURL string, certPEM string) (*appFormView, error) {
	form := &appFormView{
		Title:   "Add environment",
		Section: "overview",
		App: app{
			Protocol:               "none",
			SAMLNameIDField:        defaultSAMLNameIDField,
			SAMLNameIDFormat:       samlNameIDFormatForField(defaultSAMLNameIDField),
			SAMLEmailAttributeName: defaultSAMLEmailAttributeName,
			IncludeGroupsClaim:     true,
			ChooserMode:            chooserModeList,
			Persona:                personaGeneric,
			OIDCClaimMappings:      defaultOIDCClaimMappings(),
			SAMLAttributeMappings:  defaultSAMLAttributeMappings(),
		},
		SAMLCertificatePEM: certPEM,
		Close:              dashboardURLWithDirectory(tab, page, pageSize, search, statusFilter, sortOrder, nil),
	}
	if strings.TrimSpace(id) == "" {
		populateAppFormStatuses(form)
		return form, nil
	}
	existing, ok := appByID(state.Apps, id)
	if !ok {
		return nil, fmt.Errorf("app %s not found", id)
	}
	form.Title = "Set up environment"
	form.App = existing
	form.App.OIDCClaimMappings = oidcClaimMappingsForApp(form.App)
	form.App.SAMLAttributeMappings = samlAttributeMappingsForApp(form.App)
	form.App.SAMLNameIDField = normalizeSAMLNameIDField(form.App.SAMLNameIDField)
	form.App.SAMLNameIDFormat = samlNameIDFormatForField(form.App.SAMLNameIDField)
	form.OIDCRedirectURIs = joinLines(form.App.OIDCRedirectURIs)
	if form.App.Slug != "" {
		form.SAMLIDPEntityID = baseURL + "/saml/" + form.App.Slug + "/metadata"
		form.SAMLIDPSSO = baseURL + "/saml/" + form.App.Slug + "/sso"
		form.SAMLIDPSLO = baseURL + "/saml/" + form.App.Slug + "/slo"
		form.OIDCIssuer = baseURL + "/oidc/" + form.App.Slug
		form.OIDCDiscoveryURL = form.OIDCIssuer + "/.well-known/openid-configuration"
		form.OIDCAuthorizeURL = form.OIDCIssuer + "/authorize"
		form.OIDCTokenURL = form.OIDCIssuer + "/token"
		form.OIDCJWKSURL = form.OIDCIssuer + "/jwks"
	}
	populateAppFormStatuses(form)
	return form, nil
}

func populateAppFormStatuses(form *appFormView) {
	form.App.SAMLEncryptionAlgorithm = normalizeSAMLEncryptionAlgorithm(form.App.SAMLEncryptionAlgorithm)
	form.App.SAMLSigningMode = normalizeSAMLSigningMode(form.App.SAMLSigningMode)
	form.OIDCStatus = newSetupStatusView(oidcSetupStatus(form.App))
	form.SAMLStatus = newSetupStatusView(samlSetupStatus(form.App))
	form.SCIMStatus = newSetupStatusView(scimSetupStatus(form.App))
	form.Section = normalizeSetupSection(form.Section)
}

func newSetupStatusView(status string) setupStatusView {
	switch status {
	case setupStatusConfigured:
		return setupStatusView{Label: "Configured", Class: "configured", Started: true, Configured: true}
	case setupStatusIncomplete:
		return setupStatusView{Label: "Incomplete", Class: "incomplete", Started: true}
	default:
		return setupStatusView{Label: "Not set up", Class: "not-set-up"}
	}
}

func normalizeSetupSection(section string) string {
	switch strings.TrimSpace(section) {
	case "oidc", "saml", "scim", "review":
		return strings.TrimSpace(section)
	default:
		return "overview"
	}
}

func toolUserCount(value string) (int, error) {
	count, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("number of users must be between 1 and %d", maxToolCreateUsers)
	}
	if count < 1 || count > maxToolCreateUsers {
		return 0, fmt.Errorf("number of users must be between 1 and %d", maxToolCreateUsers)
	}

	return count, nil
}

func toolEmailDomain(value string) (string, error) {
	domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "@")
	switch {
	case domain == "":
		return "", fmt.Errorf("email domain is required")
	case strings.Contains(domain, "@"):
		return "", fmt.Errorf("email domain must not include @")
	case strings.ContainsAny(domain, " \t\r\n/\\"):
		return "", fmt.Errorf("email domain contains invalid characters")
	case strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, "."):
		return "", fmt.Errorf("email domain must not start or end with a dot")
	}

	return domain, nil
}

func appendToolUsers(state *appState, count int, domain string) (int, error) {
	usedEmails := make(map[string]struct{}, len(state.Users)+count)
	usedUsernames := make(map[string]struct{}, len(state.Users)+count)
	for _, u := range state.Users {
		usedEmails[strings.ToLower(u.Email)] = struct{}{}
		usedUsernames[strings.ToLower(u.Username)] = struct{}{}
	}

	created := 0
	candidate := 1
	for created < count {
		username := fmt.Sprintf("user%03d", candidate)
		email := username + "@" + domain
		candidate++
		if _, ok := usedEmails[strings.ToLower(email)]; ok {
			continue
		}
		if _, ok := usedUsernames[strings.ToLower(username)]; ok {
			continue
		}

		name := toolUserNames[created%len(toolUserNames)]
		if err := validateUser(name.given, email, username); err != nil {
			return created, err
		}
		id, err := newUserID()
		if err != nil {
			return created, err
		}

		state.Users = append(state.Users, user{
			ID:         id,
			GivenName:  name.given,
			FamilyName: name.family,
			Username:   username,
			Email:      email,
			Active:     true,
			Dirty:      true,
		})
		appendLocalOperationLog(state, "user", id, "Created by tools")
		usedEmails[strings.ToLower(email)] = struct{}{}
		usedUsernames[strings.ToLower(username)] = struct{}{}
		created++
	}

	return created, nil
}

func groupMembersSummary(users []user, g group) string {
	labels := make([]string, 0, len(g.MemberIDs))
	for _, memberID := range g.MemberIDs {
		u, ok := userByID(users, memberID)
		if !ok {
			continue
		}
		labels = append(labels, u.Username)
	}
	if len(labels) == 0 {
		return "-"
	}

	return strings.Join(labels, ", ")
}

func groupMemberCount(users []user, g group) int {
	count := 0
	for _, memberID := range g.MemberIDs {
		if _, ok := userByID(users, memberID); ok {
			count++
		}
	}

	return count
}

func userIndexByID(users []user, id string) (int, bool) {
	for i, u := range users {
		if u.ID == id {
			return i, true
		}
	}

	return 0, false
}

func groupIndexByID(groups []group, id string) (int, bool) {
	for i, g := range groups {
		if g.ID == id {
			return i, true
		}
	}

	return 0, false
}

func appIndexByID(apps []app, id string) (int, bool) {
	for i, app := range apps {
		if app.ID == id {
			return i, true
		}
	}

	return 0, false
}

func appByID(apps []app, id string) (app, bool) {
	for _, app := range apps {
		if app.ID == id {
			return app, true
		}
	}

	return app{}, false
}

func selectedMemberIDs(users []user, ids []string) []string {
	allowed := make(map[string]struct{}, len(users))
	for _, u := range users {
		allowed[u.ID] = struct{}{}
	}

	selected := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := allowed[id]; !ok {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		selected = append(selected, id)
	}

	return selected
}

func removeString(values []string, target string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != target {
			out = append(out, value)
		}
	}
	return out
}

func summarizeGroupSave(existing group, displayName string, memberIDs []string) string {
	if existing.DisplayName != displayName {
		return "Updated name"
	}
	if !slices.Equal(existing.MemberIDs, memberIDs) {
		return "Updated members"
	}

	return "Updated"
}

func normalizedTab(tab string) string {
	switch strings.TrimSpace(tab) {
	case "groups":
		return "groups"
	case "apps":
		return "apps"
	case "resilience":
		return "resilience"
	case "lifecycle":
		return "lifecycle"
	case "oidc-inspector":
		return "oidc-inspector"
	case "saml-inspector":
		return "saml-inspector"
	}

	return "users"
}

func requestPage(value string) int {
	page, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || page < 1 {
		return 1
	}

	return page
}

func formPage(r *http.Request) int {
	return requestPage(r.FormValue("page"))
}

func searchQuery(value string) string {
	return strings.TrimSpace(value)
}

func normalizedStatusFilter(tab string, value string) string {
	value = strings.TrimSpace(value)
	switch value {
	case "active", "inactive":
		if tab == "users" {
			return value
		}
		return ""
	case "synced", "pending", "error", "deleted":
		return value
	default:
		return ""
	}
}

func normalizedSortOrder(value string) string {
	value = strings.TrimSpace(value)
	switch value {
	case "name-desc", "status":
		return value
	default:
		return ""
	}
}

func formSearch(r *http.Request) string {
	return searchQuery(r.FormValue("q"))
}

func formStatus(tab string, r *http.Request) string {
	return normalizedStatusFilter(tab, r.FormValue("status"))
}

func formSort(r *http.Request) string {
	return normalizedSortOrder(r.FormValue("sort"))
}

func requestPageSize(value string) int {
	pageSize, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return defaultListPageSize
	}
	for _, option := range listPageSizeOptions {
		if pageSize == option {
			return pageSize
		}
	}

	return defaultListPageSize
}

func formPageSize(r *http.Request) int {
	return requestPageSize(r.FormValue("pageSize"))
}

func currentListPage(total int, page int, pageSize int) int {
	if total <= pageSize {
		return 1
	}

	totalPages := (total + pageSize - 1) / pageSize
	if page > totalPages {
		return totalPages
	}
	if page < 1 {
		return 1
	}

	return page
}

func slicePage[T any](rows []T, page int, pageSize int) []T {
	start := (page - 1) * pageSize
	if start >= len(rows) {
		return nil
	}

	end := start + pageSize
	if end > len(rows) {
		end = len(rows)
	}

	return rows[start:end]
}

func buildPagination(total int, tab string, page int, pageSize int, search string, statusFilter string, sortOrder string, scimDisabled bool) *paginationView {
	if total == 0 && search == "" && statusFilter == "" && sortOrder == "" {
		return nil
	}

	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	summary := "No results"
	if total > 0 {
		start := (page-1)*pageSize + 1
		end := page * pageSize
		if end > total {
			end = total
		}
		summary = fmt.Sprintf("Showing %d–%d of %d", start, end, total)
	}

	view := &paginationView{
		Page:            page,
		PageSize:        pageSize,
		SearchQuery:     search,
		StatusFilter:    statusFilter,
		SortOrder:       sortOrder,
		ActiveFilters:   search != "" || statusFilter != "",
		TotalPages:      totalPages,
		Summary:         summary,
		PageSizeOptions: buildPageSizeOptions(pageSize),
		StatusOptions:   buildStatusOptions(tab, statusFilter, scimDisabled),
		SortOptions:     buildSortOptions(tab, sortOrder, scimDisabled),
	}
	if page > 1 {
		view.HasPrevious = true
		view.PreviousURL = dashboardURLWithDirectory(tab, page-1, pageSize, search, statusFilter, sortOrder, nil)
	}
	if page < totalPages {
		view.HasNext = true
		view.NextURL = dashboardURLWithDirectory(tab, page+1, pageSize, search, statusFilter, sortOrder, nil)
	}

	return view
}

func buildStatusOptions(tab string, selected string, scimDisabled bool) []directoryOptionView {
	options := []directoryOptionView{{Label: "All statuses"}}
	if tab == "users" {
		options = append(options,
			directoryOptionView{Value: "active", Label: "Active"},
			directoryOptionView{Value: "inactive", Label: "Inactive"},
		)
	}
	if !scimDisabled {
		options = append(options,
			directoryOptionView{Value: "synced", Label: "Synced"},
			directoryOptionView{Value: "pending", Label: "Pending"},
			directoryOptionView{Value: "error", Label: "Sync error"},
			directoryOptionView{Value: "deleted", Label: "Deleted"},
		)
	}
	for i := range options {
		options[i].Selected = options[i].Value == selected
	}
	return options
}

func buildSortOptions(tab string, selected string, scimDisabled bool) []directoryOptionView {
	options := []directoryOptionView{
		{Value: "", Label: "Name A–Z"},
		{Value: "name-desc", Label: "Name Z–A"},
	}
	if tab != "groups" || !scimDisabled {
		options = append(options, directoryOptionView{Value: "status", Label: "Status"})
	}
	for i := range options {
		options[i].Selected = options[i].Value == selected
	}
	return options
}

func buildPageSizeOptions(pageSize int) []pageSizeOptionView {
	options := make([]pageSizeOptionView, 0, len(listPageSizeOptions))
	for _, option := range listPageSizeOptions {
		options = append(options, pageSizeOptionView{
			Size:     option,
			Label:    strconv.Itoa(option),
			Selected: option == pageSize,
		})
	}

	return options
}

func dashboardURLWithPage(tab string, page int, pageSize int, search string, extra map[string]string) string {
	return dashboardURLWithDirectory(tab, page, pageSize, search, "", "", extra)
}

func dashboardURLWithDirectory(tab string, page int, pageSize int, search string, statusFilter string, sortOrder string, extra map[string]string) string {
	values := make(map[string]string, len(extra)+3)
	for key, value := range extra {
		values[key] = value
	}
	if page > 1 {
		values["page"] = strconv.Itoa(page)
	}
	if pageSize != defaultListPageSize {
		values["pageSize"] = strconv.Itoa(pageSize)
	}
	if strings.TrimSpace(search) != "" {
		values["q"] = search
	}
	if statusFilter != "" {
		values["status"] = statusFilter
	}
	if sortOrder != "" {
		values["sort"] = sortOrder
	}

	return dashboardURL(tab, values)
}

func dashboardURL(tab string, extra map[string]string) string {
	values := url.Values{}
	values.Set("tab", normalizedTab(tab))
	for key, value := range extra {
		if strings.TrimSpace(value) == "" {
			continue
		}
		values.Set(key, value)
	}
	return "/?" + values.Encode()
}

func scopePageDataURLs(data *pageData, environmentID string) {
	if environmentID == "" {
		return
	}
	scopeShellURLs(&data.shellView, environmentID)
	urls := []*string{
		&data.NewUserURL,
		&data.NewGroupURL,
		&data.NewAppURL,
		&data.TraceURL,
		&data.TraceCloseURL,
	}
	for _, target := range urls {
		*target = addEnvironmentToURL(*target, environmentID)
	}
	for i := range data.Users {
		data.Users[i].EditURL = addEnvironmentToURL(data.Users[i].EditURL, environmentID)
		data.Users[i].HistoryURL = addEnvironmentToURL(data.Users[i].HistoryURL, environmentID)
	}
	for i := range data.Groups {
		data.Groups[i].EditURL = addEnvironmentToURL(data.Groups[i].EditURL, environmentID)
		data.Groups[i].HistoryURL = addEnvironmentToURL(data.Groups[i].HistoryURL, environmentID)
	}
	for i := range data.Errors {
		data.Errors[i].URL = addEnvironmentToURL(data.Errors[i].URL, environmentID)
	}
	for i := range data.Apps {
		data.Apps[i].EditURL = addEnvironmentToURL(data.Apps[i].EditURL, environmentID)
	}
	if data.Pagination != nil {
		data.Pagination.PreviousURL = addEnvironmentToURL(data.Pagination.PreviousURL, environmentID)
		data.Pagination.NextURL = addEnvironmentToURL(data.Pagination.NextURL, environmentID)
	}
	if data.History != nil {
		data.History.Close = addEnvironmentToURL(data.History.Close, environmentID)
	}
	if data.UserForm != nil {
		data.UserForm.Close = addEnvironmentToURL(data.UserForm.Close, environmentID)
	}
	if data.GroupForm != nil {
		data.GroupForm.Close = addEnvironmentToURL(data.GroupForm.Close, environmentID)
	}
	if data.AppForm != nil {
		data.AppForm.Close = addEnvironmentToURL(data.AppForm.Close, environmentID)
	}
	if data.ConfigForm != nil {
		data.ConfigForm.Close = addEnvironmentToURL(data.ConfigForm.Close, environmentID)
	}
	if data.ToolsForm != nil {
		data.ToolsForm.Close = addEnvironmentToURL(data.ToolsForm.Close, environmentID)
	}
}

func addEnvironmentToURL(rawURL string, environmentID string) string {
	if rawURL == "" || environmentID == "" {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.IsAbs() || parsed.Path != "/" {
		return rawURL
	}
	values := parsed.Query()
	values.Set("environment", environmentID)
	parsed.RawQuery = values.Encode()
	return parsed.String()
}

func redirectWithFlash(w http.ResponseWriter, r *http.Request, location string, flash flashMessage) {
	setFlashCookie(w, flash)
	parsed, err := url.Parse(location)
	if err == nil && parsed.Query().Get("environment") == "" {
		location = addEnvironmentToURL(location, strings.TrimSpace(r.FormValue("environment")))
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func setFlashCookie(w http.ResponseWriter, flash flashMessage) {
	value := flash.Kind + "|" + url.QueryEscape(flash.Message)
	http.SetCookie(w, &http.Cookie{
		Name:     "scimtest_flash",
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func consumeFlash(w http.ResponseWriter, r *http.Request) flashMessage {
	cookie, err := r.Cookie("scimtest_flash")
	if err != nil {
		return flashMessage{}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "scimtest_flash",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	parts := strings.SplitN(cookie.Value, "|", 2)
	if len(parts) != 2 {
		return flashMessage{}
	}
	message, err := url.QueryUnescape(parts[1])
	if err != nil {
		message = parts[1]
	}
	return flashMessage{Kind: parts[0], Message: message}
}

func setShowTraceCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "scimtest_trace",
		Value:    strconv.FormatInt(time.Now().UnixNano(), 10),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func consumeShowTrace(w http.ResponseWriter, r *http.Request) bool {
	_, err := r.Cookie("scimtest_trace")
	if err != nil {
		return false
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "scimtest_trace",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	return true
}
