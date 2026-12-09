package ui

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

//go:embed templates/*.html
var templateFiles embed.FS

var templates = template.Must(template.New("").Option("missingkey=error").ParseFS(templateFiles, "templates/*.html"))

type pageTab struct {
	Path, Key string
}

var tabs = []pageTab{
	{"/", "nav_overview"},
	{"/routing", "nav_routing"},
	{"/devices", "nav_devices"},
	{"/connections", "nav_connections"},
	{"/diagnostics", "nav_diagnostics"},
}

type pageData struct {
	Lang, Title, Message    string
	LuCI                    string // LuCI page prefix; empty for the standalone panel
	AssetVersion            string
	User, Origin, DirectURL string
	ActiveTab, Flash        string
	Text                    map[string]string
	Tabs                    []pageTab
	SignedIn, ViewOnly      bool
	Status                  int
	Setup                   *setupPage
	Overview                *overviewPage
	Routing                 *routingPage
	Group                   *groupPage
	GroupNew                *groupNewPage
	Check                   *checkPage
	Config                  *configPage
	Devices                 *devicesPage
	Connections             *connectionsPage
	ConnectionDetail        *connectionDetailPage
	ConnectionWizard        *connectionWizardPage
	Diagnostics             diagnosticsPage
	DiagnosticResult        diagnosticResultView
	UpdateConfirmation      updateConfirmationView
	SubscriptionNodes       subscriptionNodesView
	Traffic                 trafficView
	ConnectionHealth        connectionHealthView
	ConnectionHosts         connectionHostsView
	ConnectionTraffic       connectionTrafficView
}

func (opts Options) pageData(r *http.Request) pageData {
	lang := language(r)
	data := pageData{
		Lang: lang, Text: translations[lang],
		Origin: opts.KeeneticOrigin, DirectURL: opts.DirectURL,
		User: opts.requestUser(r), Tabs: tabs, ActiveTab: r.URL.Path,
		LuCI: opts.luciBase(r), AssetVersion: assetVersion,
	}
	if data.LuCI != "" {
		// LuCI owns sign-in, sign-out and the account menu.
		data.Origin, data.DirectURL, data.User = "", "", ""
	}
	return data
}

func (opts Options) requestUser(r *http.Request) string {
	if opts.User != nil {
		return opts.User(r)
	}
	return ""
}

// AccessError renders screen 1 for a refusal already decided by the server.
func (opts Options) AccessError(w http.ResponseWriter, r *http.Request, status int) {
	data := opts.pageData(r)
	data.Status = status
	switch status {
	case http.StatusUnauthorized:
		data.Title = data.Text["signin_title"]
	case http.StatusServiceUnavailable:
		data.Title = data.Text["unavailable_title"]
	default:
		data.Title = data.Text["denied_title"]
	}
	render(w, r, status, "signin", data)
}

func setSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
}

func render(w http.ResponseWriter, r *http.Request, status int, name string, data pageData) {
	h := w.Header()
	setSecurityHeaders(h)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Language", data.Lang)
	h.Add("Vary", "Accept-Language")

	if note := applyFailureNote(r, data.Text); note != "" && data.Message != "" {
		data.Message += " " + note
	}
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "could not render page", http.StatusInternalServerError)
		return
	}
	page := buf.Bytes()
	if data.LuCI != "" {
		if bytes.HasPrefix(page, []byte(luciPageStart)) {
			h.Set(luciFrameHeader, "page")
		}
		page = luciURLs.ReplaceAll(page, []byte("${1}"+data.LuCI+"/${2}"))
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(page)
	}
}

// luciFrameHeader tells the LuCI proxy to wrap a full page in the LuCI header
// and footer. Fragments, assets, downloads and redirects pass through as is.
const luciFrameHeader = "X-KeenProxy-Frame"

// luciPageStart opens every full page in LuCI mode (see "page-start").
const luciPageStart = `<div class="kp-luci"`

// luciURLs matches the page-absolute URLs that templates write into link,
// form, script and fragment attributes. html/template escapes quotes in
// values, so only real attribute boundaries match.
// ponytail: one rewrite of rendered pages instead of a URL helper in every
// template; templates must keep writing page URLs as "/path".
var luciURLs = regexp.MustCompile(`( (?:href|action|formaction|src|data-fragment)=")/([^/])`)

// luciRedirects moves page-absolute redirects under the LuCI prefix.
type luciRedirects struct {
	http.ResponseWriter
	base string
}

// Unwrap lets http.ResponseController reach the connection, for example
// for the support archive's write deadline.
func (w luciRedirects) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w luciRedirects) WriteHeader(status int) {
	if loc := w.Header().Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
		w.Header().Set("Location", w.base+loc)
	}
	w.ResponseWriter.WriteHeader(status)
}
