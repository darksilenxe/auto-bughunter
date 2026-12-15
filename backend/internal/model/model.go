package model

import "time"

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type ImpactGoal string

const (
	ImpactGoalAccountTakeover       ImpactGoal = "account_takeover"
	ImpactGoalCrossTenantAccess     ImpactGoal = "cross_tenant_access"
	ImpactGoalSensitiveDataExposure ImpactGoal = "sensitive_data_exposure"
	ImpactGoalPaymentAbuse          ImpactGoal = "payment_abuse"
	ImpactGoalAuthBypass            ImpactGoal = "auth_bypass"
	ImpactGoalStoredXSS             ImpactGoal = "stored_xss"
	ImpactGoalSSRFInternalAccess    ImpactGoal = "ssrf_internal_access"
	ImpactGoalTenantBreakout        ImpactGoal = "tenant_breakout"
)

type ProofState string

const (
	ProofStateSuspected          ProofState = "suspected"
	ProofStateValidated          ProofState = "validated"
	ProofStateExploited          ProofState = "exploited"
	ProofStateImpactDemonstrated ProofState = "impact_demonstrated"
	ProofStateSubmissionReady    ProofState = "submission_ready"
)

type ProofArtifact struct {
	Type        string `json:"type"`
	Label       string `json:"label"`
	Value       string `json:"value,omitempty"`
	Description string `json:"description,omitempty"`
}

type Finding struct {
	ID                  string            `json:"id"`
	Category            string            `json:"category"`
	Severity            Severity          `json:"severity"`
	Title               string            `json:"title"`
	Description         string            `json:"description"`
	Evidence            string            `json:"evidence"`
	Recommendation      string            `json:"recommendation"`
	Confidence          float64           `json:"confidence,omitempty"`
	EvidenceQualityTier string            `json:"evidenceQualityTier,omitempty"`
	Sources             []string          `json:"sources,omitempty"`
	DriftStatus         string            `json:"driftStatus,omitempty"`
	EvidenceFields      map[string]string `json:"evidenceFields,omitempty"`
	BusinessTags        []string          `json:"businessTags,omitempty"`
	Exploitability      *Exploitability   `json:"exploitability,omitempty"`
	CVSSVector          string            `json:"cvssVector,omitempty"`
	CVSSScore           float64           `json:"cvssScore,omitempty"`
	CWE                 string            `json:"cwe,omitempty"`
	OWASPCategory       string            `json:"owaspCategory,omitempty"`
	AffectedURL         string            `json:"affectedUrl,omitempty"`
	AffectedParameter   string            `json:"affectedParameter,omitempty"`
	ReproductionSteps   []string          `json:"reproductionSteps,omitempty"`
	Impact              string            `json:"impact,omitempty"`
	ImpactScore         float64           `json:"impactScore,omitempty"`
	BountyScore         float64           `json:"bountyScore,omitempty"`
	ProofState          ProofState        `json:"proofState,omitempty"`
	ImpactGoals         []ImpactGoal      `json:"impactGoals,omitempty"`
	ProofArtifacts      []ProofArtifact   `json:"proofArtifacts,omitempty"`
	References          []string          `json:"references,omitempty"`
	PoC                 string            `json:"poc,omitempty"`
	// MITRETechniques is a deterministic list of MITRE ATT&CK technique IDs
	// (e.g. "T1190", "T1059.007") associated with this finding. Populated
	// from the finding's category/CWE by mitre.AnnotateFinding so the field
	// behaves like a sibling of CWE/OWASPCategory.
	MITRETechniques []string `json:"mitreTechniques,omitempty"`
	// StableFingerprint is a deterministic SHA-256 digest of the finding's
	// category, affected URL, affected parameter, and payload class. It
	// stays constant across scan runs for the same issue so drift tracking
	// and deduplication can use exact-match before fuzzy clustering.
	StableFingerprint string `json:"stableFingerprint,omitempty"`
	// AttackChainIDs holds the IDs of ExploitChain objects that this
	// finding participates in, enabling the report renderer to link from
	// an individual finding directly to the chains it feeds.
	AttackChainIDs []string `json:"attackChainIds,omitempty"`
	// ChainRole describes this finding's role within any attack chain it
	// belongs to. Canonical values: "entry-point", "pivot", "impact".
	ChainRole string `json:"chainRole,omitempty"`
	// TimeToExploit is a human-readable estimate of the time an attacker
	// would need to exploit this finding (e.g. "minutes", "hours", "days").
	// Derived deterministically from Exploitability and Confidence during
	// enrichment.
	TimeToExploit string `json:"timeToExploit,omitempty"`
	// VerificationTrace is the structured request/response proof bundle
	// captured during pre-report verification or PoC replay. Populated by
	// the pre-report verifier when PoCReplayFunc succeeds, and by the
	// exploit_chain agent's safe PoC generator. Only attached when evidence
	// replay was actually attempted and the transcript is non-empty.
	VerificationTrace *VerificationTrace `json:"verificationTrace,omitempty"`
	// SafePoCScript is a replay-safe, audit-logged PoC script emitted by the
	// exploit_chain agent. Only set when AllowDestructiveChecks=false (safe
	// mode). The script describes the exact reproduction steps without
	// modifying application state.
	SafePoCScript string `json:"safePocScript,omitempty"`
	// AgentDecisionTrace captures why this finding was generated, including the
	// active policy profile, scope decision context, ROI signal, and trigger.
	AgentDecisionTrace *AgentDecisionTrace `json:"agentDecisionTrace,omitempty"`
}

// VerificationTrace is the structured request/response proof bundle attached
// to a finding to provide reproducible, machine-readable exploit evidence.
// It captures the exact HTTP interaction that confirmed the vulnerability.
type VerificationTrace struct {
	// RequestLine is the HTTP method + URL of the exploit request, e.g.
	// "POST https://example.com/login".
	RequestLine string `json:"requestLine,omitempty"`
	// RequestHeaders holds selected headers from the exploit request that are
	// relevant to the vulnerability (e.g. Content-Type, Authorization).
	// Must not contain authentication secrets.
	RequestHeaders map[string]string `json:"requestHeaders,omitempty"`
	// RequestBody is the (possibly truncated) request body used in the
	// exploit. Long bodies are truncated to 4 KB.
	RequestBody string `json:"requestBody,omitempty"`
	// ResponseStatus is the HTTP status code of the confirming response.
	ResponseStatus int `json:"responseStatus,omitempty"`
	// ResponseHeaders holds selected response headers (e.g. Set-Cookie,
	// Content-Type, X-Frame-Options) relevant to the finding.
	ResponseHeaders map[string]string `json:"responseHeaders,omitempty"`
	// ResponseSnippet is the first 2 KB of the response body or the
	// relevant matched snippet, annotated with the confirming pattern.
	ResponseSnippet string `json:"responseSnippet,omitempty"`
	// LatencyMs is the round-trip latency in milliseconds for the exploit
	// request. Relevant for timing-based findings (blind SQLi, DoS).
	LatencyMs int64 `json:"latencyMs,omitempty"`
	// ConfirmingPattern is the exact substring or regex that proved the
	// vulnerability (e.g. the reflected XSS payload, the error message
	// containing a stack trace, or the OAST callback token).
	ConfirmingPattern string `json:"confirmingPattern,omitempty"`
	// OASTCallbackToken is the unique token that was observed in an
	// out-of-band interaction, confirming blind exploitation.
	OASTCallbackToken string `json:"oastCallbackToken,omitempty"`
	// CapturedAt is the RFC3339 timestamp at which the trace was captured.
	CapturedAt string `json:"capturedAt,omitempty"`
}

// ReportTemplateOptions allows callers to customize the cover/branding sections
// of generated reports. All fields are optional; sensible defaults are used
// when a value is empty.
type ReportTemplateOptions struct {
	CompanyName    string `json:"companyName,omitempty"`
	LogoPath       string `json:"logoPath,omitempty"`
	Classification string `json:"classification,omitempty"`
	Contact        string `json:"contact,omitempty"`
	ProgramHandle  string `json:"programHandle,omitempty"`
	ReportType     string `json:"reportType,omitempty"`
}

// BugBountySubmission is the canonical structure for a single-finding report
// suitable for submission to bug-bounty platforms (HackerOne, Bugcrowd, etc.).
type BugBountySubmission struct {
	Title          string          `json:"title"`
	Severity       Severity        `json:"severity"`
	CVSSVector     string          `json:"cvssVector,omitempty"`
	CVSSScore      float64         `json:"cvssScore,omitempty"`
	CWE            string          `json:"cwe,omitempty"`
	Asset          string          `json:"asset,omitempty"`
	Summary        string          `json:"summary"`
	Steps          []string        `json:"steps,omitempty"`
	Impact         string          `json:"impact,omitempty"`
	ImpactScore    float64         `json:"impactScore,omitempty"`
	BountyScore    float64         `json:"bountyScore,omitempty"`
	ProofState     ProofState      `json:"proofState,omitempty"`
	Goals          []ImpactGoal    `json:"goals,omitempty"`
	Prerequisites  []string        `json:"prerequisites,omitempty"`
	ProofArtifacts []ProofArtifact `json:"proofArtifacts,omitempty"`
	Remediation    string          `json:"remediation,omitempty"`
	References     []string        `json:"references,omitempty"`
	Attachments    []string        `json:"attachments,omitempty"`
}

type Exploitability struct {
	Reachable       bool     `json:"reachable"`
	RequiredRole    string   `json:"requiredRole,omitempty"`
	Prerequisites   []string `json:"prerequisites,omitempty"`
	AttackPathHints []string `json:"attackPathHints,omitempty"`
	VerifiedStatus  string   `json:"verifiedStatus,omitempty"`
	VerifiedNotes   string   `json:"verifiedNotes,omitempty"`
}

type ScanRequest struct {
	Target               string              `json:"target"`
	WorkspaceID          string              `json:"workspaceId,omitempty"`
	IdempotencyKey       string              `json:"idempotencyKey,omitempty"`
	AuthProfile          ScanAuthProfile     `json:"authProfile,omitempty"`
	AuthProfiles         []RoleAuthProfile   `json:"authProfiles,omitempty"`
	Options              ScanOptions         `json:"options,omitempty"`
	Scope                ScanScope           `json:"scope,omitempty"`
	ProgramScopeProfile  ProgramScopeProfile `json:"programScopeProfile,omitempty"`
	DisallowedTestTypes  []string            `json:"disallowedTestTypes,omitempty"`
	EventDrivenRescanOn  []string            `json:"eventDrivenRescanOn,omitempty"`
	ProgramName          string              `json:"programName,omitempty"`
	ProgramPolicyVersion string              `json:"programPolicyVersion,omitempty"`
}

type ScanAuthProfile struct {
	Headers           map[string]string   `json:"headers,omitempty"`
	Cookies           map[string]string   `json:"cookies,omitempty"`
	UserAgent         string              `json:"userAgent,omitempty"`
	BasicAuthUsername string              `json:"basicAuthUsername,omitempty"`
	BasicAuthPassword string              `json:"basicAuthPassword,omitempty"`
	LoginURL          string              `json:"loginUrl,omitempty"`
	Username          string              `json:"username,omitempty"`
	Password          string              `json:"password,omitempty"`
	LoginSteps        []ScanAuthLoginStep `json:"loginSteps,omitempty"`
}

type ScanAuthLoginStep struct {
	Action     string `json:"action"`
	Selector   string `json:"selector,omitempty"`
	Value      string `json:"value,omitempty"`
	WaitMillis int    `json:"waitMillis,omitempty"`
	Optional   bool   `json:"optional,omitempty"`
}

type RoleAuthProfile struct {
	RoleName     string          `json:"roleName"`
	AuthProfile  ScanAuthProfile `json:"authProfile,omitempty"`
	Priority     int             `json:"priority,omitempty"`
	RefreshAfter int             `json:"refreshAfterSeconds,omitempty"`
}

type ProgramScopeProfile struct {
	IncludeHosts []string `json:"includeHosts,omitempty"`
	ExcludeHosts []string `json:"excludeHosts,omitempty"`
	ExcludePaths []string `json:"excludePaths,omitempty"`
	ProgramRules []string `json:"programRules,omitempty"`
}

type ScanAuthProfileSummary struct {
	HeaderKeys      []string `json:"headerKeys,omitempty"`
	CookieNames     []string `json:"cookieNames,omitempty"`
	HasBasicAuth    bool     `json:"hasBasicAuth,omitempty"`
	HasStandardAuth bool     `json:"hasStandardAuth,omitempty"`
	UserAgent       string   `json:"userAgent,omitempty"`
	LoginURL        string   `json:"loginUrl,omitempty"`
}

type ScanOptions struct {
	UseNucleiIntegration       bool   `json:"useNucleiIntegration,omitempty"`
	UseZAPBaselineIntegration  bool   `json:"useZapBaselineIntegration,omitempty"`
	UseXSSMapIntegration       bool   `json:"useXssMapIntegration,omitempty"`
	UseSubfinderIntegration    bool   `json:"useSubfinderIntegration,omitempty"`
	UseHttpxIntegration        bool   `json:"useHttpxIntegration,omitempty"`
	UseCloudlistIntegration    bool   `json:"useCloudlistIntegration,omitempty"`
	UseVulnxIntegration        bool   `json:"useVulnxIntegration,omitempty"`
	UseNaabuIntegration        bool   `json:"useNaabuIntegration,omitempty"`
	UseDnsxIntegration         bool   `json:"useDnsxIntegration,omitempty"`
	UseShuffleDNSIntegration   bool   `json:"useShuffleDnsIntegration,omitempty"`
	UseCertTransparency        bool   `json:"useCertificateTransparencyIntegration,omitempty"`
	UseAmassIntegration        bool   `json:"useAmassIntegration,omitempty"`
	UseKatanaIntegration       bool   `json:"useKatanaIntegration,omitempty"`
	UseTlsxIntegration         bool   `json:"useTlsxIntegration,omitempty"`
	UseCdncheckIntegration     bool   `json:"useCdncheckIntegration,omitempty"`
	UseAsnmapIntegration       bool   `json:"useAsnmapIntegration,omitempty"`
	UseWPScanIntegration       bool   `json:"useWpScanIntegration,omitempty"`
	UseNiktoIntegration        bool   `json:"useNiktoIntegration,omitempty"`
	UseSQLMapIntegration       bool   `json:"useSqlMapIntegration,omitempty"`
	UseFFUFIntegration         bool   `json:"useFfufIntegration,omitempty"`
	UseGobusterIntegration     bool   `json:"useGobusterIntegration,omitempty"`
	UseKiterunnerIntegration   bool   `json:"useKiterunnerIntegration,omitempty"`
	UseGauIntegration          bool   `json:"useGauIntegration,omitempty"`
	UseArjunIntegration        bool   `json:"useArjunIntegration,omitempty"`
	UseCommixIntegration       bool   `json:"useCommixIntegration,omitempty"`
	UseLinkFinderIntegration   bool   `json:"useLinkFinderIntegration,omitempty"`
	UseRetireJSIntegration     bool   `json:"useRetireJsIntegration,omitempty"`
	UseTruffleHogIntegration   bool   `json:"useTruffleHogIntegration,omitempty"`
	UseUncoverIntegration      bool   `json:"useUncoverIntegration,omitempty"`
	UseUISimulationIntegration bool   `json:"useUiSimulationIntegration,omitempty"`
	RescanIntervalMinutes      int    `json:"rescanIntervalMinutes,omitempty"`
	Priority                   int    `json:"priority,omitempty"`
	MaxRetries                 int    `json:"maxRetries,omitempty"`
	BackoffMillis              int    `json:"backoffMillis,omitempty"`
	RequestDelayMillis         int    `json:"requestDelayMillis,omitempty"`
	MaxPerTargetConcurrency    int    `json:"maxPerTargetConcurrency,omitempty"`
	TargetRateLimitPerMinute   int    `json:"targetRateLimitPerMinute,omitempty"`
	GlobalScanBudget           int    `json:"globalScanBudget,omitempty"`
	AutomationMode             string `json:"automationMode,omitempty"`
	// CampaignDispatchStrategy controls how due automation campaigns are
	// prioritized once they are ready to run. "due_time" keeps FIFO-by-due
	// ordering; "oldest_last_run" prioritizes campaigns that have gone the
	// longest without a successful run.
	CampaignDispatchStrategy string   `json:"campaignDispatchStrategy,omitempty"`
	MinExpectedROIUSD        float64  `json:"minExpectedRoiUsd,omitempty"`
	DeepScanOnHighSignal     bool     `json:"deepScanOnHighSignal,omitempty"`
	CrawlMaxPages            int      `json:"crawlMaxPages,omitempty"`
	SeedRuntimeEndpoints     []string `json:"seedRuntimeEndpoints,omitempty"`
	// ML agent per-scan toggles
	UseMLTriageAgent       bool `json:"useMLTriageAgent,omitempty"`
	UseAttackPathAgent     bool `json:"useAttackPathAgent,omitempty"`
	UseFalsePositiveReview bool `json:"useFalsePositiveReview,omitempty"`
	UseRemediationPlanner  bool `json:"useRemediationPlanner,omitempty"`
	// UseAIFPCorrection enables per-scan AI-guided false-positive detection
	// and probe auto-correction. When enabled, scanner.Run builds a per-scan
	// FPSignalStore that tracks fired/suppressed counts per (probe,
	// URL-pattern), applies a rule-based rate estimator, and—for borderline
	// cases—calls the configured AI provider to decide whether a candidate
	// finding is a false positive. Confirmed FP corrections are fed to the ML
	// calibration pipeline at scan end to improve future accuracy.
	UseAIFPCorrection bool `json:"useAIFpCorrection,omitempty"`
	// SupplementalResourceURLs allows operators to fetch additional explicit
	// HTTP(S) resources during a scan (for example, partner-hosted JS or docs)
	// while still enforcing scan scope and outbound SSRF protections.
	SupplementalResourceURLs []string `json:"supplementalResourceUrls,omitempty"`
	// PassiveOnly enables "responsible-disclosure mode": all active
	// vulnerability probes (XSS, SQLi, OAST SSRF, subdomain takeover,
	// IDOR role-diff, open-redirect, CORS, SSTI, GraphQL introspection)
	// are skipped. Passive observations (security headers, cookie flags,
	// TLS configuration, runtime endpoint discovery, secrets-in-JS) still
	// run. Useful when assessing assets where written authorisation has
	// not yet been confirmed.
	PassiveOnly bool `json:"passiveOnly,omitempty"`
	// WAFBypass enables polymorphic payload variants in the active XSS,
	// SQLi and SSTI probes. When a Web Application Firewall blocks the
	// canonical payload the probe will retry with a small set of mutated
	// equivalents (case randomisation, whitespace alternatives, alternate
	// tags/event-handlers, double URL-encoding, comment-decorated
	// arithmetic etc.). Variants are still bounded by the per-probe
	// maxAttempts budget and gated by scope.IsURLInScope, so enabling
	// this does not expand attack surface — only expressiveness.
	WAFBypass bool `json:"wafBypass,omitempty"`
	// AggressiveExploitation enables deeper exploit-validation paths by
	// prioritizing exploitation-focused agents (Metasploit/Burp follow-ups)
	// earlier in orchestration.
	AggressiveExploitation bool `json:"aggressiveExploitation,omitempty"`
	// Daily unattended automation limits (workspace-scoped).
	DailyScanLimit           int `json:"dailyScanLimit,omitempty"`
	DailyRuntimeLimitMinutes int `json:"dailyRuntimeLimitMinutes,omitempty"`
	DailyProbeLimit          int `json:"dailyProbeLimit,omitempty"`
	// Safety caps applied by automation mode.
	MaxExploitAttempts       int `json:"maxExploitAttempts,omitempty"`
	MaxAutomationConcurrency int `json:"maxAutomationConcurrency,omitempty"`
	MinRescanIntervalMinutes int `json:"minRescanIntervalMinutes,omitempty"`
	// Autonomy governance controls.
	AutonomyMaxNoNoveltyRounds       int      `json:"autonomyMaxNoNoveltyRounds,omitempty"`
	AutonomyMaxConsecutiveFailRounds int      `json:"autonomyMaxConsecutiveFailRounds,omitempty"`
	AutonomyForceRunAgents           []string `json:"autonomyForceRunAgents,omitempty"`
	AutonomySuppressAgents           []string `json:"autonomySuppressAgents,omitempty"`
	AutonomyPlannerLock              string   `json:"autonomyPlannerLock,omitempty"`
	AutonomyEmergencyStop            bool     `json:"autonomyEmergencyStop,omitempty"`
	AutonomyFallbackRerun            bool     `json:"autonomyFallbackRerun,omitempty"`
	AutonomyCanaryPercent            int      `json:"autonomyCanaryPercent,omitempty"`
	AutonomyMinMarginalScore         float64  `json:"autonomyMinMarginalScore,omitempty"`
	AutonomyExplorationBudgetPercent int      `json:"autonomyExplorationBudgetPercent,omitempty"`
	AutonomyMemoryRetentionDays      int      `json:"autonomyMemoryRetentionDays,omitempty"`
	AutonomyTenantTier               string   `json:"autonomyTenantTier,omitempty"`
	AutonomyMaxRoundCostUnits        int      `json:"autonomyMaxRoundCostUnits,omitempty"`
	AutonomyCostWeight               float64  `json:"autonomyCostWeight,omitempty"`
	// StrictReporting filters low-confidence findings out of generated
	// reports (and the JSON scan view) so noisy output can be measurably
	// reduced per workspace/program. MinReportConfidence is the floor
	// applied when strict reporting is enabled (0.0 = disabled, 1.0 = only
	// fully corroborated findings). When zero, a workspace default of
	// 0.75 is applied.
	StrictReporting     bool    `json:"strictReporting,omitempty"`
	MinReportConfidence float64 `json:"minReportConfidence,omitempty"`
	// EnableCVEPoCExecution allows the cve_reverse_engineer agent to fire its
	// AI-proposed proof-of-concept HTTP request against the live target in
	// order to validate exploitability. When false (the default), the agent
	// still produces a CVE root-cause write-up and a proposed (but unfired)
	// PoC request — no additional live requests are made beyond the scan's
	// existing probes.
	EnableCVEPoCExecution bool `json:"enableCvePocExecution,omitempty"`
	// AllowDestructiveChecks enables destructive or high-impact probes such as
	// SQLMap, commix, and live CVE PoC execution that may modify application
	// state. When false (the default), agents operate in safe mode and emit
	// replay-safe PoC scripts rather than firing live exploit payloads.
	// This field mirrors the ALLOW_DESTRUCTIVE_CHECKS environment variable and
	// is propagated from scanner.Config.AllowDestructive into agent inputs.
	AllowDestructiveChecks bool `json:"allowDestructiveChecks,omitempty"`
	// UseRecentCVEFeed enables external recent-CVE enrichment. When enabled, the
	// cve_reverse_engineer agent fetches recently published CVEs from NVD,
	// filters for web-app relevance, prioritizes entries matching detected stack
	// technologies, and emits informational findings for potentially relevant
	// newly published CVEs not already present in scan findings.
	UseRecentCVEFeed bool `json:"useRecentCveFeed,omitempty"`
	// UsePostScanValidation enables the post_scan_validator agent, which runs a
	// two-pass re-evaluation after the deterministic scan completes:
	//   Pass A (FP Re-Test): re-probes low-confidence findings to annotate them
	//   as confirmed or not-confirmed, adjusting their confidence score.
	//   Pass B (FN Gap Sweep): probes un-covered endpoints from the seed surface
	//   with a lightweight category sweep to surface missed vulnerabilities.
	// Defaults to false so existing scan behavior is unchanged.
	UsePostScanValidation bool `json:"usePostScanValidation,omitempty"`
	// UnsafeDynamicCommandFlags disables only per-tool command-flag allow-list
	// checks for cmdbuilder-executed dynamic commands. Core protections remain:
	// binary allow-list, blocked injection/path patterns, python sandboxing, and
	// target host scoping. Default is false and usage is audit-logged.
	UnsafeDynamicCommandFlags bool `json:"unsafeDynamicCommandFlags,omitempty"`
	// UseAIToolCalling opt-ins a scan to a bounded model-driven tool-calling
	// loop. The model may choose only from the backend's approved JSON tool
	// contract; command execution still flows through existing cmdbuilder,
	// HackTricks, and toolbuilder safety controls.
	UseAIToolCalling bool `json:"useAIToolCalling,omitempty"`
	// HumanPaced inserts a randomised 1–2 minute pause between consecutive
	// agent tool/action calls so the scan rhythm resembles a human pentester
	// pausing to review results before issuing the next command.
	HumanPaced bool `json:"humanPaced,omitempty"`
	// ImpactGoals tunes planning, verification, and reporting toward concrete
	// bug-bounty-relevant outcomes. When empty, the backend applies a
	// default impact-first goal set.
	ImpactGoals []ImpactGoal `json:"impactGoals,omitempty"`
	// PolicyPack is the active policy profile name (e.g. "safe", "autonomous",
	// "aggressive"). Propagated into the AI planner system prompt so it can
	// select an appropriate probe/exploitation strategy.
	PolicyPack string `json:"policyPack,omitempty"`
	// PolicyTuningProfile, when set, overrides the AI model and injects a
	// custom system-prompt augmentation for this scan. The applied profile is
	// recorded in the scan audit trail for full decision traceability.
	PolicyTuningProfile *PolicyTuningProfile `json:"policyTuningProfile,omitempty"`
	// ProgramProfilePack carries per-program payout signals and vertical
	// presets. When set, bounty scoring and impact-goal selection shift toward
	// the highest-paying vulnerability classes for that program context.
	ProgramProfilePack *ProgramProfilePack `json:"programProfilePack,omitempty"`
	// UseProxy optionally overrides the server-wide SCANNER_USE_PROXY setting
	// for this scan. When nil, the server-level setting applies. When
	// non-nil, the dereferenced value forces proxying on or off for this
	// scan only.
	UseProxy *bool `json:"useProxy,omitempty"`
	// ProxyURL optionally overrides SCANNER_PROXY_URL for this scan. Empty
	// inherits the server-level URL. Honoured only when proxying is on
	// (either via the server default or UseProxy=true).
	ProxyURL string `json:"proxyUrl,omitempty"`
	// OperatorHints are free-form notes or instructions provided by an
	// operator (e.g. via the Agent Console).  They are surfaced in AI planner
	// and hypothesis-agent prompts as extra context for guiding the scan.
	OperatorHints []string `json:"operatorHints,omitempty"`

	// UseLiveScan enables Burp Suite-style "Live Audit from Proxy" behaviour:
	// endpoints discovered during the headless crawl and UI simulation are
	// immediately queued for active scanning so probing and crawling run
	// concurrently rather than sequentially.
	UseLiveScan bool `json:"useLiveScan,omitempty"`
	// LiveScanConcurrency controls how many parallel active-probe goroutines
	// consume from the live-scan queue. Defaults to 3 when zero.
	LiveScanConcurrency int `json:"liveScanConcurrency,omitempty"`
	// LiveScanDepth selects the probe subset applied per queued endpoint.
	// "shallow" runs XSS reflection and open-redirect probes only.
	// "standard" (default) additionally runs error-based SQLi, SSTI
	// arithmetic, host-header injection, and TRACE/XST checks.
	LiveScanDepth string `json:"liveScanDepth,omitempty"`
}

// ScanScope contains per-scan program scope rules.
// Host patterns support exact values (example.com) and wildcards (*.example.com).
type ScanScope struct {
	IncludeHosts []string `json:"includeHosts,omitempty"`
	ExcludeHosts []string `json:"excludeHosts,omitempty"`
	ExcludePaths []string `json:"excludePaths,omitempty"`
	ProgramRules []string `json:"programRules,omitempty"`
}

type ScanJob struct {
	ID                   string                  `json:"id"`
	Target               string                  `json:"target"`
	WorkspaceID          string                  `json:"workspaceId,omitempty"`
	RequestedBy          string                  `json:"requestedBy,omitempty"`
	PolicyPack           string                  `json:"policyPack,omitempty"`
	Status               string                  `json:"status"`
	StartedAt            time.Time               `json:"startedAt"`
	CompletedAt          *time.Time              `json:"completedAt,omitempty"`
	Findings             []Finding               `json:"findings,omitempty"`
	AISummary            string                  `json:"aiSummary,omitempty"`
	ModelRecommendations *ModelRecommendations   `json:"modelRecommendations,omitempty"`
	Error                string                  `json:"error,omitempty"`
	AuthProfileSummary   *ScanAuthProfileSummary `json:"authProfileSummary,omitempty"`
	Options              ScanOptions             `json:"options,omitempty"`
	Scope                ScanScope               `json:"scope,omitempty"`
	Assets               []ScanAsset             `json:"assets,omitempty"`
	AssetLinks           []ScanAssetLink         `json:"assetLinks,omitempty"`
	AuditTrail           []ScanAuditEvent        `json:"auditTrail,omitempty"`
	AgentRuns            []AgentRunTelemetry     `json:"agentRuns,omitempty"`
	Dashboard            *DecisionDashboard      `json:"dashboard,omitempty"`
	AttackGraph          *AttackGraphData        `json:"attackGraph,omitempty"`
	NextActions          []string                `json:"nextActions,omitempty"`
	AutomatedReport      string                  `json:"automatedReport,omitempty"`
	ProgramName          string                  `json:"programName,omitempty"`
	ProgramPolicyVersion string                  `json:"programPolicyVersion,omitempty"`
	DisallowedTestTypes  []string                `json:"disallowedTestTypes,omitempty"`
	// CoverageMap is the structured attack-surface coverage map produced at
	// scan end. It lists every surface area explored (auth states, roles,
	// endpoints, JS-runtime paths) together with their likelihood×impact
	// score, probed flag, and source. Nil when the scan completed without
	// coverage-map generation.
	CoverageMap *CoverageMap `json:"coverageMap,omitempty"`
}

type APIKeyRole string

const (
	APIKeyRoleAdmin   APIKeyRole = "admin"
	APIKeyRoleTriager APIKeyRole = "triager"
	APIKeyRoleAnalyst APIKeyRole = "analyst"
	APIKeyRoleViewer  APIKeyRole = "viewer"
)

type APIKeyRecord struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspaceId"`
	Name        string     `json:"name"`
	Role        APIKeyRole `json:"role"`
	KeyPrefix   string     `json:"keyPrefix"`
	CreatedAt   time.Time  `json:"createdAt"`
	RotatedAt   *time.Time `json:"rotatedAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	Active      bool       `json:"active"`
}

type AttackGraphData struct {
	Source string            `json:"source,omitempty"`
	Status string            `json:"status,omitempty"`
	Nodes  []AttackGraphNode `json:"nodes,omitempty"`
	Edges  []AttackGraphEdge `json:"edges,omitempty"`
}

type AttackGraphNode struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Label    string `json:"label,omitempty"`
	Sublabel string `json:"sublabel,omitempty"`
	Severity string `json:"severity,omitempty"`
	TS       int64  `json:"ts,omitempty"`
}

type AttackGraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type ReportFeedback struct {
	ID          string    `json:"id"`
	ScanID      string    `json:"scanId"`
	FindingID   string    `json:"findingId"`
	Category    string    `json:"category,omitempty"`
	Title       string    `json:"title,omitempty"`
	ProgramName string    `json:"programName,omitempty"`
	Outcome     string    `json:"outcome"`
	Reason      string    `json:"reason,omitempty"`
	PayoutUSD   float64   `json:"payoutUsd,omitempty"`
	Notes       string    `json:"notes,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

type FindingVerification struct {
	ID         string    `json:"id"`
	ScanID     string    `json:"scanId"`
	FindingID  string    `json:"findingId"`
	Status     string    `json:"status"`
	Owner      string    `json:"owner,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	VerifiedBy string    `json:"verifiedBy,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
}

// ShadowDecision captures "what the ML triage model would have decided" at the
// moment an operator verifies a finding. It is used for shadow-mode evaluation
// so model decision quality can be measured without changing operator control.
type ShadowDecision struct {
	ID             string    `json:"id"`
	ScanID         string    `json:"scanId"`
	FindingID      string    `json:"findingId"`
	Category       string    `json:"category,omitempty"`
	Severity       Severity  `json:"severity,omitempty"`
	ModelDecision  string    `json:"modelDecision"`
	ModelScore     float64   `json:"modelScore"`
	ModelThreshold float64   `json:"modelThreshold"`
	OperatorStatus string    `json:"operatorStatus"`
	Aligned        bool      `json:"aligned"`
	CreatedAt      time.Time `json:"createdAt"`
}

// FindingLifecycleStates lists the canonical lifecycle state machine for
// findings. Transitions are validated by api.isAllowedFindingTransition.
//
//	new -> verified | rejected | suppressed
//	verified -> accepted | suppressed | remediated
//	rejected -> verified                        (re-open)
//	accepted -> remediated | suppressed
//	suppressed -> verified                       (re-open)
//	remediated -> verified                       (regression detected)
var FindingLifecycleStates = []string{"new", "verified", "rejected", "accepted", "suppressed", "remediated"}

type SuppressionRule struct {
	ID        string     `json:"id"`
	Target    string     `json:"target,omitempty"`
	FindingID string     `json:"findingId,omitempty"`
	Category  string     `json:"category,omitempty"`
	Title     string     `json:"title,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	CreatedBy string     `json:"createdBy,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

type PolicyGateResult struct {
	Status                     string    `json:"status"`
	Reason                     string    `json:"reason,omitempty"`
	BlockedFindings            []string  `json:"blockedFindings,omitempty"`
	UncorroboratedHighFindings []string  `json:"uncorroboratedHighFindings,omitempty"`
	HighCount                  int       `json:"highCount"`
	MediumCount                int       `json:"mediumCount"`
	GeneratedAt                time.Time `json:"generatedAt"`
}

type AutomationTicket struct {
	ID          string     `json:"id"`
	Target      string     `json:"target"`
	Fingerprint string     `json:"fingerprint"`
	Title       string     `json:"title"`
	Severity    Severity   `json:"severity"`
	Status      string     `json:"status"`
	Owner       string     `json:"owner,omitempty"`
	SLADueAt    *time.Time `json:"slaDueAt,omitempty"`
	FirstSeenAt time.Time  `json:"firstSeenAt"`
	LastSeenAt  time.Time  `json:"lastSeenAt"`
	ResolvedAt  *time.Time `json:"resolvedAt,omitempty"`
}

type AutomationEventRequest struct {
	Type        string          `json:"type"`
	Target      string          `json:"target"`
	ProgramName string          `json:"programName,omitempty"`
	AuthProfile ScanAuthProfile `json:"authProfile,omitempty"`
	Options     ScanOptions     `json:"options,omitempty"`
	Scope       ScanScope       `json:"scope,omitempty"`
	Assets      []string        `json:"assets,omitempty"`
}

type AutomationCampaign struct {
	ID                    string                  `json:"id"`
	Target                string                  `json:"target"`
	WorkspaceID           string                  `json:"workspaceId,omitempty"`
	RequestedBy           string                  `json:"requestedBy,omitempty"`
	PolicyPack            string                  `json:"policyPack,omitempty"`
	PolicyVersion         int                     `json:"policyVersion,omitempty"`
	AuthorizationApproval AuthorizationApproval   `json:"authorizationApproval,omitempty"`
	AuthorizationEvidence []AuthorizationEvidence `json:"authorizationEvidence,omitempty"`
	AuthorizationDigest   string                  `json:"authorizationDigest,omitempty"`
	Name                  string                  `json:"name,omitempty"`
	ProgramName           string                  `json:"programName,omitempty"`
	IntervalMin           int                     `json:"intervalMin"`
	ScheduleType          string                  `json:"scheduleType,omitempty"`
	ScheduleValue         string                  `json:"scheduleValue,omitempty"`
	RunWindow             string                  `json:"runWindow,omitempty"`
	BlackoutWindows       []string                `json:"blackoutWindows,omitempty"`
	NextRunAt             time.Time               `json:"nextRunAt"`
	LastRunAt             *time.Time              `json:"lastRunAt,omitempty"`
	RetryCount            int                     `json:"retryCount,omitempty"`
	MaxAttempts           int                     `json:"maxAttempts,omitempty"`
	NextRetryAt           *time.Time              `json:"nextRetryAt,omitempty"`
	LastError             string                  `json:"lastError,omitempty"`
	DeadLetter            bool                    `json:"deadLetter,omitempty"`
	QueueState            string                  `json:"queueState,omitempty"`
	LeaseUntil            *time.Time              `json:"leaseUntil,omitempty"`
	HeartbeatAt           *time.Time              `json:"heartbeatAt,omitempty"`
	RunIdempotency        string                  `json:"runIdempotencyKey,omitempty"`
	Active                bool                    `json:"active"`
	AuthProfile           ScanAuthProfile         `json:"authProfile,omitempty"`
	Options               ScanOptions             `json:"options,omitempty"`
	Scope                 ScanScope               `json:"scope,omitempty"`
	CreatedAt             time.Time               `json:"createdAt"`
	UpdatedAt             time.Time               `json:"updatedAt"`
}

type AutomationCampaignUpsertRequest struct {
	ID                    string                  `json:"id,omitempty"`
	Target                string                  `json:"target"`
	PolicyPack            string                  `json:"policyPack,omitempty"`
	AuthorizationApproval AuthorizationApproval   `json:"authorizationApproval,omitempty"`
	AuthorizationEvidence []AuthorizationEvidence `json:"authorizationEvidence,omitempty"`
	Name                  string                  `json:"name,omitempty"`
	ProgramName           string                  `json:"programName,omitempty"`
	IntervalMin           int                     `json:"intervalMin"`
	ScheduleType          string                  `json:"scheduleType,omitempty"`
	ScheduleValue         string                  `json:"scheduleValue,omitempty"`
	RunWindow             string                  `json:"runWindow,omitempty"`
	BlackoutWindows       []string                `json:"blackoutWindows,omitempty"`
	MaxAttempts           int                     `json:"maxAttempts,omitempty"`
	Active                bool                    `json:"active"`
	AuthProfile           ScanAuthProfile         `json:"authProfile,omitempty"`
	Options               ScanOptions             `json:"options,omitempty"`
	Scope                 ScanScope               `json:"scope,omitempty"`
}

type AuthorizationApproval struct {
	ApprovedBy      string    `json:"approvedBy,omitempty"`
	ApproverRole    string    `json:"approverRole,omitempty"`
	ApprovalTicket  string    `json:"approvalTicket,omitempty"`
	Signature       string    `json:"signature,omitempty"`
	ApprovedAt      time.Time `json:"approvedAt,omitempty"`
	SignatureMethod string    `json:"signatureMethod,omitempty"`
	Notes           string    `json:"notes,omitempty"`
}

type AuthorizationEvidence struct {
	Type        string `json:"type,omitempty"`
	Label       string `json:"label,omitempty"`
	URI         string `json:"uri,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Description string `json:"description,omitempty"`
}

type AutomationPolicyPack struct {
	WorkspaceID              string                    `json:"workspaceId"`
	Name                     string                    `json:"name"`
	StrategyVersion          int                       `json:"strategyVersion"`
	CanaryPercent            int                       `json:"canaryPercent,omitempty"`
	AutomationMode           string                    `json:"automationMode,omitempty"`
	MinExpectedROIUSD        float64                   `json:"minExpectedRoiUsd,omitempty"`
	MaxAutomationConcurrency int                       `json:"maxAutomationConcurrency,omitempty"`
	MaxPerTargetConcurrency  int                       `json:"maxPerTargetConcurrency,omitempty"`
	MaxExploitAttempts       int                       `json:"maxExploitAttempts,omitempty"`
	DailyScanLimit           int                       `json:"dailyScanLimit,omitempty"`
	DailyRuntimeLimitMinutes int                       `json:"dailyRuntimeLimitMinutes,omitempty"`
	DailyProbeLimit          int                       `json:"dailyProbeLimit,omitempty"`
	EscalateOnNewHigh        bool                      `json:"escalateOnNewHigh,omitempty"`
	EscalateOnChangedHigh    bool                      `json:"escalateOnChangedHigh,omitempty"`
	GovernanceProfile        AutonomyGovernanceProfile `json:"governanceProfile,omitempty"`
	UpdatedBy                string                    `json:"updatedBy,omitempty"`
	UpdatedAt                time.Time                 `json:"updatedAt"`
}

type AutonomyGovernanceProfile struct {
	SuccessCriteria   map[string]AutonomySuccessCriteria  `json:"successCriteria,omitempty"`
	RiskMatrix        AutonomyRiskMatrix                  `json:"riskMatrix,omitempty"`
	FailureHandling   AutonomyFailureHandlingPolicy       `json:"failureHandling,omitempty"`
	MemoryPolicy      AutonomyMemoryPolicy                `json:"memoryPolicy,omitempty"`
	EvaluationGate    AutonomyEvaluationGate              `json:"evaluationGate,omitempty"`
	RolloutControl    AutonomyRolloutControl              `json:"rolloutControl,omitempty"`
	OperatorOverride  AutonomyOperatorOverridePolicy      `json:"operatorOverride,omitempty"`
	GovernanceCadence AutonomyGovernanceCadence           `json:"governanceCadence,omitempty"`
	TenantRiskBudgets map[string]AutonomyTenantRiskBudget `json:"tenantRiskBudgets,omitempty"`
	CostControls      AutonomyCostControls                `json:"costControls,omitempty"`
}

type AutonomySuccessCriteria struct {
	NovelFindingsRateMin        float64 `json:"novelFindingsRateMin,omitempty"`
	FalsePositiveRateMax        float64 `json:"falsePositiveRateMax,omitempty"`
	DuplicateSuppressionRateMin float64 `json:"duplicateSuppressionRateMin,omitempty"`
	FailureRecoveryRateMin      float64 `json:"failureRecoveryRateMin,omitempty"`
	ScanDurationCapMinutes      int     `json:"scanDurationCapMinutes,omitempty"`
}

type AutonomyRiskMatrix struct {
	AlwaysAllowedActions         []string `json:"alwaysAllowedActions,omitempty"`
	ConditionalActions           []string `json:"conditionalActions,omitempty"`
	HumanApprovalRequiredActions []string `json:"humanApprovalRequiredActions,omitempty"`
	HighRiskModules              []string `json:"highRiskModules,omitempty"`
	RetryLimit                   int      `json:"retryLimit,omitempty"`
	EscalationRule               string   `json:"escalationRule,omitempty"`
}

type AutonomyFailureHandlingPolicy struct {
	BackoffMillis                 int    `json:"backoffMillis,omitempty"`
	FallbackPlanner               string `json:"fallbackPlanner,omitempty"`
	SuppressionCooldownRounds     int    `json:"suppressionCooldownRounds,omitempty"`
	MaxNoNoveltyRounds            int    `json:"maxNoNoveltyRounds,omitempty"`
	MaxConsecutiveFailureRounds   int    `json:"maxConsecutiveFailureRounds,omitempty"`
	AutoRetryOnFailure            bool   `json:"autoRetryOnFailure,omitempty"`
	PauseForOperatorAfterFailures int    `json:"pauseForOperatorAfterFailures,omitempty"`
}

type AutonomyMemoryPolicy struct {
	RetentionDays int      `json:"retentionDays,omitempty"`
	Scope         string   `json:"scope,omitempty"`
	ResetTriggers []string `json:"resetTriggers,omitempty"`
}

type AutonomyEvaluationGate struct {
	RequireReplayBenchmark  bool    `json:"requireReplayBenchmark,omitempty"`
	MinKPIDeltaScore        float64 `json:"minKpiDeltaScore,omitempty"`
	PromoteToProdOnlyIfPass bool    `json:"promoteToProdOnlyIfPass,omitempty"`
}

type AutonomyRolloutControl struct {
	CanaryPercentByStage          map[string]int `json:"canaryPercentByStage,omitempty"`
	PromotionStages               []string       `json:"promotionStages,omitempty"`
	AutoRollbackOnErrorSpike      bool           `json:"autoRollbackOnErrorSpike,omitempty"`
	AutoRollbackOnSafetyViolation bool           `json:"autoRollbackOnSafetyViolation,omitempty"`
	AutoRollbackOnKPIRegression   bool           `json:"autoRollbackOnKpiRegression,omitempty"`
}

type AutonomyOperatorOverridePolicy struct {
	AllowForceRun       bool `json:"allowForceRun,omitempty"`
	AllowSuppress       bool `json:"allowSuppress,omitempty"`
	AllowPlannerLock    bool `json:"allowPlannerLock,omitempty"`
	AllowEmergencyStop  bool `json:"allowEmergencyStop,omitempty"`
	AllowFallbackRerun  bool `json:"allowFallbackRerun,omitempty"`
	RequireAuditLogging bool `json:"requireAuditLogging,omitempty"`
}

type AutonomyGovernanceCadence struct {
	WeeklyReviewEnabled     bool `json:"weeklyReviewEnabled,omitempty"`
	MonthlyRebalanceEnabled bool `json:"monthlyRebalanceEnabled,omitempty"`
}

type AutonomyTenantRiskBudget struct {
	MaxExploitAttempts       int `json:"maxExploitAttempts,omitempty"`
	MaxPerTargetConcurrency  int `json:"maxPerTargetConcurrency,omitempty"`
	MaxAutomationConcurrency int `json:"maxAutomationConcurrency,omitempty"`
	DailyScanLimit           int `json:"dailyScanLimit,omitempty"`
	DailyRuntimeLimitMinutes int `json:"dailyRuntimeLimitMinutes,omitempty"`
	DailyProbeLimit          int `json:"dailyProbeLimit,omitempty"`
}

type AutonomyCostControls struct {
	MaxRoundCostUnits int     `json:"maxRoundCostUnits,omitempty"`
	CostWeight        float64 `json:"costWeight,omitempty"`
}

type AutomationPolicyAuditEvent struct {
	ID              string    `json:"id"`
	WorkspaceID     string    `json:"workspaceId"`
	PolicyPack      string    `json:"policyPack"`
	StrategyVersion int       `json:"strategyVersion"`
	Action          string    `json:"action"`
	ChangedBy       string    `json:"changedBy"`
	ChangedAt       time.Time `json:"changedAt"`
	BeforeJSON      string    `json:"beforeJson,omitempty"`
	AfterJSON       string    `json:"afterJson,omitempty"`
}

type AutomationMetrics struct {
	GeneratedAt           time.Time          `json:"generatedAt"`
	WorkspaceID           string             `json:"workspaceId"`
	QueueLagSeconds       float64            `json:"queueLagSeconds"`
	MaxQueueLag           float64            `json:"maxQueueLagSeconds"`
	RetryRate             float64            `json:"retryRate"`
	DLQCount              int                `json:"dlqCount"`
	ToolFailureRate       float64            `json:"toolFailureRate"`
	ROIByStrategy         map[string]float64 `json:"roiByStrategy,omitempty"`
	StrategyRunCounts     map[string]int     `json:"strategyRunCounts,omitempty"`
	Alerts                []string           `json:"alerts,omitempty"`
	CanaryPercentByPolicy map[string]int     `json:"canaryPercentByPolicy,omitempty"`
	RollbackEventsRecent  int                `json:"rollbackEventsRecent,omitempty"`
	// FalsePositiveRate is the fraction of operator-verified findings that
	// were marked "rejected" (or "suppressed") versus the total number of
	// verified findings across recent jobs in the workspace. It is the
	// ground-truth measurement used to track strict-mode false-positive
	// reduction.
	FalsePositiveRate           float64            `json:"falsePositiveRate"`
	FalsePositiveRateByCategory map[string]float64 `json:"falsePositiveRateByCategory,omitempty"`
	VerifiedFindingsByCategory  map[string]int     `json:"verifiedFindingsByCategory,omitempty"`
	ShadowAlignmentRate         float64            `json:"shadowAlignmentRate,omitempty"`
	ShadowAlignmentByCategory   map[string]float64 `json:"shadowAlignmentByCategory,omitempty"`
	ShadowSamples               int                `json:"shadowSamples,omitempty"`
	VerifiedFindingsSampled     int                `json:"verifiedFindingsSampled,omitempty"`
	StrictReportingSuppressed   int                `json:"strictReportingSuppressed,omitempty"`
	StrictReportingScansSampled int                `json:"strictReportingScansSampled,omitempty"`
	StrictReportingSuppressRate float64            `json:"strictReportingSuppressRate,omitempty"`
	Extra                       map[string]float64 `json:"extra,omitempty"`
}

type ProgramROIOverride struct {
	WorkspaceID       string    `json:"workspaceId"`
	ProgramName       string    `json:"programName"`
	MinExpectedROIUSD float64   `json:"minExpectedRoiUsd"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

type WorkspaceDailyUsage struct {
	WorkspaceID    string    `json:"workspaceId"`
	Day            time.Time `json:"day"`
	ScanCount      int       `json:"scanCount"`
	RuntimeMinutes int       `json:"runtimeMinutes"`
	ProbeVolume    int       `json:"probeVolume"`
}

type ExecutiveReport struct {
	GeneratedAt                 time.Time          `json:"generatedAt"`
	TotalCompletedScans         int                `json:"totalCompletedScans"`
	NewFindings                 int                `json:"newFindings"`
	ChangedFindings             int                `json:"changedFindings"`
	ResolvedFindings            int                `json:"resolvedFindings"`
	HighOrMediumFindings        int                `json:"highOrMediumFindings"`
	AcceptedFeedback            int                `json:"acceptedFeedback"`
	RejectedFeedback            int                `json:"rejectedFeedback"`
	DuplicateFeedback           int                `json:"duplicateFeedback"`
	FalsePositiveRate           float64            `json:"falsePositiveRate"`
	MeanTimeToResolveHours      float64            `json:"meanTimeToResolveHours"`
	AverageExpectedROIUSD       float64            `json:"averageExpectedRoiUsd"`
	HighROICompletedScans       int                `json:"highRoiCompletedScans"`
	AcceptedPayoutPerScanUSD    float64            `json:"acceptedPayoutPerScanUsd"`
	OpenAutomationTickets       int                `json:"openAutomationTickets"`
	RecentlyResolvedTicketCount int                `json:"recentlyResolvedTicketCount"`
	AgentAcceptedRate           map[string]float64 `json:"agentAcceptedRate,omitempty"`
	AgentPayoutPerScanHour      map[string]float64 `json:"agentPayoutPerScanHour,omitempty"`
	AgentFalsePositiveRate      map[string]float64 `json:"agentFalsePositiveRate,omitempty"`
	ROISparkline                []float64          `json:"roiSparkline,omitempty"`
}

// SurfaceSnapshot is a lightweight fingerprint of a target's public attack
// surface captured at a point in time. It is persisted in PersistentScanState
// and compared against the current scan's surface to detect drift: newly
// added endpoints, changed JS bundles, and updated API schema documents are
// all high-value re-test targets because they are most likely to contain
// unreported vulnerabilities.
type SurfaceSnapshot struct {
	TakenAt        time.Time         `json:"takenAt"`
	EndpointCount  int               `json:"endpointCount"`
	RobotsTxtHash  string            `json:"robotsTxtHash,omitempty"`
	SitemapHash    string            `json:"sitemapHash,omitempty"`
	OpenAPIHash    string            `json:"openApiHash,omitempty"`
	JSBundleHashes map[string]string `json:"jsBundleHashes,omitempty"` // url → sha256
}

// DOMPageSnapshot captures the DOM state of a page at a specific moment in
// time. It is used by the browser validation pipeline to detect state changes
// before and after a suspected finding is replayed: changes in outerHTML,
// visible text, or JS bundle hashes indicate that the payload triggered a real
// server-side response rather than being silently ignored.
type DOMPageSnapshot struct {
	// URL is the page URL at the time of the snapshot.
	URL string `json:"url"`
	// Title is document.title at snapshot time.
	Title string `json:"title"`
	// OuterHTMLHash is the SHA-256 hex digest of
	// document.documentElement.outerHTML. Differs between snapshots when any
	// part of the rendered DOM changed.
	OuterHTMLHash string `json:"outerHtmlHash,omitempty"`
	// VisibleTextHash is the SHA-256 hex digest of document.body.innerText.
	// Differs only when the human-visible text content changed, filtering out
	// invisible attribute / script changes.
	VisibleTextHash string `json:"visibleTextHash,omitempty"`
	// FormCount is the number of <form> elements present in the DOM.
	FormCount int `json:"formCount"`
	// InputCount is the number of <input> elements present in the DOM.
	InputCount int `json:"inputCount"`
	// JSBundleHashes maps each <script src="…"> URL found in the DOM to the
	// SHA-256 hex digest of the script's text content. A hash change signals
	// that the server delivered different JavaScript code — a strong indicator
	// that a state-changing probe actually mutated server-side behaviour.
	JSBundleHashes map[string]string `json:"jsBundleHashes,omitempty"`
	// ScreenshotB64 is a base64-encoded PNG screenshot of the page at this
	// snapshot. Embedded directly for human validation in the UI.
	ScreenshotB64 string `json:"screenshotB64,omitempty"`
}

// StateChangeDelta is the computed difference between a "before" and "after"
// DOMPageSnapshot produced by the browser validation pipeline.
type StateChangeDelta struct {
	// HTMLChanged is true when the outerHTML hashes differ between snapshots.
	HTMLChanged bool `json:"htmlChanged"`
	// TextChanged is true when the visible-text hashes differ.
	TextChanged bool `json:"textChanged"`
	// JSBundleChanged is true when at least one JS bundle hash changed or a
	// new bundle appeared. This is the strongest signal: the server delivered
	// different code after the probe was applied.
	JSBundleChanged bool `json:"jsBundleChanged"`
	// NewJSBundles lists bundle URLs present in the "after" snapshot but
	// absent in the "before" snapshot.
	NewJSBundles []string `json:"newJsBundles,omitempty"`
	// FormCountDelta is (after.FormCount - before.FormCount). A non-zero
	// value means forms appeared or disappeared after the probe.
	FormCountDelta int `json:"formCountDelta"`
	// IsStaticResponse is true when none of the HTML, text, or JS bundle
	// hashes changed — the page looks identical before and after the probe.
	// Probes should treat this as a signal that the payload had no effect.
	IsStaticResponse bool `json:"isStaticResponse"`
}

// BrowserValidationResult is the output of ValidateFindingWithBrowser. It
// carries before/after DOM snapshots and the derived state-change delta so
// callers can attach screenshots as ProofArtifacts and automatically promote
// evidence signals.
type BrowserValidationResult struct {
	Before DOMPageSnapshot
	After  DOMPageSnapshot
	Delta  StateChangeDelta
}

type PersistentScanState struct {
	Target                string           `json:"target"`
	LastUpdatedAt         time.Time        `json:"lastUpdatedAt"`
	SessionInstability    int              `json:"sessionInstability"`
	KnownRuntimeEndpoints []string         `json:"knownRuntimeEndpoints,omitempty"`
	AutonomyMemory        AutonomyMemory   `json:"autonomyMemory,omitempty"`
	SurfaceSnapshot       *SurfaceSnapshot `json:"surfaceSnapshot,omitempty"`
}

type AutonomyMemory struct {
	PreferredAgents    []string                     `json:"preferredAgents,omitempty"`
	SuppressedAgents   []string                     `json:"suppressedAgents,omitempty"`
	LastAgentSequence  []string                     `json:"lastAgentSequence,omitempty"`
	AgentStats         map[string]AutonomyAgentStat `json:"agentStats,omitempty"`
	LastRunAt          time.Time                    `json:"lastRunAt,omitempty"`
	RetentionAppliedAt time.Time                    `json:"retentionAppliedAt,omitempty"`
	// AgentPayoutWeights accumulates a payout-weighted score per agent name,
	// derived from ReportFeedback.PayoutUSD attributed to agent-sourced findings.
	// Higher values steer contextPreferredAgents toward agents with a track
	// record of producing high-bounty findings on this target/program.
	AgentPayoutWeights map[string]float64 `json:"agentPayoutWeights,omitempty"`
	// TargetROISignals carries per-target adaptive strategy signals derived
	// from historical scan results (drift rate, high-payout categories, etc.).
	TargetROISignals map[string]TargetROIProfile `json:"targetRoiSignals,omitempty"`
}

// TargetROIProfile carries lightweight ROI signals for a specific target URL,
// used to steer adaptive agent scheduling toward high-value areas.
type TargetROIProfile struct {
	// LastNovelFindingAt is the timestamp of the most recent scan that
	// produced at least one finding not seen in a prior scan. Stale targets
	// (long since last novel finding) are assigned a lighter agent profile.
	LastNovelFindingAt time.Time `json:"lastNovelFindingAt,omitempty"`
	// HighPayoutCategories lists finding categories that have historically
	// produced paid bug-bounty payouts on this target (e.g. "access_control",
	// "injection"). Used to promote agents that cover those categories.
	HighPayoutCategories []string `json:"highPayoutCategories,omitempty"`
	// DriftScore is the average number of novel findings per scan on this
	// target, computed from historical runs. Higher values indicate an active
	// attack surface worth deep scanning.
	DriftScore float64 `json:"driftScore,omitempty"`
}

// ProgramProfilePack bundles payout-tuning data for a specific bug-bounty
// program or industry vertical. When set on ScanOptions it shifts impact-goal
// selection and bounty scoring toward the vulnerability classes that
// historically pay well in that context.
type ProgramProfilePack struct {
	// Name is a human-readable identifier, e.g. "fintech", "healthcare",
	// "saas", "api-first", or a program handle like "acme-corp-vdp".
	Name string `json:"name,omitempty"`
	// Vertical is a broad industry tag used to pre-select ImpactGoals when
	// ImpactGoals is empty. Recognised values: "fintech", "healthcare",
	// "saas", "api-first".
	Vertical string `json:"vertical,omitempty"`
	// ImpactGoals overrides the default goal set for this program, allowing
	// per-program prioritisation (e.g. a payments program always targets
	// payment_abuse and account_takeover first).
	ImpactGoals []ImpactGoal `json:"impactGoals,omitempty"`
	// CategoryPayoutMultipliers maps lower-cased finding category strings
	// (e.g. "access_control", "injection") to a scalar multiplier (1.0 =
	// baseline) applied on top of the base bounty score.  Values > 1 boost
	// findings in high-paying categories; values < 1 de-prioritise noisy
	// low-paying ones.
	CategoryPayoutMultipliers map[string]float64 `json:"categoryPayoutMultipliers,omitempty"`
	// EstimatedPayoutUSD maps lower-cased finding categories to the
	// program's historical average payout for that class. Used to surface a
	// dollar-amount estimate in submission bundles and ranking rationale.
	EstimatedPayoutUSD map[string]float64 `json:"estimatedPayoutUSD,omitempty"`
}

type AutonomyAgentStat struct {
	Runs                   int     `json:"runs,omitempty"`
	Errors                 int     `json:"errors,omitempty"`
	Timeouts               int     `json:"timeouts,omitempty"`
	Findings               int     `json:"findings,omitempty"`
	HighConfidenceFindings int     `json:"highConfidenceFindings,omitempty"`
	YieldPerMinute         float64 `json:"yieldPerMinute,omitempty"`
	DecisionQualitySum     float64 `json:"decisionQualitySum,omitempty"`
	DecisionQualitySamples int     `json:"decisionQualitySamples,omitempty"`
	OperatorApprovals      int     `json:"operatorApprovals,omitempty"`
	OperatorRejections     int     `json:"operatorRejections,omitempty"`
}

type ModelRecommendations struct {
	ToolSelection       []ToolRecommendation        `json:"toolSelection,omitempty"`
	PrioritizedFindings []PrioritizedFinding        `json:"prioritizedFindings,omitempty"`
	Copilot             EngagementCopilotSuggestion `json:"copilot"`
	ModelMode           string                      `json:"modelMode,omitempty"`
	SecurityKnowledge   *SecurityKnowledgeContext   `json:"securityKnowledge,omitempty"`
}

type SecurityKnowledgeContext struct {
	Query            string               `json:"query,omitempty"`
	Stage            string               `json:"stage,omitempty"`
	CurationMode     string               `json:"curationMode,omitempty"`
	LicenseNotice    string               `json:"licenseNotice,omitempty"`
	SuggestedActions []string             `json:"suggestedActions,omitempty"`
	References       []KnowledgeReference `json:"references,omitempty"`
}

type KnowledgeReference struct {
	ID                 string  `json:"id,omitempty"`
	Title              string  `json:"title,omitempty"`
	URL                string  `json:"url,omitempty"`
	SourceType         string  `json:"sourceType,omitempty"`
	License            string  `json:"license,omitempty"`
	Topic              string  `json:"topic,omitempty"`
	VulnerabilityClass string  `json:"vulnerabilityClass,omitempty"`
	Technique          string  `json:"technique,omitempty"`
	Passage            string  `json:"passage,omitempty"`
	Content            string  `json:"content,omitempty"`
	Score              float64 `json:"score,omitempty"`
}

type ToolRecommendation struct {
	Tool       string  `json:"tool"`
	Score      float64 `json:"score"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
}

// PrioritizedFinding represents a single finding promoted to the
// recommendation surface. Reason is a human-readable explanation suitable for
// UI display; Rationale is a stable, machine-readable breakdown of the
// individual scoring components that produced Score so consumers (UI, reports,
// downstream tooling) can render explainability without parsing free text.
type PrioritizedFinding struct {
	FindingID string             `json:"findingId"`
	Title     string             `json:"title"`
	Severity  Severity           `json:"severity"`
	Score     float64            `json:"score"`
	Reason    string             `json:"reason"`
	Rationale map[string]float64 `json:"rationale,omitempty"`
}

type EngagementCopilotSuggestion struct {
	Summary          string   `json:"summary"`
	SuggestedActions []string `json:"suggestedActions,omitempty"`
	Confidence       float64  `json:"confidence"`
}

type ScanAsset struct {
	AssetType    string    `json:"assetType"`
	AssetKey     string    `json:"assetKey"`
	AssetValue   string    `json:"assetValue,omitempty"`
	DiscoveredAt time.Time `json:"discoveredAt"`
}

type ScanAssetLink struct {
	FromType string `json:"fromType"`
	FromKey  string `json:"fromKey"`
	ToType   string `json:"toType"`
	ToKey    string `json:"toKey"`
	Relation string `json:"relation"`
}

type ScanAuditEvent struct {
	Stage     string            `json:"stage"`
	Message   string            `json:"message"`
	Timestamp time.Time         `json:"timestamp"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	// AgentDecisionTrace captures the decision context that produced this audit
	// event so autonomous actions remain explainable after scan completion.
	AgentDecisionTrace *AgentDecisionTrace `json:"agentDecisionTrace,omitempty"`
}

type AgentRunTelemetry struct {
	AgentName        string            `json:"agentName"`
	Status           string            `json:"status"`
	StartedAt        time.Time         `json:"startedAt"`
	CompletedAt      time.Time         `json:"completedAt"`
	DurationMs       int64             `json:"durationMs"`
	TargetsAttempted int               `json:"targetsAttempted,omitempty"`
	TargetsSkipped   int               `json:"targetsSkipped,omitempty"`
	SkippedReasons   []string          `json:"skippedReasons,omitempty"`
	Error            string            `json:"error,omitempty"`
	TimedOut         bool              `json:"timedOut,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
	// AgentDecisionTrace captures policy/scope/ROI/trigger context for this
	// agent run record.
	AgentDecisionTrace *AgentDecisionTrace `json:"agentDecisionTrace,omitempty"`
}

// AgentDecisionTrace provides a machine-readable "why this action ran" record
// for Wave 3 decision transparency and auditability.
type AgentDecisionTrace struct {
	PolicyProfile    string    `json:"policyProfile,omitempty"`
	ScopeCheck       string    `json:"scopeCheck,omitempty"`
	ScopeReason      string    `json:"scopeReason,omitempty"`
	ROIScore         float64   `json:"roiScore,omitempty"`
	TriggeringSignal string    `json:"triggeringSignal,omitempty"`
	Timestamp        time.Time `json:"timestamp"`
}

type DecisionDashboard struct {
	CoverageCompletenessScore int      `json:"coverageCompletenessScore"`
	AuthenticatedCoverageRate float64  `json:"authenticatedCoverageRate"`
	NewFindings               int      `json:"newFindings"`
	ChangedFindings           int      `json:"changedFindings"`
	ResolvedFindings          int      `json:"resolvedFindings"`
	TopAttackPaths            []string `json:"topAttackPaths,omitempty"`
	UntestedReasons           []string `json:"untestedReasons,omitempty"`
	ActionableFindings        int      `json:"actionableFindings"`
	ExpectedROIUSD            float64  `json:"expectedRoiUsd,omitempty"`
	ExpectedROIBasis          string   `json:"expectedRoiBasis,omitempty"`
	MeetsROIGate              bool     `json:"meetsRoiGate,omitempty"`
	// MITREHeatmap is a deterministic count of findings per MITRE ATT&CK
	// technique ID, used by the dashboard UI to render a heatmap. Empty
	// when no findings carry MITRE annotations.
	MITREHeatmap map[string]int `json:"mitreHeatmap,omitempty"`
}

func SummarizeAuthProfile(profile ScanAuthProfile) *ScanAuthProfileSummary {
	if len(profile.Headers) == 0 &&
		len(profile.Cookies) == 0 &&
		profile.UserAgent == "" &&
		profile.BasicAuthUsername == "" &&
		profile.BasicAuthPassword == "" &&
		profile.LoginURL == "" &&
		profile.Username == "" &&
		profile.Password == "" {
		return nil
	}

	summary := &ScanAuthProfileSummary{
		HeaderKeys:      make([]string, 0, len(profile.Headers)),
		CookieNames:     make([]string, 0, len(profile.Cookies)),
		HasBasicAuth:    profile.BasicAuthUsername != "" || profile.BasicAuthPassword != "",
		HasStandardAuth: profile.Username != "" || profile.Password != "",
		UserAgent:       profile.UserAgent,
		LoginURL:        profile.LoginURL,
	}

	for key := range profile.Headers {
		summary.HeaderKeys = append(summary.HeaderKeys, key)
	}
	for name := range profile.Cookies {
		summary.CookieNames = append(summary.CookieNames, name)
	}

	return summary
}

// ProxyRequest represents a single HTTP request/response pair captured by the
// intercepting proxy. Request and response headers are stored as flat maps.
type ProxyRequest struct {
	ID              string            `json:"id"`
	CapturedAt      time.Time         `json:"capturedAt"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	RequestHeaders  map[string]string `json:"requestHeaders"`
	RequestBody     string            `json:"requestBody"`
	ResponseStatus  int               `json:"responseStatus"`
	ResponseHeaders map[string]string `json:"responseHeaders"`
	ResponseBody    string            `json:"responseBody"`
	Notes           string            `json:"notes,omitempty"`
}

// ProxyReplayRequest is the payload for the POST /api/proxy/replay endpoint.
// OverrideHeaders replaces/adds headers on top of the original request headers.
// OverrideBody, when non-empty, replaces the original request body entirely.
type ProxyReplayRequest struct {
	RequestID       string            `json:"requestId"`
	OverrideHeaders map[string]string `json:"overrideHeaders,omitempty"`
	OverrideBody    string            `json:"overrideBody,omitempty"`
	Scope           *ScanScope        `json:"scope,omitempty"`
}

// ScanAnnotation is an operator-provided observation injected into an active
// or recently completed scan. The hypothesis agent picks up annotations on its
// next cycle to sharpen its probe list based on human insight.
// Example: "I noticed the API uses sequential integer user IDs starting at 1000."
type ScanAnnotation struct {
	ID          string    `json:"id"`
	ScanID      string    `json:"scanId"`
	WorkspaceID string    `json:"workspaceId,omitempty"`
	Author      string    `json:"author,omitempty"`
	Text        string    `json:"text"`
	CreatedAt   time.Time `json:"createdAt"`
}

// ---------------------------------------------------------------------------
// Phase C — Coverage Map
// ---------------------------------------------------------------------------

// CoverageAreaType classifies the kind of attack-surface element recorded in a
// CoverageMapArea. Operators and agents use this to reason about which axes
// of coverage are missing.
type CoverageAreaType string

const (
	// CoverageAreaAuthState represents a distinct authentication state (e.g.
	// "unauthenticated", "user-role", "admin-role") explored during the scan.
	CoverageAreaAuthState CoverageAreaType = "auth_state"
	// CoverageAreaRole represents a distinct user role whose access paths were
	// probed for IDOR/privilege-escalation vulnerabilities.
	CoverageAreaRole CoverageAreaType = "role"
	// CoverageAreaEndpoint represents a single URL+method combination found in
	// the crawl or surface inventory.
	CoverageAreaEndpoint CoverageAreaType = "endpoint"
	// CoverageAreaJSRuntime represents an API endpoint discovered through
	// runtime XHR interception of the SPA.
	CoverageAreaJSRuntime CoverageAreaType = "js_runtime"
)

// CoverageMapArea is a single element of the attack surface together with its
// likelihood×impact score and probe status.
type CoverageMapArea struct {
	// Type classifies this surface element.
	Type CoverageAreaType `json:"type"`
	// Key is a normalised, deduplicated identifier for this area (e.g.
	// "GET /api/users", "admin-role", "unauthenticated").
	Key string `json:"key"`
	// Source is the discovery source (crawl, js_bundle, runtime_xhr, etc.).
	Source string `json:"source,omitempty"`
	// LikelihoodScore is the estimated probability that this area contains an
	// exploitable vulnerability (0.0–1.0). Higher values = scan priority.
	LikelihoodScore float64 `json:"likelihoodScore"`
	// ImpactScore is the estimated business impact if a vulnerability is
	// found here (0.0–1.0). Derived from HTTP method sensitivity, auth
	// requirement, and data tags.
	ImpactScore float64 `json:"impactScore"`
	// ROIScore is LikelihoodScore × ImpactScore. Used to rank uncovered
	// areas for adaptive probe budget allocation.
	ROIScore float64 `json:"roiScore"`
	// Probed is true when at least one active probe issued a request to this
	// surface area during the scan.
	Probed bool `json:"probed"`
	// FindingCount is the number of findings associated with this surface
	// area. Non-zero values confirm exploitation relevance.
	FindingCount int `json:"findingCount,omitempty"`
}

// CoverageMap is the structured attack-surface coverage artifact produced at
// scan end. It lists every surface area the scanner is aware of (auth states,
// roles, HTTP endpoints, JS-runtime paths) with their likelihood×impact scores
// and probed flags, so operators and agents can see at a glance which areas
// received no attention and schedule follow-up scans accordingly.
type CoverageMap struct {
	// GeneratedAt is the RFC3339 timestamp at which the map was built.
	GeneratedAt time.Time `json:"generatedAt"`
	// Target is the primary scan target URL.
	Target string `json:"target,omitempty"`
	// Areas contains one entry per distinct surface element.
	Areas []CoverageMapArea `json:"areas,omitempty"`
	// TotalAreas is len(Areas) — provided as a pre-computed field so
	// dashboard queries avoid re-counting.
	TotalAreas int `json:"totalAreas"`
	// ProbedAreas is the count of areas where Probed=true.
	ProbedAreas int `json:"probedAreas"`
	// CoverageRatio is ProbedAreas/TotalAreas (0.0–1.0). Zero when TotalAreas
	// is zero.
	CoverageRatio float64 `json:"coverageRatio"`
	// HighROIUncovered lists the keys of the top uncovered areas sorted by
	// ROIScore descending. Used by the adaptive probe agent and the dashboard
	// heatmap.
	HighROIUncovered []string `json:"highRoiUncovered,omitempty"`
	// DeltaNewAreas lists area keys that appear in this scan but were absent
	// from the previous scan's coverage map (new attack surface).
	DeltaNewAreas []string `json:"deltaNewAreas,omitempty"`
	// DeltaMissingAreas lists area keys that were present in the previous
	// scan but are absent now (removed or de-scoped surface).
	DeltaMissingAreas []string `json:"deltaMissingAreas,omitempty"`
}

// ---------------------------------------------------------------------------
// Wave 2 — Policy-Aware Runtime Tuning Profiles
// ---------------------------------------------------------------------------

// PolicyTuningProfile allows workspace admins to override the AI model
// selection and system-prompt augmentation on a per-policy-pack basis. When a
// scan's PolicyPack matches a registered profile the planner will prefer the
// named model and prepend the extra system-prompt text, and the decision is
// recorded in the audit trail.
type PolicyTuningProfile struct {
	// PolicyPack is the policy profile name this tuning applies to (e.g.
	// "safe", "autonomous", "aggressive", or a custom name).
	PolicyPack string `json:"policyPack"`
	// PreferredModel is the AI model identifier to prefer when this profile
	// is active (e.g. "gpt-4o", "claude-3-5-sonnet"). Empty means no
	// override — the workspace default is used.
	PreferredModel string `json:"preferredModel,omitempty"`
	// SystemPromptAugmentation is additional text appended after the base
	// planner system prompt when this profile is active. Useful for adding
	// domain-specific scanning guidance per policy.
	SystemPromptAugmentation string `json:"systemPromptAugmentation,omitempty"`
	// MaxRoundsOverride, when > 0, caps the orchestrator's planning rounds
	// for this policy (overrides ScanOptions.AutonomyMaxNoNoveltyRounds).
	MaxRoundsOverride int `json:"maxRoundsOverride,omitempty"`
	// CreatedBy identifies the operator who registered the profile.
	CreatedBy string `json:"createdBy,omitempty"`
	// UpdatedAt is the last modification timestamp.
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
}

// PolicyTuningAuditEntry is recorded in the scan audit trail whenever a
// PolicyTuningProfile is applied so decisions are fully traceable.
type PolicyTuningAuditEntry struct {
	// PolicyPack is the active pack name.
	PolicyPack string `json:"policyPack"`
	// AppliedModel is the model that was selected (may differ from the
	// PreferredModel when it was unavailable).
	AppliedModel string `json:"appliedModel,omitempty"`
	// SystemPromptAugmented is true when a custom prompt fragment was
	// injected.
	SystemPromptAugmented bool `json:"systemPromptAugmented"`
	// MaxRoundsOverride is the value applied (0 = not overridden).
	MaxRoundsOverride int `json:"maxRoundsOverride,omitempty"`
	// AppliedAt is when the profile was applied.
	AppliedAt time.Time `json:"appliedAt"`
}

// ---------------------------------------------------------------------------
// Phase D — Submission Readiness
// ---------------------------------------------------------------------------

// SubmissionReadinessResult is the output of SubmissionReadinessScore. It
// carries the 0–100 readiness score and the list of missing-field descriptions
// that prevented a perfect score.
type SubmissionReadinessResult struct {
	// Score is the submission-readiness score in [0, 100]. A score of 90+
	// enables the one-click submit button in the export wizard.
	Score int `json:"score"`
	// MissingFields lists human-readable descriptions of fields or evidence
	// items that are absent but expected for a well-formed submission.
	MissingFields []string `json:"missingFields,omitempty"`
	// ReadyToSubmit is true when Score >= 90.
	ReadyToSubmit bool `json:"readyToSubmit"`
}
