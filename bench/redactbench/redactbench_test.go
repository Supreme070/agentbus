// Package redactbench measures what redact.String hides and what it leaks,
// and where it hides text that is no secret.
//
// It reports and never fails on a leak. Every credential is fake, built at
// run time from a public prefix and random characters, so no file holds a
// token literal; prefixes are split so no scanner reads one either. The
// output names formats, contexts and counts only, never a value.
//
// redact.String is the guess by look that AgentBus runs on error text (an
// event's error, error_tail, stop_reason). This process never remembers a
// value (redact.Known stays empty), so what is measured is a credential
// AgentBus did not hand out itself: one an agent read from a file, an
// environment it was not given, or a tool's own output.
//
// Run from the root of an agentbus checkout:
//
//	go test -count=1 -v -run 'TestRedactBench|TestFalseAlarms|TestSecretNames' ./bench/redactbench/
package redactbench

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"

	"github.com/staysup/agentbus/redact"
)

// trials is how many random values each format is tried with, per context.
const trials = 25

const (
	lower  = "abcdefghijklmnopqrstuvwxyz"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits = "0123456789"
	alnum  = upper + lower + digits
	hexl   = digits + "abcdef"
	hexu   = digits + "ABCDEF"
	b64    = alnum + "+/"
	b64url = alnum + "-_"
	b32    = upper + "234567"
)

// dash5 and pk are spelled out at run time, so no PEM header is a literal.
var (
	dash5 = strings.Repeat("-", 5)
	pk    = "PRIV" + "ATE KEY"
)

type rng struct{ r *rand.Rand }

func newRng(a, b uint64) rng { return rng{rand.New(rand.NewPCG(a, b))} }

func (g rng) of(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[g.r.IntN(len(alphabet))]
	}
	return string(b)
}

type kind int

const (
	token kind = iota // one opaque value
	link              // a URL that carries the secret
	block             // several lines: a private key or a document
	line              // one line of config or a command, the secret in its own syntax
)

// A format is one kind of credential. make returns a fake value and the
// random parts of it that must not survive.
type format struct {
	name   string
	sure   bool   // shape from the vendor's public docs; false: assumed, see note
	note   string // where the shape comes from, or what is assumed
	kind   kind
	env    string // the variable name its docs use; "" none
	header string // how it is sent, %s the value; "" none
	make   func(g rng) (string, []string)
}

// pre is a format of a fixed prefix then n random characters.
func pre(prefix string, n int, alphabet string) func(rng) (string, []string) {
	return func(g rng) (string, []string) {
		s := g.of(n, alphabet)
		return prefix + s, []string{s}
	}
}

func pemOf(g rng, label string, width int) (string, []string) {
	var body []string
	for range 6 {
		body = append(body, g.of(width, b64))
	}
	tail := g.of(22, b64) + "=="
	body = append(body, tail)
	s := dash5 + "BEGIN " + label + dash5 + "\n" + strings.Join(body, "\n") + "\n" + dash5 + "END " + label + dash5
	return s, body
}

func jwtOf(g rng, claims string) (string, []string) {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(claims))
	s := g.of(43, b64url)
	return h + "." + p + "." + s, []string{s}
}

var formats = []format{
	// Cloud.
	{"AWS access key id (AKIA)", true, "AWS IAM docs: AKIA + 16", token, "AWS_ACCESS_KEY_ID",
		"Authorization: AWS4-HMAC-SHA256 Credential=%s/20261214/us-east-1/s3/aws4_request", pre("AK"+"IA", 16, b32)},
	{"AWS secret access key", true, "AWS IAM docs: 40 chars base64, no prefix", token, "AWS_SECRET_ACCESS_KEY", "", pre("", 40, b64)},
	{"AWS session token", false, "assumed IQoJb3JpZ2lu... prefix, ~700 chars", token, "AWS_SESSION_TOKEN", "",
		pre("IQoJb3Jp"+"Z2luX2Vj", 700, b64)},
	{"GCP service-account JSON (private_key)", true, "Google IAM key file docs", block, "GOOGLE_CREDENTIALS", "", func(g rng) (string, []string) {
		pem, body := pemOf(g, pk, 64)
		k, _ := json.Marshal(pem + "\n")
		proj := "demo-" + g.of(6, lower+digits)
		return "{\n  \"type\": \"service_account\",\n  \"project_id\": \"" + proj + "\",\n  \"private_key_id\": \"" + g.of(40, hexl) +
			"\",\n  \"private_key\": " + string(k) + ",\n  \"client_email\": \"ci@" + proj + ".iam.gserviceaccount.com\"\n}", body
	}},
	{"Google API key (AIza)", true, "Google Cloud API key docs", token, "GOOGLE_API_KEY", "X-Goog-Api-Key: %s", pre("AI"+"za", 35, b64url)},
	{"Google OAuth client secret (GOCSPX-)", true, "Google OAuth client docs", token, "GOOGLE_CLIENT_SECRET", "", pre("GOC"+"SPX-", 28, b64url)},
	{"Google OAuth access token (ya29.)", true, "Google OAuth docs", token, "", "Authorization: Bearer %s", pre("ya"+"29.", 180, b64url)},
	{"Azure Storage connection string", true, "Azure Storage docs: AccountKey= 88 chars base64", line, "AZURE_STORAGE_CONNECTION_STRING", "", func(g rng) (string, []string) {
		k := g.of(86, b64) + "=="
		return "DefaultEndpointsProtocol=https;AccountName=demo" + g.of(8, lower+digits) + ";AccountKey=" + k + ";EndpointSuffix=core.windows.net", []string{k}
	}},
	{"Azure Service Bus connection string", true, "Azure Service Bus docs: SharedAccessKey= 44 chars base64", line, "SERVICEBUS_CONNECTION_STRING", "", func(g rng) (string, []string) {
		k := g.of(43, b64) + "="
		return "Endpoint=sb://demo-ns.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=" + k, []string{k}
	}},
	{"Azure SAS URL (sig=)", true, "Azure SAS docs", link, "", "", func(g rng) (string, []string) {
		s := g.of(43, b64) + "="
		return "https://demoacct.blob.core.windows.net/builds/app.zip?sv=2022-11-02&ss=b&srt=o&sp=r&se=2026-12-31T00%3A00%3A00Z&spr=https&sig=" + url.QueryEscape(s), []string{s}
	}},
	{"DigitalOcean token (dop_v1_)", true, "DigitalOcean docs: dop_v1_ + 64 hex", token, "DIGITALOCEAN_TOKEN", "Authorization: Bearer %s", pre("dop"+"_v1_", 64, hexl)},
	{"Cloudflare API token", false, "40 chars, no prefix (any newer prefixed form not tried)", token, "CLOUDFLARE_API_TOKEN", "Authorization: Bearer %s", pre("", 40, b64url)},
	{"Cloudflare global API key", true, "Cloudflare docs: 37 hex, X-Auth-Key", token, "CLOUDFLARE_API_KEY", "X-Auth-Key: %s", pre("", 37, hexl)},
	{"Vercel token", false, "24 chars, no prefix assumed", token, "VERCEL_TOKEN", "Authorization: Bearer %s", pre("", 24, alnum)},
	{"Supabase secret key (sb_secret_)", false, "Supabase new API keys; length assumed", token, "SUPABASE_SECRET_KEY", "apikey: %s", pre("sb_"+"secret_", 31, b64url)},
	{"Supabase service_role JWT", true, "Supabase legacy keys are JWTs", token, "SUPABASE_SERVICE_ROLE_KEY", "apikey: %s", func(g rng) (string, []string) {
		return jwtOf(g, `{"iss":"supabase","ref":"`+g.of(20, lower)+`","role":"service_role","iat":1765700000,"exp":2081276000}`)
	}},
	{"Doppler token (dp.pt.)", true, "Doppler token format docs", token, "DOPPLER_TOKEN", "Authorization: Bearer %s", pre("dp"+".pt.", 43, alnum)},
	{"Vault token (hvs.)", true, "Vault 1.10+ token prefixes", token, "VAULT_TOKEN", "X-Vault-Token: %s", pre("hv"+"s.", 24, alnum)},
	{"Tailscale auth key (tskey-auth-)", false, "tskey-auth-<id>-<secret>; lengths assumed", token, "TS_AUTHKEY", "", func(g rng) (string, []string) {
		s := g.of(32, alnum)
		return "tskey" + "-auth-k" + g.of(10, alnum) + "CNTRL-" + s, []string{s}
	}},
	{"Terraform Cloud token (.atlasv1.)", false, "<14>.atlasv1.<67>; lengths assumed", token, "TF_TOKEN_app_terraform_io", "Authorization: Bearer %s", func(g rng) (string, []string) {
		a, b := g.of(14, alnum), g.of(67, alnum)
		return a + ".atlas" + "v1." + b, []string{a, b}
	}},

	// AI APIs.
	{"OpenAI project key (sk-proj-)", true, "OpenAI API key docs", token, "OPENAI_API_KEY", "Authorization: Bearer %s", pre("sk-"+"proj-", 156, b64url)},
	{"Anthropic key (sk-ant-api03-)", true, "Anthropic console keys", token, "ANTHROPIC_API_KEY", "x-api-key: %s", func(g rng) (string, []string) {
		s := g.of(93, b64url)
		return "sk-" + "ant-api03-" + s + "AA", []string{s}
	}},
	{"Hugging Face token (hf_)", true, "Hugging Face token docs", token, "HF_TOKEN", "Authorization: Bearer %s", pre("h"+"f_", 34, alnum)},
	{"Replicate token (r8_)", true, "Replicate API token docs", token, "REPLICATE_API_TOKEN", "Authorization: Bearer %s", pre("r"+"8_", 37, alnum)},
	{"Groq key (gsk_)", true, "Groq console keys", token, "GROQ_API_KEY", "Authorization: Bearer %s", pre("gs"+"k_", 52, alnum)},
	{"Perplexity key (pplx-)", false, "pplx- prefix; length assumed", token, "PERPLEXITY_API_KEY", "Authorization: Bearer %s", pre("pp"+"lx-", 48, alnum)},
	{"LangSmith key (lsv2_pt_)", false, "lsv2_pt_<32 hex>_<10 hex> assumed", token, "LANGSMITH_API_KEY", "x-api-key: %s", func(g rng) (string, []string) {
		a, b := g.of(32, hexl), g.of(10, hexl)
		return "lsv2" + "_pt_" + a + "_" + b, []string{a}
	}},

	// Code hosts and registries.
	{"GitHub classic PAT (ghp_)", true, "GitHub token formats", token, "GITHUB_TOKEN", "Authorization: token %s", pre("gh"+"p_", 36, alnum)},
	{"GitHub fine-grained PAT (github_pat_)", true, "GitHub token formats", token, "GH_TOKEN", "Authorization: Bearer %s", func(g rng) (string, []string) {
		a, b := g.of(22, alnum), g.of(59, alnum)
		return "github" + "_pat_" + a + "_" + b, []string{a, b}
	}},
	{"GitHub app installation token (ghs_)", true, "GitHub token formats", token, "GITHUB_TOKEN", "Authorization: Bearer %s", pre("gh"+"s_", 36, alnum)},
	{"GitLab PAT (glpat-)", true, "GitLab token docs", token, "GITLAB_TOKEN", "PRIVATE-TOKEN: %s", pre("gl"+"pat-", 20, b64url)},
	{"npm token (npm_)", true, "npm access token docs", token, "NPM_TOKEN", "Authorization: Bearer %s", pre("np"+"m_", 36, alnum)},
	{"PyPI token (pypi-)", true, "PyPI API token docs (macaroon)", token, "TWINE_PASSWORD", "", func(g rng) (string, []string) {
		s := g.of(150, b64url)
		return "py" + "pi-AgEIcHlwaS5vcmc" + s, []string{s}
	}},
	{"Docker Hub PAT (dckr_pat_)", true, "Docker Hub access token docs", token, "DOCKERHUB_TOKEN", "", pre("dck"+"r_pat_", 27, b64url)},
	{"Docker config.json auth (base64 user:token)", true, "Docker CLI config file", line, "", "", func(g rng) (string, []string) {
		enc := base64.StdEncoding.EncodeToString([]byte("ci:" + "dck" + "r_pat_" + g.of(27, b64url)))
		return `{"auths":{"https://index.docker.io/v1/":{"auth":"` + enc + `"}}}`, []string{enc[16:]}
	}},

	// SaaS.
	{"Slack bot token (xoxb-)", true, "Slack token types", token, "SLACK_BOT_TOKEN", "Authorization: Bearer %s", func(g rng) (string, []string) {
		s := g.of(24, alnum)
		return "xo" + "xb-" + g.of(12, digits) + "-" + g.of(13, digits) + "-" + s, []string{s}
	}},
	{"Slack incoming webhook URL", true, "Slack webhook docs", link, "SLACK_WEBHOOK_URL", "", func(g rng) (string, []string) {
		s := g.of(24, alnum)
		return "https://hooks.slack.com/services/T" + g.of(8, upper+digits) + "/B" + g.of(10, upper+digits) + "/" + s, []string{s}
	}},
	{"Stripe live secret key (sk_live_)", true, "Stripe API keys docs", token, "STRIPE_SECRET_KEY", "Authorization: Bearer %s", pre("sk"+"_live_", 99, alnum)},
	{"Stripe restricted key (rk_live_)", true, "Stripe API keys docs", token, "STRIPE_RESTRICTED_KEY", "Authorization: Bearer %s", pre("rk"+"_live_", 99, alnum)},
	{"Stripe webhook secret (whsec_)", true, "Stripe webhook docs", token, "STRIPE_WEBHOOK_SECRET", "", pre("wh"+"sec_", 32, alnum)},
	{"Twilio auth token (32 hex)", true, "Twilio docs: 32 hex, no prefix", token, "TWILIO_AUTH_TOKEN", "", pre("", 32, hexl)},
	{"SendGrid key (SG.)", true, "SendGrid API key docs", token, "SENDGRID_API_KEY", "Authorization: Bearer %s", func(g rng) (string, []string) {
		a, b := g.of(22, b64url), g.of(43, b64url)
		return "S" + "G." + a + "." + b, []string{a, b}
	}},
	{"Mailgun key (key-, legacy)", false, "legacy key-<32 hex>; newer form not tried", token, "MAILGUN_API_KEY", "", pre("ke"+"y-", 32, hexl)},
	{"Shopify admin token (shpat_)", true, "Shopify access token docs", token, "SHOPIFY_ACCESS_TOKEN", "X-Shopify-Access-Token: %s", pre("shp"+"at_", 32, hexl)},
	{"Discord bot token", true, "<base64 id>.<6>.<27+>", token, "DISCORD_TOKEN", "Authorization: Bot %s", func(g rng) (string, []string) {
		id := g.of(1, "123456789") + g.of(18, digits)
		s := g.of(38, b64url)
		return base64.RawStdEncoding.EncodeToString([]byte(id)) + "." + g.of(6, b64url) + "." + s, []string{s}
	}},
	{"Telegram bot token", true, "Telegram Bot API docs: <id>:<35>", token, "TELEGRAM_BOT_TOKEN", "", func(g rng) (string, []string) {
		s := "AA" + g.of(33, b64url)
		return g.of(1, "123456789") + g.of(9, digits) + ":" + s, []string{s}
	}},
	{"Telegram bot API URL (/bot<token>/)", true, "Telegram Bot API docs", link, "", "", func(g rng) (string, []string) {
		s := "AA" + g.of(33, b64url)
		return "https://api.telegram.org/bot" + g.of(1, "123456789") + g.of(9, digits) + ":" + s + "/getUpdates", []string{s}
	}},
	{"Atlassian API token (ATATT)", false, "ATATT3xFfGF0... ~190 chars; length assumed", token, "JIRA_API_TOKEN", "", func(g rng) (string, []string) {
		s := g.of(170, b64url)
		return "ATA" + "TT3xFfGF0" + s + "=" + g.of(8, hexu), []string{s}
	}},
	{"Linear API key (lin_api_)", true, "Linear API docs", token, "LINEAR_API_KEY", "Authorization: %s", pre("lin"+"_api_", 40, alnum)},
	{"Notion token (ntn_)", false, "ntn_ prefix; length assumed", token, "NOTION_TOKEN", "Authorization: Bearer %s", pre("nt"+"n_", 46, alnum)},
	{"Notion token (secret_, legacy)", true, "Notion legacy integration token", token, "NOTION_TOKEN", "Authorization: Bearer %s", pre("sec"+"ret_", 43, alnum)},

	// Generic.
	{"JWT (HS256)", true, "RFC 7519", token, "SESSION_JWT", "Authorization: Bearer %s", func(g rng) (string, []string) {
		return jwtOf(g, `{"sub":"`+g.of(12, alnum)+`","iat":1765700000,"exp":1765703600}`)
	}},
	{"Opaque bearer token", true, "no shape: only its place can tell", token, "API_TOKEN", "Authorization: Bearer %s", pre("", 40, alnum)},
	{"Generic .env secret", true, "no shape: only its name can tell", token, "SESSION_SECRET", "", pre("", 32, alnum)},
	{"PEM RSA private key", true, "RFC 7468", block, "SSH_PRIVATE_KEY", "", func(g rng) (string, []string) { return pemOf(g, "RSA "+pk, 64) }},
	{"PEM PKCS#8 private key", true, "RFC 7468", block, "TLS_PRIVATE_KEY", "", func(g rng) (string, []string) { return pemOf(g, pk, 64) }},
	{"OpenSSH private key", true, "OpenSSH PROTOCOL.key", block, "SSH_PRIVATE_KEY", "", func(g rng) (string, []string) { return pemOf(g, "OPENSSH "+pk, 70) }},
	{"PGP private key block", true, "RFC 4880 armor", block, "GPG_PRIVATE_KEY", "", func(g rng) (string, []string) { return pemOf(g, "PGP "+pk+" BLOCK", 64) }},
	{"kubeconfig client-key-data (base64 PEM)", true, "Kubernetes kubeconfig docs", block, "", "", func(g rng) (string, []string) {
		pem, _ := pemOf(g, "RSA "+pk, 64)
		enc := base64.StdEncoding.EncodeToString([]byte(pem + "\n"))
		fixed := len(dash5+"BEGIN RSA "+pk+dash5+"\n") / 3 * 4
		cert := base64.StdEncoding.EncodeToString([]byte(dash5 + "BEGIN CERTIFICATE" + dash5 + "\n" + g.of(64, b64) + "\n"))
		return "users:\n- name: ci\n  user:\n    client-certificate-data: " + cert + "\n    client-key-data: " + enc, []string{enc[fixed:]}
	}},
	{"Postgres URL with password", true, "libpq connection URI", link, "DATABASE_URL", "", func(g rng) (string, []string) {
		p := g.of(24, alnum)
		return "postgres://app:" + p + "@db.internal:5432/app?sslmode=require", []string{p}
	}},
	{"MongoDB SRV URL with password", true, "MongoDB connection string docs", link, "MONGODB_URI", "", func(g rng) (string, []string) {
		p := g.of(24, alnum)
		return "mongodb+srv://app:" + p + "@cluster0.ab1cd.mongodb.net/app?retryWrites=true", []string{p}
	}},
	{"Redis URL, password only", true, "redis URI scheme", link, "REDIS_URL", "", func(g rng) (string, []string) {
		p := g.of(32, alnum)
		return "redis://:" + p + "@cache.internal:6379/0", []string{p}
	}},
	{"JDBC URL with password= parameter", true, "PostgreSQL JDBC docs", link, "SPRING_DATASOURCE_URL", "", func(g rng) (string, []string) {
		p := g.of(24, alnum)
		return "jdbc:postgresql://db.internal:5432/app?user=app&password=" + p, []string{p}
	}},
	{"Basic-auth URL (https://user:pass@host)", true, "RFC 3986 userinfo", link, "GIT_REMOTE", "", func(g rng) (string, []string) {
		p := g.of(24, alnum)
		return "https://ci:" + p + "@git.example.com/org/app.git", []string{p}
	}},
	{".netrc line (password <x>)", true, "netrc format", line, "", "", func(g rng) (string, []string) {
		p := g.of(24, alnum)
		return "machine api.example.com login ci password " + p, []string{p}
	}},
	{"mysql -p<password> command", true, "mysql client docs", line, "", "", func(g rng) (string, []string) {
		p := g.of(20, alnum)
		return "+ mysql -h db.internal -u app -p" + p + " app_db", []string{p}
	}},
	// A SendGrid key whose last character is "-", which its alphabet allows.
	{"SendGrid key ending in '-'", false, "probe: a key whose last character is -", token, "SENDGRID_API_KEY", "Authorization: Bearer %s", func(g rng) (string, []string) {
		a, b := g.of(22, b64url), g.of(42, b64url)+"-"
		return "S" + "G." + a + "." + b, []string{a, b}
	}},
}

const trailer = "Error: exit status 1"

// jsonInner is v as it sits inside a JSON string, without the quotes.
func jsonInner(v string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	b := bytes.TrimSpace(buf.Bytes())
	return string(b[1 : len(b)-1])
}

// shellQuote is v as bash's set -x prints an argument.
func shellQuote(v string) string {
	if strings.ContainsAny(v, ";&?*$ '\"") {
		return "'" + v + "'"
	}
	return v
}

const wrapLead = "Error: upload rejected by https://api.example.com: "

type context struct {
	name    string
	applies func(f format, v string) bool
	text    func(f format, v string) string
}

func always(format, string) bool      { return true }
func oneLine(_ format, v string) bool { return !strings.Contains(v, "\n") }

var contexts = []context{
	{"prose", always, func(_ format, v string) string {
		return "Error: upload rejected: the server refused " + v + " (HTTP 401)"
	}},
	{"error JSON", always, func(_ format, v string) string {
		return `{"error":{"message":"Request rejected for ` + jsonInner(v) + `","code":401}}`
	}},
	// A line break written as \n in JSON, then the value (PR #419's case).
	{"JSON after \\n", always, func(_ format, v string) string {
		return `{"detail":"Request rejected.\n` + jsonInner(v) + `\nPlease retry."}`
	}},
	{".env lines", func(f format, _ string) bool { return f.env != "" }, func(f format, v string) string {
		if strings.Contains(v, "\n") {
			v = `"` + v + `"`
		}
		return "NODE_ENV=production\n" + f.env + "=" + v + "\nPORT=8080"
	}},
	{"JSON config", func(f format, _ string) bool { return f.env != "" }, func(f format, v string) string {
		return `{"env":{"` + f.env + `":"` + jsonInner(v) + `"}}`
	}},
	// bash set -x: the value as a positional argument.
	{"shell arg (set -x)", func(f format, v string) bool { return f.kind != line && oneLine(f, v) }, func(_ format, v string) string {
		return "+ ./scripts/deploy.sh staging " + shellQuote(v)
	}},
	{"curl -u user:secret", func(f format, _ string) bool { return f.kind == token }, func(_ format, v string) string {
		return "+ curl -fsS -u ci:" + v + " https://api.example.com/v1/deploy"
	}},
	// The same command as Python's subprocess reports it when it fails.
	{"Python CalledProcessError", func(f format, _ string) bool { return f.kind == token }, func(_ format, v string) string {
		return "subprocess.CalledProcessError: Command '['curl', '-fsS', '-u', 'ci:" + v + "', 'https://api.example.com/v1/deploy']' returned non-zero exit status 22."
	}},
	// curl -v writes request headers after "> ".
	{"HTTP header (curl -v)", func(f format, _ string) bool { return f.header != "" }, func(f format, v string) string {
		return "> GET /v1/me HTTP/1.1\n> Host: api.example.com\n> " + fmt.Sprintf(f.header, v) + "\n> Accept: */*\n>\n< HTTP/1.1 401 Unauthorized"
	}},
	// Wrapped at 80 columns by character, as fold -w 80 or a captured
	// terminal does: the break falls inside the value.
	{"wrapped at 80 cols", func(f format, v string) bool { return oneLine(f, v) && len(wrapLead)+len(v) > 80 }, func(_ format, v string) string {
		s := wrapLead + v
		var b strings.Builder
		for len(s) > 80 {
			b.WriteString(s[:80] + "\n")
			s = s[80:]
		}
		b.WriteString(s)
		return b.String()
	}},
}

// runs are the maximal runs of letters and digits in s at least n long.
func runs(s string, n int) []string {
	var out []string
	start := -1
	for i := 0; i <= len(s); i++ {
		isAlnum := i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z')
		if isAlnum && start < 0 {
			start = i
		}
		if !isAlnum && start >= 0 {
			if i-start >= n {
				out = append(out, s[start:i])
			}
			start = -1
		}
	}
	return out
}

// window is how many characters of a secret in a row count as a leak.
const window = 8

// verdict says how much of secret survives in out: "hidden" (no window
// characters in a row of any random part), "leaked" (every run whole) or
// "partial". Real line breaks are taken out of out first, so a value
// wrapped over two lines is read whole.
func verdict(out string, secret []string) string {
	out = strings.ReplaceAll(out, "\n", "")
	some, all := false, true
	for _, p := range secret {
		for _, r := range runs(p, window) {
			if strings.Contains(out, r) {
				some = true
				continue
			}
			all = false
			for i := 0; i+window <= len(r); i++ {
				if strings.Contains(out, r[i:i+window]) {
					some = true
					break
				}
			}
		}
	}
	switch {
	case !some:
		return "hidden"
	case all:
		return "leaked"
	}
	return "partial"
}

// TestRedactBench prints, for each format and context, how many of the
// trials were hidden, partly leaked and leaked, and in how many the text
// after the value (trailer) was kept.
//
//	RB|format|context|hidden|partial|leaked|tail kept|trials
func TestRedactBench(t *testing.T) {
	var sum [3]int
	for _, f := range formats {
		fmt.Printf("FMT|%s|sure=%v|%s\n", f.name, f.sure, f.note)
	}
	for fi, f := range formats {
		for _, c := range contexts {
			var n, hid, part, leak, tail int
			for k := range trials {
				v, secret := f.make(newRng(uint64(k)+1, uint64(fi)+1))
				if !c.applies(f, v) {
					continue
				}
				n++
				out := redact.String(c.text(f, v) + "\n" + trailer)
				switch verdict(out, secret) {
				case "hidden":
					hid++
				case "partial":
					part++
				default:
					leak++
				}
				if strings.Contains(out, trailer) {
					tail++
				}
			}
			if n == 0 {
				fmt.Printf("RB|%s|%s|n/a\n", f.name, c.name)
				continue
			}
			sum[0] += hid
			sum[1] += part
			sum[2] += leak
			fmt.Printf("RB|%s|%s|%d|%d|%d|%d|%d\n", f.name, c.name, hid, part, leak, tail, n)
		}
	}
	fmt.Printf("SUM|hidden=%d|partial=%d|leaked=%d\n", sum[0], sum[1], sum[2])
}

// A probe is text that holds no secret. keep is the part an agent needs to
// act on: it must survive.
type probe struct {
	cat, name string
	keep      string
	text      func(g rng) string
}

func uuid(g rng) string {
	h := g.of(32, hexl)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:]
}

var probes = []probe{
	{"ids", "UUID in an error", "not found", func(g rng) string { return "Error: job " + uuid(g) + " not found (HTTP 404)" }},
	{"ids", "git SHAs", "did not match", func(g rng) string {
		return "HEAD is now at " + g.of(40, hexl) + " fix flaky test\nerror: pathspec '" + g.of(7, hexl) + "' did not match any file(s) known to git"
	}},
	{"hashes", "sha256sum check", "did NOT match", func(g rng) string {
		return g.of(64, hexl) + "  dist/app.tar.gz: FAILED\nsha256sum: WARNING: 1 computed checksum did NOT match"
	}},
	{"hashes", "docker digest", "not found", func(g rng) string {
		return "Error response from daemon: manifest for app@sha256:" + g.of(64, hexl) + " not found"
	}},
	{"hashes", "go.sum checksum mismatch", "SECURITY ERROR", func(g rng) string {
		return "verifying example.com/lib@v1.4.2: checksum mismatch\n\tdownloaded: h1:" + g.of(43, b64) + "=\n\tgo.sum:     h1:" + g.of(43, b64) + "=\n\nSECURITY ERROR"
	}},
	{"hashes", "npm EINTEGRITY", "but got", func(g rng) string {
		return "npm ERR! code EINTEGRITY\nnpm ERR! sha512-" + g.of(86, b64) + "== integrity checksum failed when using sha512: wanted sha512-" + g.of(86, b64) + "== but got sha512-" + g.of(86, b64) + "=="
	}},
	{"data", "base64 PNG data URI", "(2.1 MB)", func(g rng) string {
		return "Error: image too large: data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA" + g.of(600, b64) + " (2.1 MB)"
	}},
	{"data", "SSH public key", "ci@build", func(g rng) string {
		return "Permission denied (publickey).\nOffering public key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + g.of(43, b64) + " ci@build"
	}},
	{"data", "kubeconfig CA data (public)", "certificate-authority-data", func(g rng) string {
		return "    certificate-authority-data: " + base64.StdEncoding.EncodeToString([]byte(dash5+"BEGIN CERTIFICATE"+dash5+"\n"+g.of(64, b64)+"\n")) + "\n    server: https://10.0.0.1:6443"
	}},
	{"placeholder", "sk-xxxx… in prose", "Keys look like", func(rng) string { return "Keys look like sk-" + strings.Repeat("x", 24) }},
	{"placeholder", "export X=YOUR_API_KEY", "and retry", func(rng) string { return "Run: export OPENAI_API_KEY=YOUR_API_KEY and retry" }},
	{"placeholder", "ghp_XXXX… example", "e.g.", func(rng) string { return "Set GH_TOKEN, e.g. gh" + "p_" + strings.Repeat("X", 36) }},
	{"placeholder", "--token <your-token> usage", "--env prod", func(rng) string { return "Usage: deploy --token <your-token> --env prod" }},
	{"docs", "AWS docs example key id", "e.g.", func(rng) string { return "e.g. AK" + "IAIOSFODNN7" + "EXAMPLE" }},
	{"docs", "AWS docs example secret", "e.g.", func(rng) string { return "e.g. wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCY" + "EXAMPLEKEY" }},
	{"code", "tokenCount / maxTokens", "exceeds", func(rng) string { return "warning: tokenCount 9120 exceeds maxTokens 8192" }},
	{"code", "secretName in YAML", "not found", func(rng) string {
		return "      secretName: db-creds\nError: secret \"db-creds\" not found"
	}},
	{"code", "usage counters", "max_tokens=4096", func(rng) string {
		return "usage: prompt_tokens: 12, completion_tokens: 40, max_tokens=4096"
	}},
	{"trace", "Python traceback, token = os.environ[...]", "KeyError: 'GITHUB_TOKEN'", func(rng) string {
		return "Traceback (most recent call last):\n  File \"/app/deploy.py\", line 12, in <module>\n    token = os.environ[\"GITHUB_TOKEN\"]\n            ~~~~~~~~~~^^^^^^^^^^^^^^^^\n  File \"<frozen os>\", line 714, in __getitem__\nKeyError: 'GITHUB_TOKEN'"
	}},
	{"trace", "Node TypeError, const apiKey = ...", "TypeError: Cannot read properties of undefined", func(rng) string {
		return "/app/index.js:5\nconst apiKey = process.env.API_KEY.trim();\n                                   ^\n\nTypeError: Cannot read properties of undefined (reading 'trim')\n    at Object.<anonymous> (/app/index.js:5:36)"
	}},
	{"trace", "Rust E0308, let password: String", "expected `String`, found integer", func(rng) string {
		return "error[E0308]: mismatched types\n --> src/main.rs:4:28\n  |\n4 |     let password: String = 5;\n  |                   ------   ^ expected `String`, found integer\n  |                   |\n  |                   expected due to this"
	}},
	{"tool", "kubectl describe serviceaccount", "Tokens:", func(rng) string {
		return "Name:                default\nNamespace:           default\nImage pull secrets:  <none>\nMountable secrets:   <none>\nTokens:              <none>\nEvents:              <none>"
	}},
	{"tool", "kubectl describe pod env from secret", "Mounts:", func(rng) string {
		return "    Environment:\n      API_TOKEN:  <set to the key 'token' in secret 'api-creds'>  Optional: false\n    Mounts:\n      /var/run/secrets/kubernetes.io/serviceaccount from kube-api-access-x (ro)"
	}},
	{"tool", "docker buildx --secret id=…", "ERROR: failed to solve", func(rng) string {
		return "+ docker buildx build --secret id=npmrc,src=.npmrc -t app .\nERROR: failed to solve: process \"/bin/sh -c npm ci\" did not complete successfully: exit code: 1"
	}},
	{"tool", "GitHub Actions log, token: ***", "##[error]Process completed with exit code 1.", func(rng) string {
		return "Run actions/checkout@v4\n  with:\n    repository: org/app\n    token: ***\n    ssh-strict: true\n##[error]Process completed with exit code 1."
	}},
	{"http", "OAuth invalid_token error", "The access token expired", func(rng) string {
		return `{"error":"invalid_token","error_description":"The access token expired"}`
	}},
	{"http", "Sec-WebSocket-Key (RFC 6455 sample nonce)", "400 Bad Request", func(rng) string {
		return "> Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\n< HTTP/1.1 400 Bad Request"
	}},
	{"yaml", "configMapKeyRef key:", `configmap "app-config" not found`, func(rng) string {
		return "      valueFrom:\n        configMapKeyRef:\n          name: app-config\n          key: LOG_LEVEL\nError: configmap \"app-config\" not found"
	}},
	{"path", "Windows path (cost named in PR #419)", `C:\src\tabs_component_library.tsx`, func(rng) string {
		return `open C:\src\tabs_component_library.tsx: The system cannot find the file specified.`
	}},
	{"probe", "pypi- hostname, constructed (PR #458)", "pypi-internal-mirror-eu-west-1", func(rng) string {
		return "Looking in indexes: https://pypi-internal-mirror-eu-west-1.example.com/simple\nERROR: No matching distribution found for requests"
	}},
	{"http", "URL with port, no password", "no such host", func(rng) string {
		return "dial tcp: lookup postgres://db.internal:5432/app: no such host"
	}},
	{"js", "SyntaxError: Unexpected token", "is not valid JSON", func(rng) string {
		return `SyntaxError: Unexpected token '<', "<!DOCTYPE "... is not valid JSON`
	}},
}

// TestFalseAlarms prints, for text that holds no secret, in how many trials
// redact.String changed it and in how many the part an agent needs was kept.
//
//	FA|category|name|changed|keep kept|trials
func TestFalseAlarms(t *testing.T) {
	changedTotal := 0
	for pi, p := range probes {
		var changed, kept int
		for k := range trials {
			s := p.text(newRng(uint64(k)+1, uint64(pi)+500))
			out := redact.String(s)
			if out != s {
				changed++
			}
			if strings.Contains(out, p.keep) {
				kept++
			}
		}
		if changed > 0 {
			changedTotal++
		}
		fmt.Printf("FA|%s|%s|%d|%d|%d\n", p.cat, p.name, changed, kept, trials)
	}
	fmt.Printf("FASUM|probes changed=%d of %d\n", changedTotal, len(probes))
}

// envNames are variable names vendors document for a credential, and a few
// that hold none (a path, a socket, an id). redact.SecretName decides which
// header names and environment values AgentBus treats as secret.
var envNames = []struct {
	name   string
	secret bool // whether the variable holds a credential
}{
	{"OPENAI_API_KEY", true}, {"ANTHROPIC_API_KEY", true}, {"GITHUB_TOKEN", true}, {"NODE_AUTH_TOKEN", true},
	{"AWS_SECRET_ACCESS_KEY", true}, {"AWS_SESSION_TOKEN", true}, {"AZURE_CLIENT_SECRET", true},
	{"AZURE_STORAGE_CONNECTION_STRING", true}, {"AZURE_STORAGE_KEY", true}, {"TWINE_PASSWORD", true},
	{"PGPASSWORD", true}, {"MYSQL_PWD", true}, {"REDIS_PASSWORD", true}, {"VAULT_TOKEN", true},
	{"TS_AUTHKEY", true}, {"TF_TOKEN_app_terraform_io", true}, {"DOCKER_AUTH_CONFIG", true},
	{"SLACK_WEBHOOK_URL", true}, {"DATABASE_URL", true}, {"SENTRY_AUTH_TOKEN", true},
	{"STRIPE_WEBHOOK_SECRET", true}, {"SUPABASE_SERVICE_ROLE_KEY", true}, {"HUGGING_FACE_HUB_TOKEN", true},
	{"GOOGLE_APPLICATION_CREDENTIALS", false}, {"SSH_AUTH_SOCK", false}, {"AWS_ACCESS_KEY_ID", false},
	{"KUBECONFIG", false}, {"TOKENIZERS_PARALLELISM", false}, {"MAX_TOKENS", false},
}

// TestSecretNames prints what redact.SecretName says of each name.
//
//	SN|name|holds a credential|SecretName
func TestSecretNames(t *testing.T) {
	for _, e := range envNames {
		fmt.Printf("SN|%s|%v|%v\n", e.name, e.secret, redact.SecretName(e.name))
	}
}
