# redact.String coverage benchmark

A benchmark for AgentBus's guess-by-look redactor (`redact.String`, the one that runs on error text). It feeds it **fake** credentials built at run time from public prefixes and random characters, then counts what is hidden, what leaks and what harmless text gets hidden by mistake. No file here holds a token; the output names formats and counts only.

- **Scope:** 67 credential formats (12 marked unsure), up to 10 contexts each, 25 random values per case: 14,150 trials per branch. Nothing is pre-registered in `redact.Known`, so this models a credential AgentBus did not hand out itself (one an agent read from a file or a tool printed).
- **Branches measured, 14 Dec 2026:** upstream `main` at `39b406b`, and `main` with the open PRs #458 (`b296258`) and #419 (`2208273`) merged. `go test ./redact/...` passes on all of them.
- **Not measured:** the exact-value path used on conversation text, apart from a direct check of `SecretName`.
- **Run it:** put this folder at `bench/redactbench/` in an agentbus checkout, then `go test -count=1 -v -run 'TestRedactBench|TestFalseAlarms|TestSecretNames' ./bench/redactbench/ > main.txt`; `awk -f bench/redactbench/matrix.awk main.txt other.txt` prints the matrix. `.github/workflows/redact-bench.yml` on this branch does both branches end to end.

## Results

**How many formats are fully hidden (hidden in all 25 trials), per context:**

| Context | main | +#458 | +#419 | both PRs |
|---|---|---|---|---|
| prose | 26/67 | 30 | 26 | 30 |
| error JSON | 26/67 | 30 | 26 | 30 |
| JSON after `\n` | 11/67 | 11 | 26 | 30 |
| .env lines | 56/60 | 56 | 56 | 56 |
| JSON config | 56/60 | 56 | 56 | 56 |
| shell arg (set -x) | 20/56 | 24 | 20 | 24 |
| curl -u user:secret | 15/48 | 19 | 15 | 19 |
| Python CalledProcessError | 15/48 | 19 | 15 | 19 |
| HTTP header (curl -v) | 36/36 | 36 | 36 | 36 |
| wrapped at 80 cols | 2/57 | 3 | 2 | 3 |

**Trial totals** (hidden / partly leaked / leaked):

| Branch | Hidden | Partly leaked | Leaked |
|---|---|---|---|
| main | 6,581 | 169 | 7,400 |
| +#458 | 7,106 | 191 | 6,853 |
| +#419 | 6,956 | 169 | 7,025 |
| both PRs | 7,581 | 191 | 6,378 |

**Per format and context.** H = hidden in all 25 trials, L = leaked whole in all 25, P = partly leaked in all 25, mixed cells show counts. **X→Y** means main → main with both PRs. n/a = context not applicable.

| Format | prose | error JSON | JSON after \n | .env lines | JSON config | shell arg (set -x) | curl -u user:secret | Python CalledProcessError | HTTP header (curl -v) | wrapped at 80 cols |
|---|---|---|---|---|---|---|---|---|---|---|
| AWS access key id (AKIA) | H | H | **L→H** | H | H | H | H | H | H | n/a |
| AWS secret access key | L | L | L | H | H | L | L | L | n/a | L |
| AWS session token | L | L | L | H | H | L | L | L | n/a | L |
| GCP service-account JSON (private_key) | H | H | H | H | H | n/a | n/a | n/a | n/a | n/a |
| Google API key (AIza) | H | H | **L→H** | H | H | H | H | H | H | 6H/19P/0L |
| Google OAuth client secret (GOCSPX-) | L | L | L | H | H | L | L | L | n/a | L |
| Google OAuth access token (ya29.) | L | L | L | n/a | n/a | L | L | L | H | L |
| Azure Storage connection string | L | L | L | L | L | n/a | n/a | n/a | n/a | L |
| Azure Service Bus connection string | H | H | H | H | H | n/a | n/a | n/a | n/a | H |
| Azure SAS URL (sig=) | L | L | L | n/a | n/a | L | n/a | n/a | n/a | L |
| DigitalOcean token (dop_v1_) | **L→H** | **L→H** | **L→H** | H | H | **L→H** | **L→H** | **L→H** | H | L |
| Cloudflare API token | L | L | L | H | H | L | L | L | H | L |
| Cloudflare global API key | L | L | L | H | H | L | L | L | H | L |
| Vercel token | L | L | L | H | H | L | L | L | H | n/a |
| Supabase secret key (sb_secret_) | L | L | L | H | H | L | L | L | H | L |
| Supabase service_role JWT | H | H | **L→H** | H | H | H | H | H | H | L |
| Doppler token (dp.pt.) | L | L | L | H | H | L | L | L | H | L |
| Vault token (hvs.) | L | L | L | H | H | L | L | L | H | n/a |
| Tailscale auth key (tskey-auth-) | L | L | L | L | L | L | L | L | n/a | L |
| Terraform Cloud token (.atlasv1.) | L | L | L | L | L | L | L | L | H | L |
| OpenAI project key (sk-proj-) | H | H | **L→H** | H | H | H | H | H | H | P |
| Anthropic key (sk-ant-api03-) | H | H | **L→H** | H | H | H | H | H | H | P |
| Hugging Face token (hf_) | H | H | **L→H** | H | H | H | H | H | H | L |
| Replicate token (r8_) | L | L | L | H | H | L | L | L | H | L |
| Groq key (gsk_) | L | L | L | H | H | L | L | L | H | L |
| Perplexity key (pplx-) | L | L | L | H | H | L | L | L | H | L |
| LangSmith key (lsv2_pt_) | L | L | L | H | H | L | L | L | H | L |
| GitHub classic PAT (ghp_) | H | H | **L→H** | H | H | H | H | H | H | P |
| GitHub fine-grained PAT (github_pat_) | H | H | **L→H** | H | H | H | H | H | H | L |
| GitHub app installation token (ghs_) | H | H | **L→H** | H | H | H | H | H | H | P |
| GitLab PAT (glpat-) | H | H | **L→H** | H | H | H | H | H | H | n/a |
| npm token (npm_) | H | H | **L→H** | H | H | H | H | H | H | L |
| PyPI token (pypi-) | **L→H** | **L→H** | **L→H** | H | H | **L→H** | **L→H** | **L→H** | n/a | **L→0H/22P/3L** |
| Docker Hub PAT (dckr_pat_) | **L→H** | **L→H** | **L→H** | H | H | **L→H** | **L→H** | **L→H** | n/a | **L→H** |
| Docker config.json auth (base64 user:token) | L | L | L | n/a | n/a | n/a | n/a | n/a | n/a | L |
| Slack bot token (xoxb-) | H | H | **L→H** | H | H | H | H | H | H | L |
| Slack incoming webhook URL | L | L | L | L | L | L | n/a | n/a | n/a | L |
| Stripe live secret key (sk_live_) | H | H | **L→H** | H | H | H | H | H | H | P |
| Stripe restricted key (rk_live_) | H | H | **L→H** | H | H | H | H | H | H | P |
| Stripe webhook secret (whsec_) | L | L | L | H | H | L | L | L | n/a | L |
| Twilio auth token (32 hex) | L | L | L | H | H | L | L | L | n/a | L |
| SendGrid key (SG.) | **L→H** | **L→H** | **L→H** | H | H | **L→H** | **L→H** | **L→H** | H | L |
| Mailgun key (key-, legacy) | L | L | L | H | H | L | L | L | n/a | L |
| Shopify admin token (shpat_) | L | L | L | H | H | L | L | L | H | L |
| Discord bot token | L | L | L | H | H | L | L | L | H | L |
| Telegram bot token | L | L | L | H | H | L | L | L | n/a | L |
| Telegram bot API URL (/bot<token>/) | L | L | L | n/a | n/a | L | n/a | n/a | n/a | L |
| Atlassian API token (ATATT) | L | L | L | H | H | L | L | L | n/a | L |
| Linear API key (lin_api_) | L | L | L | H | H | L | L | L | H | L |
| Notion token (ntn_) | L | L | L | H | H | L | L | L | H | L |
| Notion token (secret_, legacy) | L | L | L | H | H | L | L | L | H | L |
| JWT (HS256) | H | H | **L→H** | H | H | H | H | H | H | L |
| Opaque bearer token | L | L | L | H | H | L | L | L | H | L |
| Generic .env secret | L | L | L | H | H | L | L | L | n/a | L |
| PEM RSA private key | H | H | H | H | H | n/a | n/a | n/a | n/a | n/a |
| PEM PKCS#8 private key | H | H | H | H | H | n/a | n/a | n/a | n/a | n/a |
| OpenSSH private key | H | H | H | H | H | n/a | n/a | n/a | n/a | n/a |
| PGP private key block | H | H | H | H | H | n/a | n/a | n/a | n/a | n/a |
| kubeconfig client-key-data (base64 PEM) | L | L | L | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| Postgres URL with password | H | H | H | H | H | H | n/a | n/a | n/a | L |
| MongoDB SRV URL with password | H | H | H | H | H | H | n/a | n/a | n/a | L |
| Redis URL, password only | H | H | H | H | H | H | n/a | n/a | n/a | L |
| JDBC URL with password= parameter | H | H | H | H | H | H | n/a | n/a | n/a | H |
| Basic-auth URL (https://user:pass@host) | H | H | H | H | H | H | n/a | n/a | n/a | L |
| .netrc line (password <x>) | L | L | L | n/a | n/a | n/a | n/a | n/a | n/a | L |
| mysql -p<password> command | L | L | L | n/a | n/a | n/a | n/a | n/a | n/a | L |
| SendGrid key ending in '-' | L | L | L | H | H | L | L | L | H | L |

**Formats marked unsure** (shape or length assumed, not confirmed from docs):
- AWS session token
- Cloudflare API token
- Vercel
- Supabase `sb_secret_`
- Tailscale
- Terraform
- Perplexity
- LangSmith
- Mailgun
- Atlassian
- Notion `ntn_`
- SendGrid ending in `-`

**Which PR did what** (each PR alone on top of main):
- #458 alone moves its four formats to hidden in every bare context except "JSON after `\n`".
- #419 alone takes "JSON after `\n`" from 11 to 26 formats, level with prose on main.
- Both together give 30.

## Over-redaction (text with no secret)

**Overall:** 32 probes, each run 25 times. Changed: 14 on main, 15 with #458 alone, 15 with #419 alone, 16 with both.

**Left alone in 25 of 25 runs on every branch (good):**
- UUIDs, git SHAs, sha256sum output, docker digests
- go.sum `h1:` mismatch, npm `sha512-` integrity
- base64 PNG data, an SSH public key, kubeconfig CA data
- the AWS docs example *secret*
- `tokenCount`/`maxTokens`, `secretName:`, usage counters
- OAuth `invalid_token` JSON, a URL with a port, `Unexpected token`

**The line an agent needs was lost in 25 of 25 runs, on all branches.** Cause: a name, flag or header hides everything to the end of the text.

| Probe | What was lost |
|---|---|
| Python traceback with a `token = os.environ[...]` source line | the `KeyError` line |
| Node `const apiKey = ...` | the `TypeError` line |
| Rust `let password: String` | the "expected `String`" note |
| kubectl describe serviceaccount (`Image pull secrets:`) | everything after that line |
| kubectl describe pod env (`API_TOKEN: <set to the key…>`) | the `Mounts:` section |
| `docker buildx --secret id=…` | `ERROR: failed to solve` |
| GitHub Actions log (`token: ***`) | `##[error]Process completed…` |
| curl -v `Sec-WebSocket-Key` | `400 Bad Request` |
| YAML `key: LOG_LEVEL` | the configmap error |

**The same effect in the positive cases:**
- In the curl -v header context, the closing trailer line survived in 0 of 900 trials.
- In .env lines and JSON config it survived in 300 of 1,500. Those 300 are exactly the cases where the name wasn't recognised and the secret leaked.

**Code comment doesn't match the code:** in `redact/redact.go`, the comment on `headerLine` says the value is hidden "to the end of the line". The code (`rest`) hides to the end of the text: `SSH_KEY: x\nnext line` loses `next line`.

**Placeholders (low harm):**
- `sk-xxxx…`, `ghp_XXXX…`, `YOUR_API_KEY` and `--token <your-token>` are all hidden.
- The last two also lose the text after them ("and retry", "--env prod").
- The AWS docs example key id is hidden; that is by design, since their own test expects it.

**Costs the PRs introduce:**
- **#419:** `open C:\src\tabs_component_library.tsx: …` becomes `open C:\src\t[hidden]: …` in 25 of 25 runs. This confirms the cost its author documented.
- **#458:** a hostname I made up to probe the new row, `https://pypi-internal-mirror-eu-west-1.example.com`, becomes `https://[hidden].example.com`.

## Most valuable remaining gaps, after both PRs

1. **Hiding to the end of the text removes the error itself.**
   - *Fix:* in `redact/redact.go`, `namedSpans` plus `rest`, and the `headerLine` loop in `String`. When the value starts on the same line as its name, stop at the end of that line. Keep hiding to the end of the text only when the separator ends the line (their tested JSON `"api_key":\n"…"` case) or a quote opened on that line isn't closed.
   - *Why it matters:* an agent fixes a failure from the error tail, and tracebacks put the cause on the last line. Measured: 9 of 9 such probes lost that line.
   - *Caveat:* the maintainers chose "it only hides more" on purpose. I have not implemented or tested this change.

2. **AI-provider keys have no pattern** (Groq `gsk_`, Replicate `r8_`, Perplexity `pplx-`, LangSmith `lsv2_`). Leaked in every bare context.
   - *Fix:* add rows to `Shapes` in `redact/redact.go`, e.g. `\bgsk_[A-Za-z0-9]{20,}`, `\br8_[A-Za-z0-9]{20,}`, `\bpplx-[A-Za-z0-9]{20,}`, `\blsv2_(?:pt|sk)_[0-9a-f]{20,}`. Each row needs a `TestHidesEachShape` case and a `TestEveryShapeIsTested` sample; the file says a new row goes with a test.
   - *Why it matters:* coding agents use exactly these keys.

3. **Secret-manager and deploy tokens have no pattern** (Vault `hvs.`, Doppler `dp.pt.`/`dp.st.`, Tailscale `tskey-`, Terraform `.atlasv1.`, Supabase `sb_secret_`).
   - *Fix:* `Shapes` rows.
   - Tailscale and Terraform also leaked in .env and JSON config, because `TS_AUTHKEY=` and `TF_TOKEN_app_terraform_io=` don't match the `named` rule.

4. **Other SaaS prefixes have no pattern:**
   - Shopify `shpat_` (and siblings)
   - Linear `lin_api_`
   - Notion `ntn_`
   - Atlassian `ATATT3`
   - Stripe `whsec_`
   - Google `GOCSPX-` and `ya29.`
   - Slack webhook URLs (`hooks.slack.com/services/T…/B…/…`)
   - Telegram `<digits>:AA…`, bare or inside `api.telegram.org/bot…/`

   *Fix:* `Shapes` rows.

5. **Azure secrets leak:**
   - Storage `AccountKey=` leaked in all 6 contexts tried, including .env and JSON config.
   - SAS `sig=` leaked in all 5 contexts tried.
   - (Service Bus `SharedAccessKey=` is already hidden.)
   - *Fix:* in the `named` regex in `redact/redact.go`, add `account[_-]?keys?` and a `[?&]sig=` form.

6. **`curl -u user:secret`, and the same command inside a failed-command error:** 29 of 48 token formats leaked, i.e. every format without a pattern. I measured Python's `CalledProcessError` form.
   - *Fix:* a small place rule next to `flag` in `redact/redact.go`. After `-u`/`--user` (also with the `', '` separators of a Python list), hide what follows the first `:`.
   - *Why it matters:* agents call APIs this way, and subprocess errors repeat the whole command.

7. **`SecretName` misses documented variable names.** It returns false for 8 of 23 names that hold credentials:
   - `PGPASSWORD`, `MYSQL_PWD`, `TS_AUTHKEY`, `TF_TOKEN_app_terraform_io`
   - `DOCKER_AUTH_CONFIG`, `AZURE_STORAGE_CONNECTION_STRING`
   - `DATABASE_URL` and `SLACK_WEBHOOK_URL` (these two may be deliberate)
   - *Fix:* in `redact/name.go`, add `authkey` and `pwd` to `secretWords`, and accept a last word ending in `password`.
   - *Why it matters:* from reading the code, not a run, `run/run.go:1371` uses this check (through `secretValues` in `run/errtail.go`) to decide which values from an agent's environment are remembered and hidden by exact match.

8. **Secrets hidden inside base64 leak:** kubeconfig `client-key-data` (3 of 3 contexts) and Docker `config.json` `"auth"` (4 of 4).
   - *Fix:* a small function like `pemEnds` in `redact/redact.go`. Find runs starting `LS0tLS1CRUdJTi` (base64 of `-----BEGIN`), decode the first bytes, and hide the run only if it says PRIVATE KEY, so certificates stay. Also add a quoted `"auth":` name for Docker/Podman auth files.

9. **Lower priority:**
   - `.netrc` `password x` and `mysql -p<pw>` leak everywhere.
   - Character-wrapped values: only 3 of 57 formats fully hidden at 80 columns, because the part after the line break has no prefix.

**Possible review comments on the open PRs** (feedback on them, not new issues):
- **#458, SendGrid row:** it ends in `\b`. A key whose last character is `-` (which the row's own character class allows) leaked in 25 of 25 runs in every bare context. *Fix:* drop the trailing `\b`. I'm unsure whether real SendGrid keys can end in `-`.
- **#458, `pypi-` row:** PyPI tokens, as far as I know, all start `pypi-AgEIcHlwaS5vcmc`. Requiring that would stop it matching hyphenated hostnames. Please verify before relying on it.
