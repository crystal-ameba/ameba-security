# ameba-security

Security rules for the [Ameba](https://github.com/crystal-ameba/ameba) linter.

> [!WARNING]
> This project is experimental. Rules, names and options can change without notice.

The rules were chosen from an audit of 121 open-source Crystal projects and 58 past security fixes ([summary](https://github.com/crystal-ameba/ameba/pull/875#issuecomment-7445215651)).

On web apps the rules had never seen, 6 of 10 findings shown by default were worth acting on ([how this was measured](#accuracy)).

## Installation

`ameba-security` is an Ameba extension. You build your own Ameba binary that includes the rules. It needs the current `master` branch of Ameba and Crystal 1.19 or newer.

1. Add both shards and a build target to `shard.yml`:

   ```yaml
   development_dependencies:
     ameba:
       github: crystal-ameba/ameba
       branch: master
     ameba-security:
       github: crystal-ameba/ameba-security

   targets:
     ameba:
       main: bin/ameba.cr
   ```

2. Create `bin/ameba.cr`:

   ```crystal
   require "ameba-security"
   require "ameba/cli"
   ```

3. Run `shards install`, then `shards build ameba`.

Prebuilt Ameba binaries (package managers, the Docker image, the GitHub Action) do not include these rules.

## Usage

```sh
bin/ameba                                # all rules, security rules included
bin/ameba --only Security                # only the security rules
bin/ameba --only Security/PathTraversal  # one rule
```

## Rules

| Rule | What it flags | Default |
|---|---|---|
| `ArchiveEntryPath` | Files written under names taken from archive entries | on |
| `BidiControlCharacter` | Bidirectional control characters in source text | on |
| `CookieWithoutSecurityFlags` | Cookies created without `secure` or `http_only` | off |
| `CorsCredentialsWithAnyOrigin` | CORS responses that allow credentials for any origin | on |
| `EcrUnescapedOutput` | Unescaped values printed in HTML templates | on |
| `ExceptionDetailsInResponse` | Exception backtraces and messages sent to the client | on |
| `HtmlStringInterpolation` | Unescaped values put into HTML strings | on |
| `HttpClientWithoutTimeouts` | HTTP clients that can wait forever | off |
| `JwtUnverifiedDecode` | Tokens decoded without a pinned algorithm, or with verification off | on |
| `LowBcryptCost` | A bcrypt cost that is too low for password hashing | on |
| `OpenRedirect` | Redirects to a target that comes from request data | on |
| `PathTraversal` | File paths built from request data | on |
| `PredictableTempFile` | Files created at a guessable path in a shared temp folder | off |
| `RawHtmlOutput` | Unescaped values written into a page with a raw output helper | on |
| `RegexInterpolation` | Regular expressions built from an unescaped value | off |
| `ResponseHeaderInjection` | Request data written into response headers such as `Content-Disposition` | on |
| `SecretEnvFallback` | Literal fallbacks for secrets read from the environment | on |
| `SecretFileDefaultPermissions` | Files that may hold a secret, created with default permissions | off |
| `ServerSideRequestForgery` | Request data used as the address of an outbound HTTP request | on |
| `ShellCommandInterpolation` | Values interpolated into shell commands | on |
| `SqlInterpolation` | Values interpolated into SQL strings | on |
| `StaticFileHandlerListing` | Static file handlers that list directory contents | off |
| `TimingUnsafeComparison` | Secrets compared with `==` or `!=` | on |
| `TlsVerificationDisabled` | TLS certificate verification turned off | on |
| `UnanchoredHostRegex` | Host checks with a pattern that is not anchored | off |
| `UnboundedRequestBodyRead` | Request body read without a size limit | off |
| `UnboundedWireAllocation` | Memory allocated with a size read from the input, with no upper bound | off |
| `UnsanitizedMarkdown` | Markdown rendered to HTML without sanitising | on |
| `UnscopedRecordLookup` | Records loaded by an id from the request with no owner in the query | off |
| `WeakCipher` | Ciphers that are weak by design, such as ECB mode or DES | on |

The ten rules marked `off` are for audits: their findings have medium or low confidence and need more review. Set `Enabled: true` to turn one on. `--only Security` turns them all on too.

`bin/ameba --describe Security/PathTraversal` explains a rule: an unsafe example, the safe replacement, its options and a CWE reference.

## Confidence levels

Each finding has a confidence level. Only high-confidence findings are shown by default, except for the audit rules.

| Level | Meaning |
|---|---|
| High | The code shape itself is the defect, or untrusted data is seen reaching the dangerous call |
| Medium | Likely risky, but it depends on context the rule cannot see |
| Low | Worth a look during a review |

A value that passes through a method the rule cannot see into, or that is request data only by its name (such as an argument called `params`), is reported one level lower.

## Accuracy

Measured on 298 open-source Crystal web apps that were not used while the rules were written.

| Findings shown by default | Worth acting on |
|---|---|
| All rules: 217 | 129 (59%) |
| `EcrUnescapedOutput`: 142 | 80 (56%) |
| All other rules: 75 | 49 (65%) |

Two independent AI reviewers read each finding in its code, without seeing each other's answer. A finding counts only when both said it is worth acting on.

Earlier samples gave lower shares: 40 of 83 (48%) on 150 web apps, and 27 of 65 (42%) on 312 projects that are mostly not web apps.

These numbers say how often a finding is right. How many weaknesses the rules miss was not measured.

## Configuration

Rules are configured in `.ameba.yml`, like any Ameba rule:

```yaml
Security/PathTraversal:
  MinConfidence: Medium # also show medium-confidence findings
  ExtraSources:         # your own helpers that return request data
    - current_params
    - MyApp::Input.value
```

Many rules share these options:

- `ExtraSources`: more calls that return request data.
- `ExtraSinks`: more dangerous calls for the rule to check.
- `Sanitizers`: calls whose result is safe. Your list replaces the default one, so copy the default from `--describe` and edit it.

In these lists a bare name such as `escape` matches that method on any receiver, and `Process.quote` matches only that call.

Request data comes from the usual request objects, such as `params`, `cookies`, `request.headers` and `request.body`. A request object without a type is recognised by the usual names, such as `env`, `context`, `request` and `req`, so give it a type restriction when it has another name.

## What is not checked

A clean run does not prove that the code is safe. The rules skip:

- Spec files, and test, example, sample and benchmark folders.
- Code inside macros. Only `BidiControlCharacter` looks there.
- Values passed from one method or file to another. Only `SqlInterpolation` follows an argument into other methods of the project, and `ShellCommandInterpolation` into methods of the same file.
- Migration folders (`SqlInterpolation`) and files named after a development or test environment, such as `development.cr` (`SecretEnvFallback`).
- Dependencies in `lib`, which Ameba excludes by default.

## Responsible use

Use these rules on your own code, or on code you have permission to review.

If they point to a problem in someone else's project, report it privately to its maintainers, for example with GitHub private vulnerability reporting. Give them time to fix it before you say anything in public.

## Contributing

Issues and pull requests are welcome. A false positive with a small code sample is the most useful report.

A change that should not alter the findings, such as a refactoring of the flow engine, can be checked on real projects. Build `bin/ameba` on `main` and on your branch, then compare what the two builds report:

```sh
scripts/compare-findings path/to/main/bin/ameba bin/ameba path/to/kemal path/to/invidious
```

It runs every rule at each confidence level and exits with 1 when a finding was added, removed or changed.

## License

MIT. See [LICENSE](LICENSE).
