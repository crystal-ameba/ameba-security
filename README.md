# ameba-security

Security rules for the [Ameba](https://github.com/crystal-ameba/ameba) linter.

> [!WARNING]
> This project is experimental. Rules, names and options can change without notice.

The rules are based on weaknesses found in open-source Crystal projects and in past security fixes ([background](https://github.com/crystal-ameba/ameba/pull/875#issuecomment-7445215651)). On such projects, 2 of 3 findings shown by default are worth acting on ([accuracy per rule](#rules)).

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

Sorted by the number of findings worth acting on. Rules that are on come first, rules that moved to Ameba come last.

| Rule | What it flags | Default | [Worth acting on](#accuracy) |
|---|---|---|---|
| `TimingUnsafeComparison` | Secrets compared with `==` or `!=` | on | 60 of 85 |
| `TlsVerificationDisabled` | TLS certificate verification turned off | on | 49 of 69 |
| `PathTraversal` | File paths built from request data | on | 48 of 82 |
| `SqlInterpolation` | Values interpolated into SQL strings | on | 23 of 31 |
| `EcrUnescapedOutput` | Unescaped values printed in HTML templates | on | 23 of 43 |
| `ShellCommandInterpolation` | Values interpolated into shell commands | on | 22 of 23 |
| `CookieWithoutSecurityFlags` | Session cookies created without `secure` or `http_only` | on | 22 of 33 |
| `SecretEnvFallback` | Literal fallbacks for secrets read from the environment | on | 21 of 36 |
| `OpenRedirect` | Redirects to a target that comes from request data | on | 20 of 29 |
| `UnsanitizedMarkdown` | Markdown rendered to HTML without sanitising | on | 9 of 11 |
| `CorsCredentialsWithAnyOrigin` | CORS responses that allow credentials for any origin | on | rare |
| `ExceptionDetailsInResponse` | Exception backtraces and messages sent to the client | on | rare |
| `HtmlStringInterpolation` | Unescaped values put into HTML strings | on | rare |
| `JwtUnverifiedDecode` | Tokens decoded without a pinned algorithm, or with verification off | on | rare |
| `LowBcryptCost` | A bcrypt cost that is too low for password hashing | on | rare |
| `ServerSideRequestForgery` | Request data used as the address of an outbound HTTP request | on | rare |
| `UnboundedRequestBodyRead` | Request body read without a size limit | off | 262 of 477 |
| `UnboundedWireAllocation` | Memory allocated with a size read from the input, with no upper bound | off | 39 of 241 |
| `PredictableTempFile` | Files created at a guessable path in a shared temp folder | off | 33 of 284 |
| `UnscopedRecordLookup` | Records loaded by an id from the request with no owner in the query | off | 28 of 202 |
| `SecretFileDefaultPermissions` | Files that may hold a secret, created with default permissions | off | 24 of 55 |
| `JwtWithoutExpiry` | Tokens created without an expiry | off | 9 of 16 |
| `ArchiveEntryPath` | Files written under names taken from archive entries | off | 5 of 36 |
| `StaticFileHandlerListing` | Static file handlers that list directory contents | off | 5 of 40 |
| `WeakCipher` | Ciphers that are weak by design, such as ECB mode or DES | off | 2 of 20 |
| `RawHtmlOutput` | Unescaped values written into a page with a raw output helper | off | rare |
| `ResponseHeaderInjection` | Request data written into response headers such as `Content-Disposition` | off | rare |
| `BidiControlCharacter` | Bidirectional control characters in source text | moved to [Ameba](https://github.com/crystal-ameba/ameba/blob/master/src/ameba/rule/security/bidi_control_character.cr) | 11 of 11 |

Six rules are off because they are for audits: their findings have medium or low confidence and need more review. `ArchiveEntryPath`, `JwtWithoutExpiry`, `RawHtmlOutput`, `ResponseHeaderInjection` and `WeakCipher` are off because too few of their findings were worth acting on ([accuracy](#accuracy)). Set `Enabled: true` to turn one on. `--only Security` turns them all on too.

`bin/ameba --describe Security/PathTraversal` explains a rule: what each confidence level reports, an unsafe example, the safe replacement, its options and a CWE reference.

## Confidence levels

Each finding has a confidence level. Only high-confidence findings are shown by default, except for the audit rules.

| Level | Meaning |
|---|---|
| High | The code shape itself is the defect, or untrusted data is seen reaching the dangerous call |
| Medium | Likely risky, but it depends on context the rule cannot see |
| Low | Worth a look during a review |

A value that passes through a method the rule cannot see into, or that is request data only by its name (such as an argument called `params`), is reported one level lower.

## Accuracy

The rules table says how often a finding of a rule is worth acting on. Of the findings that are shown by default, 310 of 469 (66%) are.

- Measured on about 13,000 public Crystal projects on GitHub, excluding forks. Two independent AI reviewers read every finding in its code, and a finding counts when both said it is worth acting on.
- Worth acting on: someone other than the operator can reach the weakness. A value that only an admin can write does not count.
- The reviewers read 2,590 findings, some of them of earlier versions. The table counts the ones that this version still shows. Copies of the same code in several projects count once.
- A rule that is off is counted at the confidence that it reports once it is turned on.
- `rare`: fewer than 10 findings in all projects, too few to judge.
- Rules that moved to Ameba are not in the total.
- 30 of the 49 `TlsVerificationDisabled` findings that are worth acting on are in one project, and so are 15 of the 22 of `ShellCommandInterpolation` and 6 of the 9 of `UnsanitizedMarkdown`.
- Not measured: how many weaknesses the rules miss.
- Left out: copies of the projects used while the rules were written, and three projects that are vulnerable on purpose.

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
- `ExtraSanitizers`: more calls whose result is safe.

In these lists a bare name such as `escape` matches that method on any receiver, and `Process.quote` matches only that call.

Request data comes from the usual request objects, such as `params`, `cookies`, `request.headers` and `request.body`. A request object without a type is recognised by the usual names, such as `env`, `context`, `request` and `req`, so give it a type restriction when it has another name.

## What is not checked

A clean run does not prove that the code is safe. The rules skip:

- Spec and `_test.cr` files, and test, example, sample, demo, script and benchmark folders.
- Code inside macros.
- Values passed from one method or file to another. Only `SqlInterpolation` follows an argument into other methods of the project, and `ShellCommandInterpolation` into methods of the same file.
- Migration folders (`SqlInterpolation`) and files named after a development or test environment, such as `development.cr` (`SecretEnvFallback`).
- Dependencies in `lib`, which Ameba excludes by default.

## Responsible use

Use these rules on your own code, or on code you have permission to review.

If they point to a problem in someone else's project, report it privately to its maintainers, for example with GitHub private vulnerability reporting. Give them time to fix it before you say anything in public.

## Contributing

Issues and pull requests are welcome. A false positive with a small code sample is the most useful report.

## License

MIT. See [LICENSE](LICENSE).
