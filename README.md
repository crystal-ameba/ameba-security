# ameba-security

Security rules for the [Ameba](https://github.com/crystal-ameba/ameba) linter.

> [!WARNING]
> This project is experimental. Rules, names and options can change without notice.

The rules were chosen from an audit of 121 open-source Crystal projects and 58 past security fixes ([summary](https://github.com/crystal-ameba/ameba/pull/875#issuecomment-7445215651)).

On open-source Crystal projects, 2 of 3 findings shown by default are worth acting on ([accuracy per rule](#accuracy)).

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
| `ArchiveEntryPath` | Files written under names taken from archive entries | off |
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
| `WeakCipher` | Ciphers that are weak by design, such as ECB mode or DES | off |

Ten rules are off because they are for audits: their findings have medium or low confidence and need more review. `ArchiveEntryPath` and `WeakCipher` are off because few of their findings were worth acting on ([accuracy](#accuracy)). Set `Enabled: true` to turn one on. `--only Security` turns them all on too.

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

How often a finding that is shown by default is worth acting on, and what the other findings mostly are:

| Rule | Worth acting on | The others are mostly |
|---|---|---|
| `BidiControlCharacter` | 11 of 11 | |
| `TlsVerificationDisabled` | 33 of 40 | A peer that is checked another way (pinned fingerprint, pre-shared key), a tool that turns the check off on purpose |
| `EcrUnescapedOutput` | 9 of 12 | A number, a value that is escaped by hand |
| `OpenRedirect` | 8 of 11 | A target that a method of the project checks |
| `TimingUnsafeComparison` | 29 of 43 | Local tools and clients, CSRF tokens |
| `SecretEnvFallback` | 16 of 22 | A secret that the program never uses |
| `PathTraversal` | 6 of 16 | A value that is checked or looked up in another method |
| `HtmlStringInterpolation` | 1 of 4 | A value that is checked in another method |
| `JwtUnverifiedDecode` | 1 of 2 | |
| Other rules, fewer than 5 findings each | 5 of 14 | |
| All | 119 of 175 (68%) | |

The same for the rules that are off by default, at the confidence that each one reports:

| Rule | Worth acting on | The others are mostly |
|---|---|---|
| `CookieWithoutSecurityFlags` | 9 of 14 | A tool that is served over plain HTTP, a CSRF token, a cookie that holds no login |
| `UnboundedRequestBodyRead` | 129 of 282 | A route behind an admin login, a tool bound to localhost, a body limit that is set in another place |
| `SecretFileDefaultPermissions` | 17 of 46 | A `File.chmod` on the next line, a random value in the file name |
| `ArchiveEntryPath` | 3 of 13 | |
| `UnboundedWireAllocation` | 23 of 170 | A file or a server that the operator chose, a length that is capped before |
| `UnscopedRecordLookup` | 12 of 100 | An admin route, a record that has no owner |
| `PredictableTempFile` | 21 of 242 | A name with a random part, a developer tool |
| `HttpClientWithoutTimeouts` | 2 of 100 | A client of a server that the operator chose |
| `UnanchoredHostRegex` | 0 of 21 | A pattern that reads a part of a URL and checks no host |
| `WeakCipher` | 0 of 12 | |
| `StaticFileHandlerListing` | 0 of 3 | |
| `RegexInterpolation` | 0 of 1 | |

- Measured on 5,545 open-source Crystal projects with a commit since 2025. Two independent AI reviewers read every finding in its code, and a finding counts when both said it is worth acting on.
- Worth acting on: someone other than the operator can reach the weakness. A value that only an admin can write does not count.
- The reviewers read the 422 findings of an earlier version, and 983 findings of the rules that are off. The tables count the ones that this version still shows.
- `HttpClientWithoutTimeouts` has 1,132 findings. The reviewers read a random 100 of them.
- 30 of the 33 `TlsVerificationDisabled` findings are in one project.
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
- `Sanitizers`: calls whose result is safe. Your list replaces the default one, so copy the default from `--describe` and edit it.

In these lists a bare name such as `escape` matches that method on any receiver, and `Process.quote` matches only that call.

Request data comes from the usual request objects, such as `params`, `cookies`, `request.headers` and `request.body`. A request object without a type is recognised by the usual names, such as `env`, `context`, `request` and `req`, so give it a type restriction when it has another name.

## What is not checked

A clean run does not prove that the code is safe. The rules skip:

- Spec and `_test.cr` files, and test, example, sample, demo, script and benchmark folders.
- Code inside macros. Only `BidiControlCharacter` looks there.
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
