# ameba-security

Security rules for the [Ameba](https://github.com/crystal-ameba/ameba) linter.

> [!WARNING]
> This project is experimental. Rules, names and options can change without notice.

The rules were chosen from an audit of 121 open-source Crystal projects and 58 past security fixes ([summary](https://github.com/crystal-ameba/ameba/pull/875#issuecomment-7445215651)).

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

Prebuilt Ameba binaries do not include these rules. This covers package managers, the Docker image and the GitHub Action.

## Usage

```sh
bin/ameba                                # all rules, security rules included
bin/ameba --only Security                # only the security rules
bin/ameba --only Security/PathTraversal  # one rule
```

## Rules

| Rule | What it flags |
|---|---|
| `ArchiveEntryPath` | Files written under names taken from archive entries |
| `BidiControlCharacter` | Bidirectional control characters in source text |
| `CookieWithoutSecurityFlags` | Cookies created without `secure` or `http_only` |
| `CorsCredentialsWithAnyOrigin` | CORS responses that allow credentials for any origin |
| `EcrUnescapedOutput` | Unescaped values printed in HTML templates |
| `ExceptionDetailsInResponse` | Exception backtraces and messages sent to the client |
| `HtmlStringInterpolation` | Unescaped values put into HTML strings |
| `HttpClientWithoutTimeouts` | HTTP clients that can wait forever |
| `JwtUnverifiedDecode` | Tokens decoded without a pinned algorithm, or with verification off |
| `LowBcryptCost` | A bcrypt cost that is too low for password hashing |
| `OpenRedirect` | Redirects to a target that comes from request data |
| `PathTraversal` | File paths built from request data |
| `PredictableTempFile` | Files created at a guessable path in a shared temp folder |
| `RawHtmlOutput` | Unescaped values written into a page with a raw output helper |
| `RegexInterpolation` | Regular expressions built from an unescaped value |
| `ResponseHeaderInjection` | Request data written into response headers such as `Content-Disposition` |
| `SecretEnvFallback` | Literal fallbacks for secrets read from the environment |
| `SecretFileDefaultPermissions` | Files that may hold a secret, created with default permissions |
| `ServerSideRequestForgery` | Request data used as the address of an outbound HTTP request |
| `ShellCommandInterpolation` | Values interpolated into shell commands |
| `SqlInterpolation` | Values interpolated into SQL strings |
| `StaticFileHandlerListing` | Static file handlers that list directory contents |
| `TimingUnsafeComparison` | Secrets compared with `==` or `!=` |
| `TlsVerificationDisabled` | TLS certificate verification turned off |
| `UnanchoredHostRegex` | Host checks with a pattern that is not anchored |
| `UnboundedRequestBodyRead` | Request body read without a size limit |
| `UnboundedWireAllocation` | Memory allocated with a size read from the input, with no upper bound |
| `UnscopedRecordLookup` | Records loaded by an id from the request with no owner in the query |
| `UnsanitizedMarkdown` | Markdown rendered to HTML without sanitising |
| `WeakCipher` | Ciphers that are weak by design, such as ECB mode or DES |

Every rule has a doc comment in `src/ameba-security/rule/security/` with an unsafe example, the safe replacement, its options and a CWE reference. `bin/ameba --describe Security/PathTraversal` prints it.

## Confidence levels

Each finding has a confidence level. Only high-confidence findings are shown by default.

| Level | Meaning |
|---|---|
| High | The code shape itself is the defect, or untrusted data is seen reaching the dangerous call |
| Medium | Likely risky, but it depends on context the rule cannot see |
| Low | Worth a look during a review |

Request data that went through a method the rule cannot see into is reported one level lower than request data the rule sees directly. The same holds for a method argument, block argument or instance variable that is request data only by its name, such as an argument called `params`: the rule cannot see who passes it.

Ten rules are for audits and are disabled by default. Enable a rule (`Enabled: true`) to use it. `CookieWithoutSecurityFlags`, `RegexInterpolation`, `StaticFileHandlerListing`, `UnanchoredHostRegex`, `UnboundedRequestBodyRead`, `UnboundedWireAllocation` and `UnscopedRecordLookup` then report from medium confidence. `HttpClientWithoutTimeouts`, `PredictableTempFile` and `SecretFileDefaultPermissions` report from low confidence. `ameba --only Security` turns them on too, because `--only` enables every rule it names.

## Configuration

Rules are configured in `.ameba.yml`, like any Ameba rule:

```yaml
Security/PathTraversal:
  MinConfidence: Medium # also show medium-confidence findings
  ExtraSources:         # your own helpers that return request data
    - current_params
    - MyApp::Input.value
```

Out of the box, request data means the usual request objects, such as `params`, `cookies`, `request.headers` and `request.body`. A `String` or untyped parameter of a method with a route annotation counts too, and so do the path parameters and `param` declarations of an action class.

A request, response or context object is known by its type (`HTTP::Server::Context`, `HTTP::Request` and the request types of the supported frameworks) or by its place, such as the block parameter of a route or the parameter of a handler's `call`. A value without a type is known only by the usual names `env`, `context`, `ctx`, `request`, `req` and `response`. Give it a type restriction when it has another name.

Many rules share three option names:

- `ExtraSources`: more calls that return request data.
- `ExtraSinks`: more dangerous calls for the rule to check.
- `Sanitizers`: calls whose result the rule treats as safe. The default is the full list, shown in the rule's YAML example. Your list replaces it, so copy it and edit it to add or remove calls.

Options that hold call names accept a bare name or a class method. `escape` matches `escape(x)` and `conn.escape(x)`. `Process.quote` matches only that call.

## What is not checked

- Spec files, and test, example, sample and benchmark folders. Code under `src` is always checked.
- Code inside macros.
- Values that cross a method or file boundary. `SqlInterpolation` follows a value into methods of the same project, up to three calls deep, when the call can be matched to one method; the other rules follow a value inside one method. From other files they read only declarations, and only two rules use them:
  - `EcrUnescapedOutput` does not report `<%= params.page %>` when the project declares each member `page` as a number or a boolean, such as `property page : Int32`. The template has to print the member itself.
  - `TimingUnsafeComparison` knows a method that returns a `Crypto::Bcrypt::Password` when it is called on its type, such as `Vault.stored(hash)`, or without a receiver. Every method with that name has to return one, and there can be at most 20 of them.

  The finding stays when a dependency or a file in a test, example or sample folder declares the same name. The `spec` folder is not read, so a type that exists only there does not count. Both rules use no declarations when the project root has no `shard.yml`, when a file cannot be read or requires a file outside of the root, and when the project defines `method_missing`. A member that a macro loop declares under a name from a list in another file is not seen. The project files are read from the project root that Ameba uses.
- The order of assignments, except for a plain overwrite. A new value replaces the old one for the later statements of the same block of code. Request data in the old value still counts one level lower, unless the new value is clearly safe: a literal, a number or the result of a sanitizer. After an assignment inside a branch, a loop or a block, both values count. `OpenRedirect` and `ServerSideRequestForgery` look at every value that a local variable gets.
- `SqlInterpolation` skips migration folders. `SecretEnvFallback` skips files named after a development or test environment, such as `development.cr`.

## Responsible use

These rules are made for checking your own code, or code you have permission to review.

If they point to a problem in someone else's project, report it privately to its maintainers, for example with GitHub private vulnerability reporting. Give them time to fix it before you say anything in public.

## Contributing

Issues and pull requests are welcome. A false positive with a small code sample is the most useful report.

## License

MIT. See [LICENSE](LICENSE).
