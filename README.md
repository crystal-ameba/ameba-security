# ameba-security

Security rules for the [Ameba](https://github.com/crystal-ameba/ameba) linter.

> [!WARNING]
> This project is experimental. Rules, names and options can change without notice.

## What you get

11 rules in a `Security` group. They were chosen from an audit of 121 open-source Crystal projects and 58 past security fixes (see [RESEARCH.md](RESEARCH.md)).

Each finding has a confidence level. Only high-confidence findings are shown by default.

## Installation

`ameba-security` is an Ameba extension. It has no command line of its own. You build your own Ameba binary that includes it.

1. Add both shards to `development_dependencies` in your `shard.yml`:

   ```yaml
   development_dependencies:
     ameba:
       github: crystal-ameba/ameba
       version: ~> 1.7.0
     ameba-security:
       github: crystal-ameba/ameba-security
   ```

2. Create `bin/ameba.cr` in your project:

   ```crystal
   require "ameba-security"
   require "ameba/cli"
   ```

3. Add a build target to `shard.yml`:

   ```yaml
   targets:
     ameba:
       main: bin/ameba.cr
   ```

4. Run `shards install`, then `shards build ameba`.

It needs Ameba 1.7 and Crystal 1.19 or newer.

## Usage

```sh
bin/ameba                                              # all rules, security rules included
bin/ameba --only Security                              # only this group
bin/ameba --only Security/ShellCommandInterpolation    # one rule
```

Inline disable comments work as for any Ameba rule:

```crystal
context.verify_mode = OpenSSL::SSL::VerifyMode::NONE # ameba:disable Security/TlsVerificationDisabled
```

## Rules

| Rule | What it flags | Reported by default |
|---|---|---|
| `ArchiveEntryPath` | Files written under names taken from archive entries | Entry name reaches a write call without a path check |
| `EcrUnescapedOutput` | Unescaped values printed in HTML templates | Request data, or a common text field inside an attribute or script |
| `JwtUnverifiedDecode` | Tokens decoded without a pinned algorithm, or with verification off | Decode without a pinned algorithm |
| `PathTraversal` | File paths built from request data | Request data reaching a read, write, delete or send call. Existence and metadata checks are medium |
| `SecretEnvFallback` | Literal fallbacks for secrets read from the environment | A literal as the only fallback |
| `ShellCommandInterpolation` | Values interpolated into shell commands | Request data reaching the command. Other values are medium, a value read from `ENV` is low |
| `SqlQuotedInterpolation` | Values quoted by hand inside SQL strings | Text from request data or typed as a string, and lists from request data or typed as a collection of strings |
| `TimingUnsafeComparison` | Secrets compared with `==` or `!=` | A keyed digest or a request value compared with a secret |
| `TlsVerificationDisabled` | TLS certificate verification turned off | Verification turned off with no condition around it |
| `UnboundedRequestBodyRead` | Request body read without a size limit | Nothing. Medium confidence only |
| `UnboundedWireAllocation` | Memory allocated with a size read from the input, with no upper bound | A size read from the input in the same method |

Measured precision per rule on 121 projects is in [RESEARCH.md](RESEARCH.md), section 6. Some rules are still noisy at the default level.

Every rule has a doc comment with an unsafe example, the safe replacement and its options.

## Confidence levels

| Level | Meaning | Shown by default |
|---|---|---|
| High | The code shape itself is the defect, or untrusted data is seen reaching the dangerous call. | yes |
| Medium | Likely risky, but it depends on context the rule cannot see. | no |
| Low | Audit only. Worth a look during a review. | no |

Lower the bar for one rule in `.ameba.yml`:

```yaml
Security/TimingUnsafeComparison:
  MinConfidence: Medium
```

All rules report with warning severity by default. Set `Severity` per rule in `.ameba.yml`, as for any Ameba rule.

### Audit mode

Run once with `MinConfidence: Medium` to see everything the rules can see. This is the recommended way to review command line tools and build scripts, where no request data exists. Ameba needs the setting per rule:

```yaml
Security/ShellCommandInterpolation:
  MinConfidence: Medium

Security/PathTraversal:
  MinConfidence: Medium
```

## Configuration

Each rule has its own options. The doc comment in `src/ameba-security/rule/security/` shows a YAML example for every rule.

Options that hold call names share one convention. This applies to `Sanitizers`, `ExtraSinks`, `EscapeHelpers`, `SafeHelpers` and `ExtraAllocators`. An entry can be:

- A bare name, such as `escape`. It matches `escape(x)` and `conn.escape(x)`.
- A class method, such as `Process.quote`. It matches only that method.

```yaml
Security/ShellCommandInterpolation:
  Sanitizers:
    - shell_escape      # matches shell_escape(x) and any_object.shell_escape(x)
    - MyApp::Shell.escape # matches only MyApp::Shell.escape(x)
```

## What is not checked

- Spec files, and files under a `spec`, `test`, `tests`, `e2e`, `examples`, `example`, `samples`, `sample`, `bench`, `benchmark` or `benchmarks` folder. Code under `src` is always checked: `src/examples/demo.cr` is in scope, `examples/demo.cr` is not.
- `SqlQuotedInterpolation` also skips files under `migrations`, `migration` and `migrate` folders.
- `SecretEnvFallback` also skips files named `development`, `dev`, `test` or `testing` (any extension, for example `development.cr`).
- Code inside macros.
- Values that cross a method or file boundary. A rule follows a value inside one method. `ShellCommandInterpolation` also looks one step into helper methods of the same file.

## Limits of the extension model

Prebuilt Ameba binaries do not include these rules. This covers package managers, the Docker image and the GitHub Action. Such a binary reports a `# ameba:disable Security/...` comment as `Lint/NonExistentRule`.

Build the binary from `bin/ameba.cr` as shown in the installation steps.

## Research

The audit, its numbers and the reasons behind each rule are in [RESEARCH.md](RESEARCH.md).

## Contributing

Issues and pull requests are welcome. A false positive with a small code sample is the most useful report.

## License

MIT. See [LICENSE](LICENSE).
