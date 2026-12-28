require "../spec_helper"
require "http"
require "file_utils"
require "openssl"
require "openssl/hmac"
require "crypto/bcrypt/password"
require "crypto/subtle"
require "digest/md5"
require "digest/sha1"
require "digest/sha256"
require "digest/sha512"
require "uuid"
require "ecr"
require "compress/zip"
require "mime"
require "base64"
require "html"
require "log"
require "json"
require "yaml"
require "socket"
require "random/secure"

module DocumentedApi
  alias Rules = Ameba::Rule::Security
  alias Support = Ameba::Security::Support

  alias Signatures = Hash(String, Array(Array(String)))

  record TypeApi, instance : Signatures, klass : Signatures

  macro signatures_of(name, class_side)
    {% type = parse_type(name).resolve %}
    {% type = type.class if class_side %}
    {% definitions = [] of Nil %}
    {% for owner in [type] + type.ancestors %}
      {% definitions = definitions + owner.methods.select { |method| method.visibility == :public || method.name.stringify == "initialize" } %}
    {% end %}
    DocumentedApi.parse_signatures({{ definitions.map { |definition| ([definition.name] + definition.args.map(&.name)).join("\t") }.join("\n") }})
  end

  macro api_index(*names)
    {
      {% for name in names %}
        {{ name }} => TypeApi.new(signatures_of({{ name }}, false), signatures_of({{ name }}, true)),
      {% end %}
    }
  end

  macro top_level_api
    {% definitions = @top_level.methods.select { |method| method.visibility == :public } %}
    TypeApi.new(DocumentedApi.parse_signatures({{ definitions.map { |definition| ([definition.name] + definition.args.map(&.name)).join("\t") }.join("\n") }}), Signatures.new)
  end

  macro enum_values(*names)
    {
      {% for name in names %}
        {{ name }} => {
          {% for member in parse_type(name).resolve.constants %}
            {{ member.stringify }} => {{ parse_type(name).resolve }}::{{ member }}.value.to_i64,
          {% end %}
        } of String => Int64,
      {% end %}
    }
  end

  macro methods_of(constant, receiver = nil, instance = true)
    DocumentedApi::MethodList.new({{ constant.stringify }}.lchop("Rules::"), DocumentedApi.texts({{ constant }}), {{ receiver }}, {{ instance }})
  end

  macro types_of(constant)
    DocumentedApi::TypeList.new({{ constant.stringify }}.lchop("Rules::"), DocumentedApi.texts({{ constant }}))
  end

  TOP_LEVEL = "(top level)"

  API = api_index(
    "File", "File::Permissions", "Dir", "FileUtils", "Path", "IO", "IO::Memory", "IO::Sized", "IO::ByteFormat", "IO::ByteFormat::BigEndian",
    "IO::ByteFormat::LittleEndian", "IO::ByteFormat::NetworkEndian", "IO::ByteFormat::SystemEndian", "IO::ARGF",
    "IO::FileDescriptor", "HTTP", "HTTP::Client", "HTTP::Cookie", "HTTP::Cookies", "HTTP::Headers", "HTTP::Params",
    "HTTP::Request", "HTTP::Server", "HTTP::Server::Context", "HTTP::Server::Response", "HTTP::StaticFileHandler",
    "HTTP::Handler", "HTTP::FormData", "HTTP::FormData::Part", "URI", "URI::Params", "UUID", "Time", "Regex",
    "Regex::MatchData", "Process", "ENV", "Math", "OpenSSL::Cipher", "OpenSSL::HMAC", "OpenSSL::Digest",
    "OpenSSL::SSL::Context", "OpenSSL::SSL::Context::Client", "OpenSSL::SSL::Context::Server", "Digest::MD5",
    "Digest::SHA1", "Digest::SHA256", "Digest::SHA512", "Crypto::Bcrypt", "Crypto::Bcrypt::Password", "Crypto::Subtle",
    "MIME", "HTML", "Base64", "Compress::Zip::Reader", "Compress::Zip::File", "Compress::Zip::Reader::Entry",
    "Compress::Zip::File::Entry", "Random::Secure", "Exception", "Log", "UNIXServer", "String", "Array", "Hash", "Set",
    "Slice", "Bytes", "Deque", "StaticArray", "Tuple", "Pointer", "Enumerable", "Indexable", "Comparable", "Object", "Nil", "Int", "Number", "Float",
    "Bool", "Iterator", "JSON::Any", "YAML::Any", "Int8", "Int16", "Int32", "Int64", "Int128", "UInt8", "UInt16",
    "UInt32", "UInt64", "UInt128", "Float32", "Float64"
  )
  TOP_LEVEL_API = top_level_api
  ENUMS         = enum_values("File::Permissions", "Regex::Options", "OpenSSL::SSL::VerifyMode")

  COMPILER_BUILT_INS = %w[nil?]

  CONSTANT_RECEIVERS = {"ARGF" => "IO::ARGF", "STDERR" => "IO::FileDescriptor", "STDOUT" => "IO::FileDescriptor"}

  LIBRARY_RECEIVERS = {
    "Kemal"            => "kemal",
    "Amber"            => "amber",
    "Lucky"            => "lucky",
    "Marten"           => "marten",
    "Athena"           => "athena",
    "ATH"              => "athena",
    "ATHA"             => "athena",
    "ARTA"             => "athena",
    "AHTTP"            => "athena",
    "Grip"             => "grip",
    "AC"               => "action-controller",
    "ActionController" => "action-controller",
    "Halite"           => "halite",
    "Crest"            => "crest",
    "Sanitize"         => "sanitize",
    "Markd"            => "markd",
    "DB"               => "crystal-db",
    "JWT"              => "jwt",
    "Crystar"          => "crystar",
  }

  record MethodList, label : String, entries : Array(String), receiver : String?, instance : Bool

  record TypeList, label : String, names : Array(String)

  record ArgumentSpec, label : String, call : String, names : Array(String), position : Int32?

  record Problem, label : String, entry : String, reason : String do
    def to_s(io : IO) : Nil
      io << label << ": " << entry << " " << reason
    end
  end

  def self.parse_signatures(table : String) : Signatures
    table.each_line.each_with_object(Signatures.new) do |line, signatures|
      name, *arguments = line.split('\t')
      (signatures[name] ||= Array(Array(String)).new) << arguments
    end
  end

  def self.texts(entries : Array(String)) : Array(String)
    entries
  end

  def self.texts(entry : String) : Array(String)
    [entry]
  end

  def self.texts(entries : Flow::CallPatternSet) : Array(String)
    entries.flat_map { |pattern| texts(pattern) }
  end

  def self.texts(pattern : Flow::CallPattern) : Array(String)
    return ["##{pattern.name}"] if pattern.any_receiver?

    receiver = pattern.receiver
    [receiver ? "#{receiver.join("::")}.#{pattern.name}" : pattern.name]
  end

  def self.texts(entries : Hash) : Array(String)
    entries.keys.flat_map { |key| texts(key) }
  end

  def self.texts(entries : Array(Support::FileCalls::Entry)) : Array(String)
    entries.map(&.name)
  end

  def self.texts(names : Array(Rules::ArchiveEntryPath::Reader)) : Array(String)
    names.map(&.type_name)
  end

  def self.texts(key : Flow::CallPattern | String) : Array(String)
    key.is_a?(String) ? [key] : texts(key)
  end

  def self.split(text : String) : {String?, Bool, String}
    return {nil, true, text.lchop('#')} if text.starts_with?('#')

    marker = text.index('#') || text.rindex('.')
    return {nil, true, text} unless marker

    {text[0...marker], text[marker] == '#', text[(marker + 1)..]}
  end

  def self.library?(type : String) : Bool
    LIBRARY_RECEIVERS.has_key?(type.split("::").first)
  end

  def self.signatures(type : String, instance : Bool) : Signatures?
    return TOP_LEVEL_API.instance if type == TOP_LEVEL

    receiver = CONSTANT_RECEIVERS[type]?
    api = API[receiver || type]?
    return unless api

    instance || receiver ? api.instance : api.klass
  end

  def self.overloads(type : String, instance : Bool, method : String) : Array(Array(String))?
    table = signatures(type, instance)
    return unless table

    found = table[method]? || Array(Array(String)).new
    found += signatures(type, true).try(&.[]?("initialize")) || Array(Array(String)).new if method == "new" && !instance
    found.empty? ? nil : found
  end

  def self.any_method?(method : String) : Bool
    method.in?(COMPILER_BUILT_INS) || (API.values + [TOP_LEVEL_API]).any? { |api| api.instance.has_key?(method) || api.klass.has_key?(method) }
  end

  def self.method_problem(list : MethodList, entry : String) : Problem?
    written_type, instance, method = split(entry)
    type = written_type || list.receiver
    instance = list.instance if written_type.nil?
    return if type && library?(type)
    return any_method?(method) ? nil : unknown_method(list, entry) unless type
    return if method.in?(COMPILER_BUILT_INS)
    return missing_type(list, entry, type) unless signatures(type, instance)
    return if overloads(type, instance, method)

    Problem.new(list.label, entry, "is not a method on #{type}#{instance ? '#' : '.'}")
  end

  def self.unknown_method(list : MethodList, entry : String) : Problem
    Problem.new(list.label, entry, "is not a method of any indexed type")
  end

  def self.missing_type(list : MethodList, entry : String, type : String) : Problem
    Problem.new(list.label, entry, "names the type #{type}, which is neither indexed nor a library receiver")
  end

  def self.type_problem(list : TypeList, name : String) : Problem?
    return if library?(name) || API.has_key?(name) || CONSTANT_RECEIVERS.has_key?(name)

    Problem.new(list.label, name, "is not an indexed standard library type")
  end

  def self.argument_problem(spec : ArgumentSpec) : Problem?
    type, instance, method = split(spec.call)
    return if type.nil? || library?(type)
    return Problem.new(spec.label, spec.call, "has no signature") unless found = overloads(type, instance, method)
    return if found.any? { |arguments| argument_at?(arguments, spec) }

    Problem.new(spec.label, spec.call, "has no argument #{describe(spec)}; the overloads are #{found.inspect}")
  end

  def self.argument_at?(arguments : Array(String), spec : ArgumentSpec) : Bool
    position = spec.position
    return arguments.any?(&.in?(spec.names)) unless position
    return arguments.size > position if spec.names.empty?

    arguments[position]?.in?(spec.names)
  end

  def self.describe(spec : ArgumentSpec) : String
    names = spec.names.empty? ? "" : spec.names.join(" or ")
    spec.position ? "#{names} at position #{spec.position}" : names
  end

  def self.enum_problem(label : String, enum_name : String, member : String, value : Int64? = nil) : Problem?
    found = ENUMS[enum_name]?.try(&.[]?(member))
    return Problem.new(label, "#{enum_name}::#{member}", "is not a member of #{enum_name}") unless found
    return if value.nil? || value == found

    Problem.new(label, "#{enum_name}::#{member}", "is #{found.to_s(8)} in octal, the rule says #{value.to_s(8)}")
  end

  def self.constructor_calls(types : Array(String)) : Array(String)
    types.map { |type| "#{type}.new" }
  end

  METHOD_LISTS = [
    methods_of(Rules::ShellCommandInterpolation::SHELL_FUNCTIONS, TOP_LEVEL),
    methods_of(Rules::ShellCommandInterpolation::SHELL_PROCESSES),
    methods_of(Rules::ShellCommandInterpolation::PROCESS_CALLS),
    methods_of(Rules::ShellCommandInterpolation.new.sanitizers),
    methods_of(Rules::ShellCommandInterpolation::ENV_READERS, "ENV", false),
    methods_of(Rules::UnanchoredHostRegex::MATCH_CALLS),
    methods_of(Rules::UnanchoredHostRegex::HOST_ACCESSORS),
    methods_of(Support::RequestData::HEADER_LOOKUPS, "HTTP::Headers"),
    methods_of(Rules::UnanchoredHostRegex::INDEX_CALLS),
    methods_of(Rules::UnanchoredHostRegex::NON_HOST_MEMBERS, "HTTP::Request"),
    methods_of(Rules::UnanchoredHostRegex::PASS_THROUGH),
    methods_of(Rules::RegexInterpolation::SAFE_CALLS),
    methods_of(Rules::RegexInterpolation::ESCAPE_CALLS),
    methods_of(Rules::RegexInterpolation::PASS_THROUGH),
    methods_of(Support::PathChecks::EXPANDERS),
    methods_of(Support::PathChecks::ROOT_EXPANDERS),
    methods_of(Support::PathChecks::PASS_THROUGH),
    methods_of(Support::PathChecks::ARGUMENT_METHODS),
    methods_of(Support::PathChecks::BUILDERS),
    methods_of(Support::PathChecks::CONSTRUCTORS),
    methods_of(Support::PathChecks::BASE_NAMES, "Path"),
    methods_of(Support::PathChecks::DEFAULT_SANITIZERS - Support::PathChecks::UPLOAD_MEMBERS, "Path"),
    methods_of(Support::CheckedValues::MEMBER_METHOD),
    methods_of(Support::CheckedValues::LIST_METHODS),
    methods_of(Support::CheckedValues::PATTERN_METHODS),
    methods_of(Support::CheckedValues::ELEMENT_METHODS),
    methods_of(Support::CheckedValues::NUMBER_METHODS),
    methods_of(Support::CheckedValues::TEXT_CONVERSION),
    methods_of(Rules::UnboundedWireAllocation::NARROW_READS, "IO"),
    methods_of(Rules::UnboundedWireAllocation::TEXT_READS, "IO"),
    methods_of(Rules::UnboundedWireAllocation::FILL_METHODS, "IO"),
    methods_of(Rules::UnboundedWireAllocation::SIZE_METHODS),
    methods_of(Rules::UnboundedWireAllocation::SANITIZERS),
    methods_of(Rules::UnboundedWireAllocation::READ_STRING, "IO"),
    methods_of(Rules::UnboundedWireAllocation::READ_BYTES, "IO"),
    methods_of(Rules::UnboundedWireAllocation::MALLOC_METHOD, "Pointer", false),
    methods_of(Rules::UnboundedWireAllocation::DECODE_METHOD, "IO::ByteFormat::BigEndian", false),
    methods_of(Rules::UnboundedWireAllocation::FROM_IO_METHOD, "Int", false),
    MethodList.new("UnboundedWireAllocation::NEW_TYPES", constructor_calls(Rules::UnboundedWireAllocation::NEW_TYPES), nil, true),
    methods_of(Support::HtmlSafety::URL_ENCODERS),
    methods_of(Support::HtmlSafety::PASS_THROUGH),
    methods_of(Support::HtmlSafety::STDLIB_RAW_MEMBERS, "HTTP::Request"),
    methods_of(Support::HtmlSafety::HEADERS_MEMBER, "HTTP::Request"),
    methods_of(Support::HtmlSafety::VALUE_GETTERS),
    methods_of(Support::HtmlSafety::PARAMETER_SETS, "HTTP::Request"),
    methods_of(Support::HtmlSafety::QUERY_MEMBER, "HTTP::Request"),
    methods_of(Support::HtmlSafety::SET_COPIES, "HTTP::Params"),
    methods_of(Rules::OpenRedirect::STDLIB_PATH_MEMBERS, "HTTP::Request"),
    methods_of(Rules::OpenRedirect::CHECK_METHODS),
    methods_of(Rules::OpenRedirect::NEGATED_MATCH),
    methods_of(Rules::OpenRedirect::PARSE_CALL),
    methods_of(Rules::OpenRedirect::PARSED_MEMBERS, "URI"),
    methods_of(Rules::SecretFileDefaultPermissions::PATH_COMPOSITIONS),
    methods_of(Rules::SecretFileDefaultPermissions::PATH_CONSTRUCTORS, "Path", false),
    methods_of(Rules::SecretFileDefaultPermissions::JOIN),
    methods_of(Rules::PredictableTempFile::TEMPNAME),
    methods_of(Rules::PredictableTempFile::TEMPDIR),
    methods_of(Rules::PredictableTempFile::MKDIR),
    methods_of(Rules::PredictableTempFile::SOCKET_SERVER),
    methods_of(Rules::PredictableTempFile::RANDOM_UUID),
    methods_of(Rules::PredictableTempFile::UNSHARED_CREATORS),
    methods_of(Rules::PredictableTempFile::FIXED_ONLY),
    methods_of(Rules::PredictableTempFile::PATH_OPERATORS),
    methods_of(Rules::UnsanitizedMarkdown::FILE_READS),
    methods_of(Rules::UnsanitizedMarkdown.new.sanitizers),
    methods_of(Rules::UnboundedRequestBodyRead::FULL_READS, "IO"),
    methods_of(Rules::UnboundedRequestBodyRead::COPY_CALL),
    methods_of(Rules::UnboundedRequestBodyRead::PASS_THROUGH),
    methods_of(Rules::UnboundedRequestBodyRead::LENGTH_COMPARISONS),
    methods_of(Rules::UnboundedRequestBodyRead::LENGTH_METHOD, "HTTP::Request"),
    methods_of(Rules::UnboundedRequestBodyRead::BODY_METHOD, "HTTP::Request"),
    methods_of(Rules::ServerSideRequestForgery::ADDRESS_FIRST),
    methods_of(Rules::ServerSideRequestForgery::ADDRESS_SECOND),
    methods_of(Rules::ServerSideRequestForgery::NEW_CALL),
    methods_of(Rules::ServerSideRequestForgery::URI_NEW),
    methods_of(Rules::ServerSideRequestForgery::HOST_METHOD, "URI"),
    methods_of(Rules::ServerSideRequestForgery::PARSE_CALL),
    methods_of(Rules::ServerSideRequestForgery::STRING_CONVERSION, "String"),
    methods_of(Rules::ResponseHeaderInjection::CONTENT_TYPE_SETTER, "HTTP::Server::Response"),
    methods_of(Rules::ResponseHeaderInjection::UNWRAPPED_METHODS),
    methods_of(Rules::ResponseHeaderInjection.new.sanitizers),
    methods_of(Rules::ResponseHeaderInjection::MIME_ENCODERS),
    methods_of(Rules::ResponseHeaderInjection::TIME_CONSTRUCTORS, "Time", false),
    methods_of(Rules::ResponseHeaderInjection::TIME_FORMATTERS, "Time"),
    methods_of(Rules::ResponseHeaderInjection::TIME_FORMAT_METHOD, "Time"),
    methods_of(Rules::ResponseHeaderInjection::HTTP_TIME_FORMATTER),
    methods_of(Support::HeaderWrites::SINGLE_METHODS, "HTTP::Headers"),
    methods_of(Support::HeaderWrites::MERGE_METHOD, "HTTP::Headers"),
    methods_of(Support::HeaderWrites::HEADERS, "HTTP::Server::Response"),
    methods_of(Rules::TimingUnsafeComparison::COMPARISONS),
    methods_of(Rules::TimingUnsafeComparison::SAFE_CALL),
    methods_of(Support::BcryptPassword::CONSTRUCTORS),
    methods_of(Rules::TimingUnsafeComparison::KEYED_DIGESTS),
    methods_of(Rules::TimingUnsafeComparison::ENCODERS),
    methods_of(Rules::TimingUnsafeComparison::HEX_STRING, "Slice"),
    methods_of(Rules::TimingUnsafeComparison::DIGEST_METHODS, "Digest::SHA256", false),
    methods_of(Rules::TimingUnsafeComparison::DIGEST_FINALIZERS, "Digest::SHA256"),
    methods_of(Rules::TimingUnsafeComparison::DIGEST_UPDATERS, "Digest::SHA256"),
    methods_of(Rules::TimingUnsafeComparison::DIGEST_CONSTRUCTOR, "Digest::SHA256", false),
    methods_of(Rules::TimingUnsafeComparison::INDEX_METHODS, "ENV", false),
    methods_of(Rules::TimingUnsafeComparison::PASSTHROUGH),
    methods_of(Rules::TimingUnsafeComparison::ENV_READERS, "ENV", false),
    methods_of(Rules::TimingUnsafeComparison::COMPARISON_OPERATOR_DEF),
    methods_of(Rules::TlsVerificationDisabled::VERIFY_MODE_SETTER, "OpenSSL::SSL::Context"),
    methods_of(Rules::TlsVerificationDisabled::INSECURE_CALL, "OpenSSL::SSL::Context::Client", false),
    methods_of(Rules::TlsVerificationDisabled::FROM_HASH, "OpenSSL::SSL::Context::Client", false),
    methods_of(Rules::TlsVerificationDisabled::COMPARISONS),
    methods_of(Rules::HttpClientWithoutTimeouts::CLIENT_VERBS, "HTTP::Client", false),
    methods_of(Rules::HttpClientWithoutTimeouts::REQUIRED_SETTERS, "HTTP::Client"),
    methods_of(Rules::ExceptionDetailsInResponse::BACKTRACE_METHODS, "Exception"),
    methods_of(Rules::ExceptionDetailsInResponse::MESSAGE_METHODS, "Exception"),
    methods_of(Rules::ExceptionDetailsInResponse::WRITE_METHODS, "IO"),
    methods_of(Rules::ExceptionDetailsInResponse::LOG_FACTORY, "Log", false),
    methods_of(Rules::ExceptionDetailsInResponse::JSON_METHOD),
    methods_of(Rules::CookieWithoutSecurityFlags::COOKIE_CONSTRUCTOR),
    methods_of(Rules::CookieWithoutSecurityFlags::COOKIES, "HTTP::Server::Response"),
    methods_of(Rules::CookieWithoutSecurityFlags::STORE, "HTTP::Cookies"),
    methods_of(Rules::StaticFileHandlerListing::CONSTRUCTOR, Rules::StaticFileHandlerListing::HANDLER_TYPE, false),
    methods_of(Rules::WeakCipher::CIPHER_CONSTRUCTOR),
    methods_of(Rules::SecretEnvFallback::FETCH, "ENV", false),
    methods_of(Rules::SecretEnvFallback::COMPARISONS),
    methods_of(Support::FileCalls::ENTRIES),
    methods_of(Rules::ArchiveEntryPath::EntryName::CREATORS, "Compress::Zip::Reader", false),
    methods_of(Rules::ArchiveEntryPath::EntryName::CREATORS, "Compress::Zip::File", false),
    methods_of(Rules::ArchiveEntryPath::EntryName::ENTRY_LOOP, "Compress::Zip::Reader"),
    methods_of(Rules::ArchiveEntryPath::EntryName::ENTRY_NEXT, "Compress::Zip::Reader"),
    methods_of(Rules::ArchiveEntryPath::EntryName::ENTRY_LIST, "Compress::Zip::File"),
    MethodList.new("ArchiveEntryPath::Reader::ZipReader#name_method", [Rules::ArchiveEntryPath::Reader::ZipReader.name_method], "Compress::Zip::Reader::Entry", true),
    MethodList.new("ArchiveEntryPath::Reader::ZipFile#name_method", [Rules::ArchiveEntryPath::Reader::ZipFile.name_method], "Compress::Zip::File::Entry", true),
    cookie_setters,
    methods_of(Flow::Frame::INDEX_METHODS),
    methods_of(Flow::Tracer::NEUTRAL_METHODS),
    methods_of(Flow::Tracer::SCALAR_READS, "JSON::Any"),
    methods_of(Flow::Tracer::SCALAR_READS, "YAML::Any"),
    methods_of(Rules::EcrUnescapedOutput::PLAIN_METHODS),
    methods_of(Flow::Tracer::REPLACEMENT_METHODS),
    methods_of(Flow::Tracer::ARGUMENT_METHODS),
    methods_of(Flow::Tracer::LOOKUP_METHODS),
    methods_of(Flow::Tracer::BLOCK_VALUE_METHODS),
    methods_of(Flow::Tracer::SELECTING_METHODS),
    methods_of(Flow::ValueChecks::CHECK_METHODS),
    methods_of(Flow::RequestSource::STDLIB_REQUEST_MEMBERS, "HTTP::Request"),
    methods_of(Flow::RequestSource::FORM_PART_MEMBERS, "HTTP::FormData::Part"),
    methods_of(Flow::RequestSource::FORM_PARSE),
    methods_of(Flow::Roots::REQUEST_MEMBER, "HTTP::Server::Context"),
    methods_of(Flow::Roots::RESPONSE_MEMBER, "HTTP::Server::Context"),
    methods_of(Flow::Roots::HANDLER_METHOD, "HTTP::Handler"),
    methods_of(Flow::Roots::SERVER_BUILDER, Flow::Roots::SERVER_TYPE, false),
    methods_of(Flow::FORMAT_FUNCTION, TOP_LEVEL),
    methods_of(Flow::JOIN_METHOD),
    methods_of(Flow::CONCATENATION_OPERATOR),
    methods_of(Flow::FORMAT_OPERATOR),
  ]

  TYPE_LISTS = [
    types_of(Rules::UnboundedWireAllocation::ALLOCATION_TYPES),
    types_of(Rules::UnboundedWireAllocation::WIDE_INTEGERS),
    types_of(Rules::UnboundedWireAllocation::NARROW_INTEGERS),
    types_of(Rules::UnboundedWireAllocation::BYTE_FORMATS),
    types_of(Rules::UnboundedWireAllocation::STRING_TYPE),
    types_of(Rules::UnboundedWireAllocation::ARRAY_TYPE),
    types_of(Rules::UnboundedWireAllocation::POINTER_TYPE),
    types_of(Rules::UnanchoredHostRegex::REGEX_CLASS),
    types_of(Rules::RegexInterpolation::REGEX_CLASS),
    types_of(Rules::OpenRedirect::PASS_THROUGH_CONSTANTS),
    types_of(Rules::SecretFileDefaultPermissions::PERMISSIONS_TYPE),
    types_of(Rules::SecretFileDefaultPermissions::PATH_TYPE),
    types_of(Rules::PredictableTempFile::SECURE_RANDOM),
    types_of(Rules::TimingUnsafeComparison::DIGEST_TYPES),
    types_of(Support::BcryptPassword::TYPE),
    types_of(Support::BcryptPassword::NIL_TYPE),
    types_of(Rules::TlsVerificationDisabled::CLIENT_CONTEXT),
    types_of(Rules::TlsVerificationDisabled::SERVER_CONTEXT),
    types_of(Rules::HttpClientWithoutTimeouts::CLIENT_CLASS),
    types_of(Rules::StaticFileHandlerListing::HANDLER_TYPE),
    types_of(Rules::CookieWithoutSecurityFlags::COOKIE_TYPE),
    types_of(Rules::ExceptionDetailsInResponse::CATCH_ALL_TYPE),
    types_of(Rules::ExceptionDetailsInResponse::LOG_TYPE),
    types_of(Rules::ExceptionDetailsInResponse::STANDARD_STREAMS),
    types_of(Rules::ResponseHeaderInjection::TIME_TYPE),
    types_of(Rules::ArchiveEntryPath::Reader.values),
    types_of(Support::FileCalls::ENTRIES.map(&.type).uniq!),
    types_of(Flow::RequestTypes::SCALARS),
    types_of(Flow::RequestTypes::SEQUENCES),
    types_of(Flow::RequestTypes::TEXT),
    types_of(Flow::Roots::CONTEXT_TYPES),
    types_of(Flow::Roots::REQUEST_TYPES),
    types_of(Flow::Roots::RESPONSE_TYPES),
    types_of(Flow::Roots::HANDLER_ANCESTORS),
    types_of(Flow::Roots::SERVER_TYPE),
  ]

  def self.cookie_specs : Array(ArgumentSpec)
    label = "CookieWithoutSecurityFlags"
    flags = Rules::CookieWithoutSecurityFlags::FLAG_POSITIONS.map do |flag, position|
      ArgumentSpec.new("#{label}::FLAG_POSITIONS", "HTTP::Cookie.new", [flag], position)
    end
    flags + [
      ArgumentSpec.new("#{label}::NAME_POSITION", "HTTP::Cookie.new", [Rules::CookieWithoutSecurityFlags::NAME_ARGUMENT], Rules::CookieWithoutSecurityFlags::NAME_POSITION),
      ArgumentSpec.new("#{label}::VALUE_POSITION", "HTTP::Cookie.new", [Rules::CookieWithoutSecurityFlags::VALUE_ARGUMENT], Rules::CookieWithoutSecurityFlags::VALUE_POSITION),
    ]
  end

  def self.cookie_setters : MethodList
    flags = Rules::CookieWithoutSecurityFlags::FLAG_POSITIONS.keys
    MethodList.new("CookieWithoutSecurityFlags::FLAG_POSITIONS setters", flags.map { |flag| "HTTP::Cookie##{flag}=" }, nil, true)
  end

  def self.handler_specs : Array(ArgumentSpec)
    call = "#{Rules::StaticFileHandlerListing::HANDLER_TYPE}.new"
    [ArgumentSpec.new("StaticFileHandlerListing::LISTING_POSITION", call, [Rules::StaticFileHandlerListing::LISTING_ARGUMENT], Rules::StaticFileHandlerListing::LISTING_POSITION)]
  end

  def self.bcrypt_specs : Array(ArgumentSpec)
    Rules::LowBcryptCost::COST_CALLS.map do |pattern, position|
      ArgumentSpec.new("LowBcryptCost::COST_CALLS", texts(pattern).first, [Rules::LowBcryptCost::COST_ARGUMENT], position)
    end
  end

  def self.permission_specs : Array(ArgumentSpec)
    Rules::SecretFileDefaultPermissions::SINKS.flat_map do |sink|
      call = texts(sink.pattern).first
      specs = [ArgumentSpec.new("SecretFileDefaultPermissions::SINKS", call, [sink.permission], sink.position)]
      mode_position = sink.mode_position
      mode_position ? specs << ArgumentSpec.new("SecretFileDefaultPermissions::SINKS mode", call, [Rules::SecretFileDefaultPermissions::MODE_ARG], mode_position) : specs
    end
  end

  def self.file_call_specs : Array(ArgumentSpec)
    paths = Support::FileCalls::ENTRIES.flat_map do |entry|
      entry.params.map { |param| ArgumentSpec.new("FileCalls::ENTRIES", entry.name, param.names, param.position) }
    end
    modes = Support::FileCalls::ENTRIES.select(&.moded).map do |entry|
      ArgumentSpec.new("FileCalls::MODE_POSITION", entry.name, [Support::FileCalls::MODE_ARGUMENT], Support::FileCalls::MODE_POSITION)
    end
    paths + modes
  end

  def self.temp_file_specs : Array(ArgumentSpec)
    label = "PredictableTempFile"
    [
      ArgumentSpec.new("#{label}::MODE_POSITION", "Dir.mkdir", [Rules::PredictableTempFile::MODE_ARG], Rules::PredictableTempFile::MODE_POSITION),
      ArgumentSpec.new("#{label}::PRIVATE_DIR_ARG", "File.tempfile", [Rules::PredictableTempFile::PRIVATE_DIR_ARG], nil),
      ArgumentSpec.new("#{label}::RANDOM_ARG", "UUID.random", [Rules::PredictableTempFile::RANDOM_ARG], nil),
    ]
  end

  def self.request_specs : Array(ArgumentSpec)
    [
      ArgumentSpec.new("UnboundedRequestBodyRead::COPY_ARGUMENTS", "IO.copy", Array(String).new, Rules::UnboundedRequestBodyRead::COPY_ARGUMENTS - 1),
      ArgumentSpec.new("UnboundedRequestBodyRead::LIMIT_ARGUMENT", "IO.copy", [Rules::UnboundedRequestBodyRead::LIMIT_ARGUMENT], nil),
      ArgumentSpec.new("WeakCipher::NAME_ARGUMENT", "OpenSSL::Cipher.new", [Rules::WeakCipher::NAME_ARGUMENT], 0),
    ]
  end

  def self.address_specs : Array(ArgumentSpec)
    names = Rules::ServerSideRequestForgery::ADDRESS_NAMES
    first = texts(Rules::ServerSideRequestForgery::ADDRESS_FIRST).map { |call| ArgumentSpec.new("ServerSideRequestForgery::ADDRESS_FIRST", call, names, 0) }
    second = texts(Rules::ServerSideRequestForgery::ADDRESS_SECOND).map { |call| ArgumentSpec.new("ServerSideRequestForgery::ADDRESS_SECOND", call, names, 1) }
    new_call = ArgumentSpec.new("ServerSideRequestForgery::NEW_NAMES", "HTTP::Client.new", Rules::ServerSideRequestForgery::NEW_NAMES, 0)
    uri_new = Rules::ServerSideRequestForgery::URI_HOST_NAMES.map_with_index { |name, index| ArgumentSpec.new("ServerSideRequestForgery::URI_HOST_NAMES", "URI.new", [name], index) }
    first + second + uri_new << new_call
  end

  def self.argument_specs : Array(ArgumentSpec)
    cookie_specs + handler_specs + bcrypt_specs + permission_specs + file_call_specs + temp_file_specs + request_specs + address_specs
  end

  def self.enum_problems : Array(Problem)
    permission_bits = Rules::SecretFileDefaultPermissions::PERMISSION_BITS.compact_map do |member, value|
      enum_problem("SecretFileDefaultPermissions::PERMISSION_BITS", "File::Permissions", member, value.to_i64)
    end
    permission_bits + [
      enum_problem("UnanchoredHostRegex::MULTILINE_OPTION", "Regex::Options", Rules::UnanchoredHostRegex::MULTILINE_OPTION),
      enum_problem("TlsVerificationDisabled::VERIFY_NONE", "OpenSSL::SSL::VerifyMode", Rules::TlsVerificationDisabled::VERIFY_NONE.split("::").last),
    ].compact
  end

  ARGUMENT_SPECS = argument_specs

  def self.method_problems(list : MethodList) : Array(Problem)
    list.entries.compact_map { |entry| method_problem(list, entry) }
  end

  def self.type_problems(list : TypeList) : Array(Problem)
    list.names.compact_map { |name| type_problem(list, name) }
  end

  def self.argument_problems(specs : Array(ArgumentSpec)) : Array(Problem)
    specs.compact_map { |spec| argument_problem(spec) }
  end
end

describe "documented standard library API" do
  describe "the index" do
    it "finds known class methods" do
      DocumentedApi.overloads("File", false, "join").should_not be_nil
      DocumentedApi.overloads("FileUtils", false, "cp_r").should_not be_nil
    end

    it "finds known instance methods" do
      DocumentedApi.overloads("HTTP::Request", true, "path").should_not be_nil
      DocumentedApi.overloads("Path", true, "basename").should_not be_nil
    end

    it "finds a constructor through initialize" do
      DocumentedApi.overloads("HTTP::Cookie", false, "new").should_not be_nil
    end

    it "does not find a name that does not exist" do
      DocumentedApi.overloads("Path", true, "extname").should be_nil
      DocumentedApi.overloads("File", true, "join").should be_nil
    end

    it "does not find a private method" do
      DocumentedApi.overloads("HTTP::Cookie", true, "validate_name").should be_nil
    end

    it "does not accept an argument at the wrong position" do
      wrong = DocumentedApi::ArgumentSpec.new("test", "HTTP::Cookie.new", ["secure"], 4)
      DocumentedApi.argument_problem(wrong).should_not be_nil
    end
  end

  describe "method lists" do
    DocumentedApi::METHOD_LISTS.each do |list|
      it "has every entry of #{list.label}" do
        DocumentedApi.method_problems(list).map(&.to_s).should be_empty
      end
    end
  end

  describe "type lists" do
    DocumentedApi::TYPE_LISTS.each do |list|
      it "has every type of #{list.label}" do
        DocumentedApi.type_problems(list).map(&.to_s).should be_empty
      end
    end
  end

  describe "argument positions" do
    DocumentedApi::ARGUMENT_SPECS.group_by(&.label).each do |label, specs|
      it "matches the signatures for #{label}" do
        DocumentedApi.argument_problems(specs).map(&.to_s).should be_empty
      end
    end
  end

  describe "enum members" do
    it "exist with the values the rules use" do
      DocumentedApi.enum_problems.map(&.to_s).should be_empty
    end
  end
end
