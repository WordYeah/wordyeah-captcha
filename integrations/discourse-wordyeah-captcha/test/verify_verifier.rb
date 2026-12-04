# frozen_string_literal: true

require "json"
require "open3"
require "yaml"
require_relative "../lib/wordyeah_captcha/verifier"

class TestRunner
  def initialize
    @passed = 0
    @failed = 0
  end

  def run(name)
    yield
    @passed += 1
    puts "PASS: #{name}"
  rescue StandardError => e
    @failed += 1
    warn "FAIL: #{name} -> #{e.class}: #{e.message}"
  end

  def assert(condition, message = "Assertion failed")
    raise message unless condition
  end

  def assert_equal(expected, actual, message = nil)
    return if expected == actual

    detail = message ? "#{message}: " : ""
    raise "#{detail}expected #{expected.inspect}, got #{actual.inspect}"
  end

  def summary!
    puts "\nSummary: #{@passed} passed, #{@failed} failed"
    exit(1) if @failed > 0
  end
end

class MemoryLogger
  attr_reader :warnings

  def initialize
    @warnings = []
  end

  def warn(msg)
    @warnings << msg.to_s
  end
end

PLUGIN_ROOT = File.expand_path("..", __dir__)
SECRET = "wy_sec_super_sensitive_test_value_987654"
PRIMARY_URL = "https://captcha.wenpai.net/v1/siteverify"
FALLBACK_URL = "https://captcha.wuyan.org/v1/siteverify"

t = TestRunner.new

t.run("primary 200 success verifies cleanly without failover") do
  calls = []
  logger = MemoryLogger.new
  client = lambda do |url, payload, timeout|
    calls << { url: url, payload: payload, timeout: timeout }
    {
      status: 200,
      body: JSON.generate(
        success: true,
        reason: "verified",
        challenge_id: "ch_123",
        hostname: "meta.cyberforums.com"
      )
    }
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    sitekey: "wy_pk_cyberforums",
    logger: logger,
    http_client: client
  )

  res = verifier.verify("valid_token_abc", remote_ip: "203.0.113.10")
  t.assert_equal(true, res[:ok])
  t.assert_equal(false, res[:fail_open])
  t.assert_equal("verified", res[:reason])
  t.assert_equal(:primary, res[:node])
  t.assert_equal(1, calls.length)
  t.assert_equal(PRIMARY_URL, calls[0][:url])
  t.assert_equal(3.0, calls[0][:timeout])
  t.assert_equal(SECRET, calls[0][:payload][:secret])
  t.assert_equal("valid_token_abc", calls[0][:payload][:response])
  t.assert_equal("wy_pk_cyberforums", calls[0][:payload][:sitekey])
  t.assert_equal("203.0.113.10", calls[0][:payload][:remoteip])
  t.assert(logger.warnings.empty?, "expected no warnings on clean primary verify")
end

t.run("invalid or replayed token rejected without failover or fail-open") do
  calls = []
  client = lambda do |url, _payload, _timeout|
    calls << url
    {
      status: 200,
      body: JSON.generate(
        success: false,
        reason: "challenge_replayed_or_unknown",
        "error-codes" => ["timeout-or-duplicate"]
      )
    }
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    fail_open: true,
    http_client: client
  )

  res = verifier.verify("replayed_token_xyz")
  t.assert_equal(false, res[:ok])
  t.assert_equal(false, res[:fail_open])
  t.assert_equal("challenge_replayed_or_unknown", res[:reason])
  t.assert_equal(["timeout-or-duplicate"], res[:error_codes])
  t.assert_equal(1, calls.length, "must not fail over on valid 200 rejection")
end

t.run("empty token rejected normally, allowed only when degraded + fail_open") do
  logger = MemoryLogger.new
  verifier_open = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    fail_open: true,
    logger: logger
  )
  verifier_closed = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    fail_open: false,
    logger: logger
  )

  r1 = verifier_open.verify("   ")
  t.assert_equal(false, r1[:ok])
  t.assert_equal("missing_token", r1[:reason])

  r2 = verifier_open.verify("", degraded: true, degraded_reason: "widget_script_load_failed")
  t.assert_equal(true, r2[:ok])
  t.assert_equal(true, r2[:fail_open])
  t.assert_equal("client_degraded", r2[:reason])

  r3 = verifier_closed.verify("", degraded: true, degraded_reason: "widget_script_load_failed")
  t.assert_equal(false, r3[:ok])
  t.assert_equal("missing_token", r3[:reason])
end

t.run("primary 502 automatically fails over to fallback 200") do
  calls = []
  logger = MemoryLogger.new
  client = lambda do |url, _payload, _timeout|
    calls << url
    if url == PRIMARY_URL
      { status: 502, body: "Bad Gateway" }
    else
      { status: 200, body: JSON.generate(success: true, reason: "verified") }
    end
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    logger: logger,
    http_client: client
  )

  res = verifier.verify("token_failover_502")
  t.assert_equal(true, res[:ok])
  t.assert_equal(false, res[:fail_open])
  t.assert_equal(:fallback, res[:node])
  t.assert_equal([PRIMARY_URL, FALLBACK_URL], calls)
  t.assert_equal(1, logger.warnings.length)
end

t.run("primary timeout automatically fails over to fallback 200") do
  calls = []
  client = lambda do |url, _payload, _timeout|
    calls << url
    raise Net::ReadTimeout, "execution expired" if url == PRIMARY_URL

    { status: 200, body: JSON.generate(success: true, reason: "verified") }
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    http_client: client
  )

  res = verifier.verify("token_failover_timeout")
  t.assert_equal(true, res[:ok])
  t.assert_equal(false, res[:fail_open])
  t.assert_equal(:fallback, res[:node])
  t.assert_equal([PRIMARY_URL, FALLBACK_URL], calls)
end

t.run("both nodes timeout returns Fail-Open when fail_open=true") do
  calls = []
  logger = MemoryLogger.new
  client = lambda do |url, _payload, _timeout|
    calls << url
    raise Net::OpenTimeout, "timed out connecting to #{url}"
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    fail_open: true,
    logger: logger,
    http_client: client
  )

  res = verifier.verify("token_both_timeout_open")
  t.assert_equal(true, res[:ok])
  t.assert_equal(true, res[:fail_open])
  t.assert_equal("upstream_unavailable", res[:reason])
  t.assert_equal([PRIMARY_URL, FALLBACK_URL], calls)
  t.assert(logger.warnings.length >= 2, "expected failover + fail-open warnings")
end

t.run("both nodes timeout returns Fail-Closed when fail_open=false") do
  logger = MemoryLogger.new
  client = lambda do |_url, _payload, _timeout|
    raise Net::ReadTimeout, "read timeout"
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    fail_open: false,
    logger: logger,
    http_client: client
  )

  res = verifier.verify("token_both_timeout_closed")
  t.assert_equal(false, res[:ok])
  t.assert_equal(false, res[:fail_open])
  t.assert_equal("upstream_unavailable", res[:reason])
  t.assert(logger.warnings.any? { |w| w.include?("fail-closed") })
end

t.run("secret is redacted from logs, errors, and inspect output") do
  logger = MemoryLogger.new
  client = lambda do |_url, _payload, _timeout|
    raise StandardError, "upstream rejected secret=#{SECRET} during handshake"
  end

  verifier = WordyeahCaptcha::Verifier.new(
    secret: SECRET,
    fail_open: true,
    logger: logger,
    http_client: client
  )

  verifier.verify("token_redact_check")
  t.assert(!verifier.inspect.include?(SECRET), "inspect leaked secret")
  t.assert(!verifier.to_s.include?(SECRET), "to_s leaked secret")
  t.assert(logger.warnings.any?, "expected warning log entries")
  logger.warnings.each do |line|
    t.assert(!line.include?(SECRET), "warning log leaked secret: #{line}")
    t.assert(line.include?("[REDACTED]"), "expected [REDACTED] marker in warning log")
  end
end

t.run("YAML settings and locale files parse cleanly with secret isolation") do
  settings_path = File.join(PLUGIN_ROOT, "config", "settings.yml")
  settings = YAML.safe_load(File.read(settings_path))
  plugins = settings["plugins"]
  t.assert(plugins.is_a?(Hash), "settings.yml must define plugins map")

  expected_keys = %w[
    wordyeah_captcha_enabled
    wordyeah_captcha_sitekey
    wordyeah_captcha_secret
    wordyeah_captcha_endpoint
    wordyeah_captcha_fallback_endpoint
    wordyeah_captcha_widget_url
    wordyeah_captcha_fallback_widget_url
    wordyeah_captcha_verify_url
    wordyeah_captcha_fallback_verify_url
    wordyeah_captcha_protect_signup
    wordyeah_captcha_fail_open
  ]
  expected_keys.each do |key|
    t.assert(plugins.key?(key), "missing setting #{key}")
  end

  secret_cfg = plugins["wordyeah_captcha_secret"]
  t.assert_equal(true, secret_cfg["secret"], "wordyeah_captcha_secret must set secret: true")
  t.assert(!secret_cfg["client"], "wordyeah_captcha_secret must NEVER set client: true")
  t.assert_equal(true, plugins["wordyeah_captcha_fail_open"]["default"])
  t.assert_equal(true, plugins["wordyeah_captcha_protect_signup"]["default"])

  %w[
    config/locales/server.en.yml
    config/locales/server.zh_CN.yml
    config/locales/client.en.yml
    config/locales/client.zh_CN.yml
  ].each do |rel|
    parsed = YAML.safe_load(File.read(File.join(PLUGIN_ROOT, rel)))
    t.assert(parsed.is_a?(Hash) && !parsed.empty?, "locale #{rel} must be a non-empty YAML map")
  end
end

t.run("frontend initializer passes JS syntax check") do
  js_path = File.join(
    PLUGIN_ROOT,
    "assets",
    "javascripts",
    "discourse",
    "initializers",
    "wordyeah-captcha.js"
  )
  _stdout, stderr, status = Open3.capture3("node", "--check", js_path)
  t.assert(status.success?, "node --check failed: #{stderr}")
end

t.run("governance check: zero em-dashes and zero forbidden buzzwords") do
  forbidden = ["\u2014", "闭环", "赋能", "抓手", "落地", "颗粒度"]
  files = Dir.glob(File.join(PLUGIN_ROOT, "**", "*")).select { |p| File.file?(p) }
  t.assert(files.length >= 10, "expected at least 10 plugin files")

  files.each do |file|
    next if File.expand_path(file) == File.expand_path(__FILE__)

    content = File.read(file, encoding: "UTF-8")
    forbidden.each do |word|
      t.assert(!content.include?(word), "forbidden token #{word.inspect} found in #{file}")
    end
  end
end

t.summary!
