# frozen_string_literal: true

require "json"
require "net/http"
require "openssl"
require "timeout"
require "uri"

module WordyeahCaptcha
  class Verifier
    DEFAULT_VERIFY_URL = "https://captcha.wenpai.net/v1/siteverify"
    DEFAULT_FALLBACK_VERIFY_URL = "https://captcha.wuyan.org/v1/siteverify"
    DEFAULT_TIMEOUT_SECONDS = 3

    RETRYABLE_ERRORS = [
      Timeout::Error,
      Net::OpenTimeout,
      Net::ReadTimeout,
      SocketError,
      IOError,
      EOFError,
      OpenSSL::SSL::SSLError,
      Errno::ECONNREFUSED,
      Errno::ECONNRESET,
      Errno::EHOSTUNREACH,
      Errno::ENETUNREACH,
      Errno::ETIMEDOUT
    ].freeze

    attr_reader :verify_url, :fallback_verify_url, :sitekey, :timeout_seconds, :fail_open

    def initialize(
      secret:,
      verify_url: DEFAULT_VERIFY_URL,
      fallback_verify_url: DEFAULT_FALLBACK_VERIFY_URL,
      sitekey: nil,
      timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
      fail_open: true,
      logger: nil,
      http_client: nil
    )
      @secret = secret.to_s.strip
      @verify_url = verify_url.to_s.strip
      @verify_url = DEFAULT_VERIFY_URL if @verify_url.empty?
      @fallback_verify_url = fallback_verify_url.to_s.strip
      @sitekey = sitekey.to_s.strip
      @timeout_seconds = normalize_timeout(timeout_seconds)
      @fail_open = !!fail_open
      @logger = logger || default_logger
      @http_client = http_client
    end

    def inspect
      "#<#{self.class.name} verify_url=#{@verify_url.inspect} fallback_verify_url=#{@fallback_verify_url.inspect} timeout_seconds=#{@timeout_seconds} fail_open=#{@fail_open}>"
    end
    alias to_s inspect

    def verify(token, remote_ip: nil, degraded: false, degraded_reason: nil)
      cleaned_token = token.to_s.strip
      if cleaned_token.empty?
        if degraded && @fail_open
          reason = degraded_reason.to_s.strip
          reason = "client_degraded" if reason.empty?
          log_warn("WordYeah Captcha client degraded fail-open allowed (reason=#{redact(reason)})")
          return { ok: true, fail_open: true, reason: "client_degraded" }
        end
        return { ok: false, fail_open: false, reason: "missing_token" }
      end

      if @secret.empty?
        log_warn("WordYeah Captcha secret is not configured; rejecting verification")
        return { ok: false, fail_open: false, reason: "missing_secret" }
      end

      payload = {
        secret: @secret,
        response: cleaned_token
      }
      payload[:sitekey] = @sitekey unless @sitekey.empty?
      cleaned_ip = remote_ip.to_s.strip
      payload[:remoteip] = cleaned_ip unless cleaned_ip.empty?

      primary = attempt_node(@verify_url, payload, :primary)
      return primary[:result] if primary[:final]

      if fallback_available?
        log_warn(
          "WordYeah Captcha primary verify node failed (#{redact(primary[:error])}); failing over to fallback node"
        )
        fallback = attempt_node(@fallback_verify_url, payload, :fallback)
        return fallback[:result] if fallback[:final]

        handle_upstream_unavailable(primary[:error], fallback[:error])
      else
        handle_upstream_unavailable(primary[:error], nil)
      end
    end

    private

    def normalize_timeout(value)
      parsed = value.to_f
      parsed > 0 ? parsed : DEFAULT_TIMEOUT_SECONDS
    end

    def default_logger
      return Rails.logger if defined?(Rails) && Rails.respond_to?(:logger)

      nil
    end

    def fallback_available?
      !@fallback_verify_url.empty? && @fallback_verify_url != @verify_url
    end

    def attempt_node(url, payload, node_label)
      response = post_json(url, payload)
      status = response[:status].to_i
      body = response[:body].to_s

      if status == 0 || status >= 500
        return { final: false, error: "http_#{status}" }
      end

      if status >= 400
        return {
          final: true,
          result: {
            ok: false,
            fail_open: false,
            reason: "http_#{status}",
            node: node_label
          }
        }
      end

      parsed = parse_json(body)
      unless parsed.is_a?(Hash)
        return { final: false, error: "invalid_json_response" }
      end

      verified = extract_verified(parsed)
      if verified
        return {
          final: true,
          result: {
            ok: true,
            fail_open: false,
            reason: redact((parsed["reason"] || "verified").to_s),
            node: node_label,
            challenge_id: parsed["challenge_id"],
            hostname: parsed["hostname"]
          }
        }
      end

      raw_codes = parsed["error-codes"] || parsed["error_codes"] || []
      error_codes = Array(raw_codes).map { |code| redact(code.to_s) }.reject(&:empty?)
      reason = redact((parsed["reason"] || error_codes.first || "verification_failed").to_s)

      {
        final: true,
        result: {
          ok: false,
          fail_open: false,
          reason: reason,
          error_codes: error_codes,
          node: node_label
        }
      }
    rescue *RETRYABLE_ERRORS => e
      { final: false, error: "#{e.class}: #{redact(e.message.to_s)}" }
    rescue StandardError => e
      { final: false, error: "#{e.class}: #{redact(e.message.to_s)}" }
    end

    def post_json(url, payload)
      if @http_client
        return @http_client.call(url, payload, @timeout_seconds)
      end

      uri = URI.parse(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == "https")
      http.open_timeout = @timeout_seconds
      http.read_timeout = @timeout_seconds
      http.write_timeout = @timeout_seconds if http.respond_to?(:write_timeout=)

      request = Net::HTTP::Post.new(uri.request_uri)
      request["Content-Type"] = "application/json"
      request["Accept"] = "application/json"
      request["User-Agent"] = "discourse-wordyeah-captcha/0.1.0"
      request.body = JSON.generate(payload)

      res = http.request(request)
      { status: res.code.to_i, body: res.body.to_s }
    end

    def parse_json(body)
      return nil if body.strip.empty?

      JSON.parse(body)
    rescue JSON::ParserError
      nil
    end

    def extract_verified(parsed)
      return parsed["success"] == true if parsed.key?("success")
      return parsed["verified"] == true if parsed.key?("verified")
      return parsed["ok"] == true if parsed.key?("ok")

      false
    end

    def handle_upstream_unavailable(primary_err, fallback_err)
      detail = fallback_err ? "primary=#{primary_err}, fallback=#{fallback_err}" : "primary=#{primary_err}"
      if @fail_open
        log_warn("WordYeah Captcha upstream unavailable (#{redact(detail)}); allowing signup via fail-open")
        { ok: true, fail_open: true, reason: "upstream_unavailable" }
      else
        log_warn("WordYeah Captcha upstream unavailable (#{redact(detail)}); rejecting signup (fail-closed)")
        { ok: false, fail_open: false, reason: "upstream_unavailable" }
      end
    end

    def redact(text)
      str = text.to_s
      return str if @secret.empty?

      str.gsub(@secret, "[REDACTED]")
    end

    def log_warn(message)
      return unless @logger

      safe_message = redact(message)
      if @logger.respond_to?(:warn)
        @logger.warn(safe_message)
      elsif @logger.respond_to?(:call)
        @logger.call(safe_message)
      end
    end
  end
end
