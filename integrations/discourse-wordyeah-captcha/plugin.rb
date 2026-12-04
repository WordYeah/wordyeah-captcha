# frozen_string_literal: true

# name: discourse-wordyeah-captcha
# about: Native WordYeah Captcha integration for Discourse with dual-node failover and 3s fail-open protection.
# version: 0.1.0
# authors: Wenpai / WordYeah
# url: https://github.com/wordyeah/wordyeah-captcha
# required_version: 2.7.0

enabled_site_setting :wordyeah_captcha_enabled

after_initialize do
  require_relative "lib/wordyeah_captcha/verifier"

  module ::WordyeahCaptcha
    PLUGIN_NAME = "discourse-wordyeah-captcha"

    def self.verifier
      ::WordyeahCaptcha::Verifier.new(
        secret: SiteSetting.wordyeah_captcha_secret,
        sitekey: SiteSetting.wordyeah_captcha_sitekey,
        verify_url: SiteSetting.wordyeah_captcha_verify_url,
        fallback_verify_url: SiteSetting.wordyeah_captcha_fallback_verify_url,
        timeout_seconds: ::WordyeahCaptcha::Verifier::DEFAULT_TIMEOUT_SECONDS,
        fail_open: SiteSetting.wordyeah_captcha_fail_open,
        logger: Rails.logger
      )
    end
  end

  module ::WordyeahCaptcha::UsersControllerExtension
    def create
      if SiteSetting.wordyeah_captcha_enabled && SiteSetting.wordyeah_captcha_protect_signup
        token = extract_wordyeah_param(:wordyeah_token)
        degraded_raw = extract_wordyeah_param(:wordyeah_degraded)
        degraded = ActiveModel::Type::Boolean.new.cast(degraded_raw)
        degraded_reason = extract_wordyeah_param(:wordyeah_degraded_reason)

        result = ::WordyeahCaptcha.verifier.verify(
          token,
          remote_ip: request.remote_ip,
          degraded: degraded,
          degraded_reason: degraded_reason
        )

        unless result[:ok]
          error_key =
            case result[:reason]
            when "missing_token"
              "wordyeah_captcha.errors.missing_token"
            when "challenge_expired", "challenge_replayed_or_unknown", "timeout-or-duplicate"
              "wordyeah_captcha.errors.replayed_or_expired"
            else
              "wordyeah_captcha.errors.verification_failed"
            end

          message = I18n.t(error_key)
          render json: {
            success: false,
            message: message,
            errors: [message],
            wordyeah_captcha_reason: result[:reason]
          }, status: :unprocessable_entity
          return
        end
      end

      super
    end

    private

    def extract_wordyeah_param(key)
      direct = params[key]
      return direct.to_s.strip if direct.present?

      nested = params[:user].is_a?(ActionController::Parameters) ? params[:user][key] : nil
      nested.to_s.strip
    end
  end

  reloadable_patch do
    ::UsersController.prepend(::WordyeahCaptcha::UsersControllerExtension)
  end
end
