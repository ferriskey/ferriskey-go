package ferriskey

import "time"

type Seconds int64

type RealmSettings struct {
	DefaultSigningAlgorithm            string         `json:"default_signing_algorithm"`
	AccessTokenLifetime                Seconds        `json:"access_token_lifetime"`
	RefreshTokenLifetime               Seconds        `json:"refresh_token_lifetime"`
	IDTokenLifetime                    Seconds        `json:"id_token_lifetime"`
	TemporaryTokenLifetime             Seconds        `json:"temporary_token_lifetime"`
	UserRegistrationEnabled            bool           `json:"user_registration_enabled"`
	ForgotPasswordEnabled              bool           `json:"forgot_password_enabled"`
	RememberMeEnabled                  bool           `json:"remember_me_enabled"`
	EditUsernameEnabled                bool           `json:"edit_username_enabled"`
	RequireMFA                         bool           `json:"require_mfa"`
	PasskeyEnabled                     bool           `json:"passkey_enabled"`
	MagicLinkEnabled                   bool           `json:"magic_link_enabled"`
	MagicLinkTTLMinutes                int            `json:"magic_link_ttl"`
	EmailVerificationEnabled           bool           `json:"email_verification_enabled"`
	EmailVerificationTTLHours          int            `json:"email_verification_ttl_hours"`
	ResetPasswordTemplateID            string         `json:"reset_password_template_id,omitempty"`
	MagicLinkTemplateID                string         `json:"magic_link_template_id,omitempty"`
	EmailVerificationTemplateID        string         `json:"email_verification_template_id,omitempty"`
	LoginAliases                       []string       `json:"login_aliases"`
	LockoutThreshold                   int            `json:"lockout_threshold"`
	LockoutDuration                    Seconds        `json:"lockout_duration_seconds"`
	DefaultLocale                      string         `json:"default_locale"`
	SupportedLocales                   []string       `json:"supported_locales"`
	AccountChooserEnabled              bool           `json:"account_chooser_enabled"`
	AccountChooserShowEmail            bool           `json:"account_chooser_show_email"`
	RequirePushedAuthorizationRequests bool           `json:"require_pushed_authorization_requests"`
	ACRLevels                          map[string]int `json:"acr_loa_map"`
	AllowedResources                   []string       `json:"allowed_resources"`
	DCREnabled                         bool           `json:"dcr_enabled"`
	CIMDEnabled                        bool           `json:"cimd_enabled"`
	CIMDAllowedHosts                   []string       `json:"cimd_allowed_hosts"`
	CompassEnabled                     bool           `json:"compass_enabled"`
	SeawatchPIIMode                    string         `json:"seawatch_pii_mode"`
	WebhookRetryMaxAttempts            int            `json:"webhook_retry_max_attempts,omitempty"`
	WebhookRetryBaseDelayMS            int            `json:"webhook_retry_base_delay_ms,omitempty"`
	WebhookRetryMaxDelayMS             int            `json:"webhook_retry_max_delay_ms,omitempty"`
	WebhookRetryMaxTotalDelayMS        int            `json:"webhook_retry_max_total_delay_ms,omitempty"`
}

func (s Seconds) Duration() time.Duration { return time.Duration(s) * time.Second }
