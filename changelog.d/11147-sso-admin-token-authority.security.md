- **Breaking — an SSO administrator's API token can act as administrator, and some token creates by a
  token are refused.** A personal API token of an OpenID Connect principal resolves to `admin` when the
  owner holds the `Administrator` role, their last sign-in in the configured administrator group is recent,
  and the token's lifetime is within `--sso-admin-token-max-lifetime-days` (default 90, `-1` switches this off); it is checked
  against the database on every use. A token cannot create a token that could carry that authority
  unless it could carry it too and the new token expires no later than it does; rotation
  by a token follows the same expiry rule. A non-administrator sign-in
  clears the recorded group. See "Tokens minted by an SSO administrator" in the authentication guide (#5182).
