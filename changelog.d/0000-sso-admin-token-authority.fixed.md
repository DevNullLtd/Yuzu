- **An SSO administrator's API token can now act as administrator.** A personal API token of an OpenID
  Connect principal resolves to `admin` when the owner holds the `Administrator` role, their last sign-in
  in the configured administrator group is recent, and the token's lifetime is within
  `--sso-admin-token-max-lifetime-days` (default 90); it is checked against the database on every use.
  A token that does not qualify by its own type or lifetime can no longer create one that does, and a
  non-administrator sign-in or account deactivation clears the recorded group. See "Tokens minted by an
  SSO administrator" in the authentication guide (#5182).
