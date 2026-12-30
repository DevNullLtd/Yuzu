- **Concurrent certificate signing no longer races inside OpenSSL.** Issuing certificates or building a CRL on two
  threads at once could run OpenSSL's unlocked first-use setup of its default configuration method in parallel. No
  production failure from it is known, and the certificates and CRLs produced are unchanged (#11194).
