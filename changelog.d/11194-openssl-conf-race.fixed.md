- **Concurrent certificate signing does not race inside OpenSSL.** Issuing certificates or building a CRL on two
  threads at once does not touch OpenSSL's default configuration method, whose first-use setup takes no lock
  (#11194).
