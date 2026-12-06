#pragma once

// cert_ssh_openpgp_fixtures.hpp -- fixtures for the SSH, OpenPGP and GnuPG keybox decoders. PUBLIC material
// only: public key lines, certificates and public exports. Every fixture was written by the tool named with
// it and carries the tool's own reading of it, so a test compares the decoder with the tool and not with
// itself. A fixture a tool cannot write (an authenticator-backed key needs hardware) is labelled
// CONSTRUCTED and carries the tool's reading of it all the same.
//
// SSH fixtures: OpenSSH_10.5p1 (ssh-keygen, LibreSSL 3.3.6), run with TZ=UTC in a scratch directory that
// was deleted afterwards; the commands are recorded beside each group. Identities are on example.org.

#include <array>
#include <cstddef>
#include <string_view>

namespace yuzu::test::ssh_openpgp_fixtures {

struct SshKeyFixture {
    std::string_view name;
    std::string_view line;        ///< the public key line as the tool wrote it, comment included
    std::string_view type;        ///< the blob's leading name
    std::string_view fingerprint; ///< `ssh-keygen -lf`
    std::size_t bits;             ///< `ssh-keygen -lf`
};

struct SshCertFixture {
    std::string_view name;
    std::string_view line;
    std::string_view cert_type;    ///< `ssh-keygen -Lf` Type: user or host
    std::string_view serial;       ///< Serial
    std::string_view key_id;       ///< Key ID
    std::string_view principals;   ///< Principals, comma separated
    std::string_view valid_after;  ///< Valid: from, UTC
    std::string_view valid_before; ///< Valid: to, UTC
    std::string_view critical_options; ///< Critical Options names, comma separated
    std::string_view extensions;       ///< Extensions names, comma separated
    std::string_view carried_fingerprint; ///< Public key: SHA256 of the key the certificate carries
    std::string_view ca_fingerprint;      ///< Signing CA
    std::string_view ca_type;             ///< Signing CA key type name
    std::string_view sig_alg;             ///< (using ...)
};

// ssh-keygen -q -t ed25519 -N '' -C fixture@example.org -f k_ed25519      (and -t ecdsa -b 256|384|521, -t rsa -b 3072)
// ssh-keygen -lf <name>.pub   gives the fingerprint and bit count recorded below.
// sk_ed25519 and sk_ecdsa are CONSTRUCTED: the public fields of the ed25519 and ecdsa-256 keys re-wrapped under the
// security-key type names with the application string "ssh:"; `ssh-keygen -lf` read them as ED25519-SK and ECDSA-SK.
inline constexpr SshKeyFixture kSshKeys[] = {
    {"ed25519", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv8KEgY0PSt4cFmIkj4akYnhDCB1pAJFkvtkTztrnQB fixture@example.org",
     "ssh-ed25519", "SHA256:CF4a7fpuxpHW83gp3HVHsV6sJ+4B097xbAoQJgEJV30", 256},
    {"ecdsa_256", "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBA5dsjFqwJSHJJXZZmBMGjGeEH9OJiqyWZtfMwa2Bo+4HX3djWWvKYPUq+gjUawoJtzcdpw9g/qyehO6D97ny38= fixture@example.org",
     "ecdsa-sha2-nistp256", "SHA256:7IQuAAmx2ZZ6U8ndj66W8c7fl2xLs/scPqlR9CkgAKY", 256},
    {"ecdsa_384", "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBIIupSgejmZZ23ec4pgyBHWBaPsm+JgpY5S854i9QHerqi6/GJYCzYp/w4cWZPZhYQ6PacPcb9Y6wcAvTle4radFbQjub3cp1NYh6MBgGjnnYKYth6X6C6B4sOsISUPm8A== fixture@example.org",
     "ecdsa-sha2-nistp384", "SHA256:P+e3YjYjkq0qgHjbanBs/eNl8+lPmgyiwkShGgk0/7g", 384},
    {"ecdsa_521", "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAAW5WksONnJQSH3MMUZLX41/hVk3XqXCBZHo14C0B9DnUJ7A3MqrZCHQ62KwChBXD+7V4JhzzhTYo7MsIiVbmqrOQAooJ6inL6auObvT3F7nGiD5BXqo44BA3+FAJ/+h69+IzuCIYf3GK1C4RercfS2aPueJkuIGwhRogNP+xjE9GoGpg== fixture@example.org",
     "ecdsa-sha2-nistp521", "SHA256:vSze2tK0nfvKHUGQkWp4gRs5ewVf8Zt3Vi+9j3KwT7g", 521},
    {"rsa_3072", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCyz3Q45XMr+JblczU9dGjp0KjGHm8j5LGAHkRHMAWWTeRRSQGJ7VE+S6sIvhVFuH5QVrixaSKvA3f4bhCTkxJmGQyxiHiYgxY8iXAb5ZOVxFsvJV8WA/KjRbxCWfMyQimxx/qv+2pfenDhaLyfshMdk1dCQAmTKZbuqJprgGUkCPnQBS+FPi1Q1cgo8dbUa9UiKidZ2tijorxonljCE0cabxEvUenSta4soFyMokwOHm9HF1GVjxgxYbKcZh2Oyz5HV5THcJzufLd89Xwkkd2lbVQZ+LdwxFGZpnUMpHLQ/Igaa+e1As1g1Yy3DnH87bTNNqu5vVQcVBdboqnHwosnVJWdp9O3Tv7cXtA91o/TV7ljIEi+nLylEaCKQndTo317g00wFc25u0PzJ7UicPm2JcZzIasqf7EAtfMPy5ecDsQV2b3GqT998jD8WxcfOxnzPFxkdKq3WCW5yv5cw15cZwqHO9lM1lUgNvkVf4FxPJE2dIk/luO0L20xo4adPcU= fixture@example.org",
     "ssh-rsa", "SHA256:cDCacQvqrcC3j/kUUy1uPMyD2ZxEXv57nHYW+3mDDl8", 3072},
    {"sk_ed25519", "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAINv8KEgY0PSt4cFmIkj4akYnhDCB1pAJFkvtkTztrnQBAAAABHNzaDo= fixture@example.org",
     "sk-ssh-ed25519@openssh.com", "SHA256:F/4xJWxuMAV9yXw5Oh356ltTioc+iLMtv6D8bxtXAz4", 256},
    {"sk_ecdsa", "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBA5dsjFqwJSHJJXZZmBMGjGeEH9OJiqyWZtfMwa2Bo+4HX3djWWvKYPUq+gjUawoJtzcdpw9g/qyehO6D97ny38AAAAEc3NoOg== fixture@example.org",
     "sk-ecdsa-sha2-nistp256@openssh.com", "SHA256:eAffljzEx8znp0aXTTxVIfpypMoFA8Q9Oas1MICmOZY", 256},
};

// ssh-keygen -q -t ed25519 -N '' -C ca@example.org -f ca ; ssh-keygen -q -t ecdsa -b 256 -N '' -C ca2@example.org -f ca_ec
// ssh-keygen -q -s ca -I alice-laptop -n alice,bob -V 20260102030405Z:20270304050607Z -z 4242
//     -O force-command=/bin/true -O source-address=192.0.2.0/24 k_ed25519.pub
// ssh-keygen -q -h -s ca_ec -I web01-host -n web01.example.org,web02.example.org
//     -V 20260102030405Z:20270304050607Z -z 7 k_rsa-b3072.pub
// ssh-keygen -Lf of the user certificate: Type ssh-ed25519-cert-v01@openssh.com user certificate; Public key ED25519-CERT SHA256:CF4a7fpuxpHW83gp3HVHsV6sJ+4B097xbAoQJgEJV30;
//   Signing CA ED25519 SHA256:tSPoGhn5rJnlwzgM66ZwSp/WeyIQoITfDs2shnS976s (using ssh-ed25519); Key ID "alice-laptop"; Serial 4242;
//   Valid from 2026-01-02T03:04:05 to 2027-03-04T05:06:07; Principals alice, bob;
//   Critical Options force-command /bin/true, source-address 192.0.2.0/24;
//   Extensions permit-X11-forwarding, permit-agent-forwarding, permit-port-forwarding, permit-pty, permit-user-rc.
// ssh-keygen -Lf of the host certificate: Type ssh-rsa-cert-v01@openssh.com host certificate; Public key RSA-CERT SHA256:cDCacQvqrcC3j/kUUy1uPMyD2ZxEXv57nHYW+3mDDl8;
//   Signing CA ECDSA SHA256:RiTu3q9Dmawg7lFj7HFNviPF+Z33x+nbszM+mB+IHXs (using ecdsa-sha2-nistp256); Key ID "web01-host"; Serial 7;
//   Valid from 2026-01-02T03:04:05 to 2027-03-04T05:06:07; Principals web01.example.org, web02.example.org;
//   Critical Options (none); Extensions (none).
inline constexpr SshCertFixture kSshCerts[] = {
    {"user_ed25519", "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAID5ch8NQdZiw2FlqQG6Lq+G7zL/9wkmDQ9QtAUoibUpaAAAAINv8KEgY0PSt4cFmIkj4akYnhDCB1pAJFkvtkTztrnQBAAAAAAAAEJIAAAABAAAADGFsaWNlLWxhcHRvcAAAABAAAAAFYWxpY2UAAAADYm9iAAAAAGlXNaUAAAAAa4jxPwAAAEgAAAANZm9yY2UtY29tbWFuZAAAAA0AAAAJL2Jpbi90cnVlAAAADnNvdXJjZS1hZGRyZXNzAAAAEAAAAAwxOTIuMC4yLjAvMjQAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAW8nIghl/Q625iYrr41edGnmNQqke2AQTo+eVyXy/NRAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBAQqWR0Iu3DKN2HtkhXfU3+ZBj8qQQXz6DSIikTVEI1S3bVcBVuVcurMY9CFEjkTVzuFrbFvHLF43G7nGrWlgL fixture@example.org",
     "user", "4242", "alice-laptop", "alice,bob", "2026-01-02T03:04:05Z", "2027-03-04T05:06:07Z",
     "force-command,source-address",
     "permit-X11-forwarding,permit-agent-forwarding,permit-port-forwarding,permit-pty,permit-user-rc",
     "SHA256:CF4a7fpuxpHW83gp3HVHsV6sJ+4B097xbAoQJgEJV30", "SHA256:tSPoGhn5rJnlwzgM66ZwSp/WeyIQoITfDs2shnS976s", "ssh-ed25519", "ssh-ed25519"},
    {"host_rsa", "ssh-rsa-cert-v01@openssh.com AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgBL03nos0fJCL/4fvUwQeAdxWeAfSeMBFdzYtFYe8h7IAAAADAQABAAABgQCyz3Q45XMr+JblczU9dGjp0KjGHm8j5LGAHkRHMAWWTeRRSQGJ7VE+S6sIvhVFuH5QVrixaSKvA3f4bhCTkxJmGQyxiHiYgxY8iXAb5ZOVxFsvJV8WA/KjRbxCWfMyQimxx/qv+2pfenDhaLyfshMdk1dCQAmTKZbuqJprgGUkCPnQBS+FPi1Q1cgo8dbUa9UiKidZ2tijorxonljCE0cabxEvUenSta4soFyMokwOHm9HF1GVjxgxYbKcZh2Oyz5HV5THcJzufLd89Xwkkd2lbVQZ+LdwxFGZpnUMpHLQ/Igaa+e1As1g1Yy3DnH87bTNNqu5vVQcVBdboqnHwosnVJWdp9O3Tv7cXtA91o/TV7ljIEi+nLylEaCKQndTo317g00wFc25u0PzJ7UicPm2JcZzIasqf7EAtfMPy5ecDsQV2b3GqT998jD8WxcfOxnzPFxkdKq3WCW5yv5cw15cZwqHO9lM1lUgNvkVf4FxPJE2dIk/luO0L20xo4adPcUAAAAAAAAABwAAAAIAAAAKd2ViMDEtaG9zdAAAACoAAAARd2ViMDEuZXhhbXBsZS5vcmcAAAARd2ViMDIuZXhhbXBsZS5vcmcAAAAAaVc1pQAAAABriPE/AAAAAAAAAAAAAAAAAAAAaAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQT1CfBGtHc2ZuGQCDaWj4PskxvTPgQAb07pneTOf1z5KCJIFY5YvhHegyGe8MLEBWy+k7t6pe7GtU7b4m1mBF0bAAAAYwAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASAAAACAEI77pvszcw5sxoORQUi4LK4B4e6N7DCQjYue8P2qy+gAAACBHqoGns1aKTMatKj7+rJfDAum/IYzqJH2Myy4t1u7sww== fixture@example.org",
     "host", "7", "web01-host", "web01.example.org,web02.example.org", "2026-01-02T03:04:05Z", "2027-03-04T05:06:07Z",
     "", "", "SHA256:cDCacQvqrcC3j/kUUy1uPMyD2ZxEXv57nHYW+3mDDl8", "SHA256:RiTu3q9Dmawg7lFj7HFNviPF+Z33x+nbszM+mB+IHXs", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"},
};

} // namespace yuzu::test::ssh_openpgp_fixtures
