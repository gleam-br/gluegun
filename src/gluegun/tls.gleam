//// Typed TLS client options for Gun and Erlang SSL.
////
//// Gluegun applies a secure baseline whenever a connection uses TLS
//// (`connection.Tls`, or `connection.Auto` resolving to TLS): peer and
//// hostname verification, system CA certificates, TLS 1.2/1.3, SNI for DNS
//// hosts, and HTTPS hostname matching. See the TLS guide for the canonical
//// default list and override behavior.
////
//// For development against self-signed endpoints, use `insecure()` —
//// it returns a `TlsOptions` that disables verification (and therefore
//// the rest of the secure baseline). Do **not** ship `insecure()` to
//// production.
////
//// ## Production HTTPS
////
//// The minimal HTTPS setup is just:
////
//// ```gleam
//// import gluegun/connection
////
//// pub fn https_options() -> connection.ConnectOptions {
////   connection.options()
////   |> connection.with_transport(transport: connection.Tls)
//// }
//// ```
////
//// Gluegun fills in `verify_peer`, the OS trust store, TLS 1.2/1.3, SNI,
//// and HTTPS hostname matching automatically when you call
//// `connection.open(host:, port:)`.
////
//// ## Overriding the baseline
////
//// ```gleam
//// import gluegun/connection
//// import gluegun/tls
////
//// pub fn https_options() -> connection.ConnectOptions {
////   let assert Ok(tls_options) =
////     tls.options()
////     |> tls.with_versions(versions: [tls.TlsV13])
////     |> tls.with_cacertfile(cacertfile: "/etc/ssl/cert.pem")
////     |> tls.with_depth(depth: 5)
////
////   connection.options()
////   |> connection.with_transport(transport: connection.Tls)
////   |> connection.with_tls_options(tls_options: tls_options)
//// }
//// ```
////
//// Any field you set on `TlsOptions` overrides the corresponding default;
//// fields you leave unset are filled in by the secure baseline.

import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gluegun/error

/// TLS peer verification mode.
pub type VerifyMode {
  /// Verify the peer certificate chain and hostname.
  VerifyPeer

  /// Disable peer certificate verification.
  VerifyNone
}

/// Supported TLS protocol versions.
pub type TlsVersion {
  /// Allow TLS 1.2.
  TlsV12

  /// Allow TLS 1.3.
  TlsV13
}

/// SNI configuration for a TLS connection.
pub type ServerNameIndication {
  /// Disable SNI for this connection.
  /// Requires explicit `VerifyNone`: OTP also disables hostname verification.
  Disable

  /// Send the provided hostname as the SNI value.
  ServerName(String)
}

/// Supported TLS 1.3 key exchange groups (classical, hybrid, and PQC).
pub type KeyExchangeGroup {
  Secp384r1Mlkem1024
  Mlkem1024
  X25519Mlkem768
  Secp256r1Mlkem768
  Mlkem768
  X25519
  Secp384r1
  Secp256r1
}

/// Supported TLS 1.3 signature algorithms (classical and PQC).
pub type SignatureAlg {
  Mldsa87
  Mldsa65
  Mldsa44
  EcdsaSecp384r1Sha384
  EcdsaSecp256r1Sha256
  Ed25519
  RsaPssRsaeSha384
  RsaPssRsaeSha256
}

/// One Erlang SSL client option, encoded for the Gun FFI boundary.
///
/// `to_ffi` turns `TlsOptions` into a list of these settings.
/// `src/gluegun_ffi.erl` pattern matches each variant and builds the
/// corresponding `ssl:tls_client_option()` tuple, so option keys and values
/// stay typed on the Gleam side.
@internal
pub type TlsSetting {
  VerifySetting(VerifyMode)
  VersionsSetting(List(TlsVersion))
  CiphersSetting(List(String))
  CacertsSetting(List(BitArray))
  CacertfileSetting(String)
  CertfileSetting(String)
  KeyfileSetting(String)
  ServerNameIndicationSetting(ServerNameIndication)
  DepthSetting(Int)
  SupportedGroupsSetting(List(KeyExchangeGroup))
  SignatureAlgsSetting(List(SignatureAlg))
  SignatureAlgsCertSetting(List(SignatureAlg))
}

/// Pure representation of TLS client options before FFI conversion.
///
/// Build with `options()` then chain `with_verify`, `with_versions`,
/// `with_ciphers`, `with_cacerts`, `with_cacertfile`, `with_certfile`,
/// `with_keyfile`, `with_server_name_indication`, and `with_depth`. See
/// [the TLS guide](https://gluegun.tylerbutler.com/guides/tls/) for a
/// production HTTPS baseline.
pub opaque type TlsOptions {
  TlsOptions(
    verify: Option(VerifyMode),
    versions: Option(List(TlsVersion)),
    ciphers: Option(List(String)),
    cacerts: Option(List(BitArray)),
    cacertfile: Option(String),
    certfile: Option(String),
    keyfile: Option(String),
    server_name_indication: Option(ServerNameIndication),
    depth: Option(Int),
    supported_groups: Option(List(KeyExchangeGroup)),
    signature_algs: Option(List(SignatureAlg)),
    signature_algs_cert: Option(List(SignatureAlg)),
  )
}

/// Construct empty TLS options.
pub fn options() -> TlsOptions {
  TlsOptions(
    verify: None,
    versions: None,
    ciphers: None,
    cacerts: None,
    cacertfile: None,
    certfile: None,
    keyfile: None,
    server_name_indication: None,
    depth: None,
    supported_groups: None,
    signature_algs: None,
    signature_algs_cert: None,
  )
}

/// Construct TLS options that **disable** peer verification.
///
/// **Development only.** Returns options with `verify_none` and SNI
/// disabled, which suppresses Gluegun's secure TLS defaults (system CA
/// trust store, hostname verification, TLS 1.2/1.3 floor). This bypasses
/// the protections that make HTTPS trustworthy — never use it against
/// untrusted networks or production endpoints.
///
/// If neither CA certificates nor a CA file is set, Gluegun supplies an
/// empty CA list so Gun does not read the system trust store. Explicit
/// CA settings are kept.
pub fn insecure() -> TlsOptions {
  options()
  |> with_verify(verify: VerifyNone)
  |> with_server_name_indication(server_name_indication: Disable)
}

/// Set the TLS peer verification mode.
pub fn with_verify(
  options: TlsOptions,
  verify verify: VerifyMode,
) -> TlsOptions {
  TlsOptions(..options, verify: Some(verify))
}

/// Set TLS protocol versions in preference order.
///
/// An explicitly empty list makes `connection.open` return `InvalidOptions`
/// before Gun starts. Leave versions unset to use the secure baseline or
/// Erlang SSL defaults.
pub fn with_versions(
  options: TlsOptions,
  versions versions: List(TlsVersion),
) -> TlsOptions {
  TlsOptions(..options, versions: Some(versions))
}

/// Set the permitted TLS cipher suite names.
///
/// On open, at least one suite must be usable with the effective TLS versions.
/// An empty list or a list with no usable suite returns `InvalidOptions` before
/// Gun starts. Mixed lists are accepted when at least one suite is usable.
/// Leave ciphers unset to use OTP defaults.
pub fn with_ciphers(
  options: TlsOptions,
  ciphers ciphers: List(String),
) -> TlsOptions {
  TlsOptions(..options, ciphers: Some(ciphers))
}

/// Set DER-encoded trusted CA certificates.
pub fn with_cacerts(
  options: TlsOptions,
  cacerts cacerts: List(BitArray),
) -> TlsOptions {
  TlsOptions(..options, cacerts: Some(cacerts))
}

/// Set the path to a PEM CA bundle file.
pub fn with_cacertfile(
  options: TlsOptions,
  cacertfile cacertfile: String,
) -> TlsOptions {
  TlsOptions(..options, cacertfile: Some(cacertfile))
}

/// Set the path to the client certificate file.
pub fn with_certfile(
  options: TlsOptions,
  certfile certfile: String,
) -> TlsOptions {
  TlsOptions(..options, certfile: Some(certfile))
}

/// Set the path to the client private key file.
pub fn with_keyfile(
  options: TlsOptions,
  keyfile keyfile: String,
) -> TlsOptions {
  TlsOptions(..options, keyfile: Some(keyfile))
}

/// Set the TLS SNI value, or disable it with explicit `VerifyNone`.
///
/// Opening with disabled SNI under `VerifyPeer` returns `InvalidOptions`.
pub fn with_server_name_indication(
  options: TlsOptions,
  server_name_indication server_name_indication: ServerNameIndication,
) -> TlsOptions {
  TlsOptions(..options, server_name_indication: Some(server_name_indication))
}

/// Set the maximum certificate chain depth, between zero and 255.
///
/// Invalid numeric options return `InvalidOptions`; they are not clamped.
pub fn with_depth(
  options: TlsOptions,
  depth depth: Int,
) -> Result(TlsOptions, error.GluegunError) {
  case depth >= 0 && depth <= 255 {
    True -> Ok(TlsOptions(..options, depth: Some(depth)))
    False -> Error(error.InvalidOptions("TLS depth must be between 0 and 255"))
  }
}

/// Set permitted TLS 1.3 key exchange groups in preference order.
pub fn with_groups(
  options: TlsOptions,
  groups groups: List(KeyExchangeGroup),
) -> TlsOptions {
  TlsOptions(..options, supported_groups: Some(groups))
}

/// Set permitted TLS 1.3 signature algorithms in preference order.
pub fn with_signature_algs(
  options: TlsOptions,
  algs algs: List(SignatureAlg),
) -> TlsOptions {
  TlsOptions(..options, signature_algs: Some(algs))
}

/// Set permitted TLS 1.3 certificate signature algorithms in preference order.
pub fn with_signature_algs_cert(
  options: TlsOptions,
  algs algs: List(SignatureAlg),
) -> TlsOptions {
  TlsOptions(..options, signature_algs_cert: Some(algs))
}

/// Validate PQC/TLS 1.3 group and signature constraints against local OTP SSL.
pub fn validate_pqc(options: TlsOptions) -> Result(Nil, error.GluegunError) {
  case needs_pqc_validation(options) {
    False -> Ok(Nil)
    True ->
      validate_pqc_with(
        options,
        ffi_ssl_supported_groups(),
        ffi_ssl_tls13_signature_algs(),
      )
  }
}

/// Pure Gleam validator for PQC TLS constraints (testable without mocking OTP).
pub fn validate_pqc_with(
  options: TlsOptions,
  available_groups: List(String),
  available_sig_algs: List(String),
) -> Result(Nil, error.GluegunError) {
  use _ <- result.try(validate_groups(
    options.supported_groups,
    available_groups,
  ))
  use _ <- result.try(validate_sig_list(
    options.signature_algs,
    available_sig_algs,
    "signature_algs",
  ))
  use _ <- result.try(validate_sig_list(
    options.signature_algs_cert,
    available_sig_algs,
    "signature_algs_cert",
  ))
  case has_pqc_algorithm(options) && allows_tls12(options.versions) {
    True -> Error(error.InvalidOptions("PQC TLS options require TLS 1.3 only"))
    False -> Ok(Nil)
  }
}

/// Convert TLS options into the typed settings the Erlang FFI expects.
///
/// The returned list keeps Gun's expected option ordering: `verify` first,
/// then versions, ciphers, CA material, key material, SNI, depth, and PQC.
@internal
pub fn to_ffi(options: TlsOptions) -> List(TlsSetting) {
  []
  |> prepend_optional(options.signature_algs_cert, SignatureAlgsCertSetting)
  |> prepend_optional(options.signature_algs, SignatureAlgsSetting)
  |> prepend_optional(options.supported_groups, SupportedGroupsSetting)
  |> prepend_optional(options.depth, DepthSetting)
  |> prepend_optional(
    options.server_name_indication,
    ServerNameIndicationSetting,
  )
  |> prepend_optional(options.keyfile, KeyfileSetting)
  |> prepend_optional(options.certfile, CertfileSetting)
  |> prepend_optional(options.cacertfile, CacertfileSetting)
  |> prepend_optional(options.cacerts, CacertsSetting)
  |> prepend_optional(options.ciphers, CiphersSetting)
  |> prepend_optional(options.versions, VersionsSetting)
  |> prepend_optional(options.verify, VerifySetting)
}

fn needs_pqc_validation(options: TlsOptions) -> Bool {
  option.is_some(options.supported_groups)
  || option.is_some(options.signature_algs)
  || option.is_some(options.signature_algs_cert)
}

fn validate_groups(
  groups: Option(List(KeyExchangeGroup)),
  available: List(String),
) -> Result(Nil, error.GluegunError) {
  case groups {
    None -> Ok(Nil)
    Some([]) ->
      Error(error.InvalidOptions("TLS supported_groups must not be empty"))
    Some(items) ->
      items
      |> list.try_each(fn(group) {
        let name = group_to_ssl_name(group)
        case list.contains(available, name) {
          True -> Ok(Nil)
          False ->
            Error(error.InvalidOptions("Unsupported TLS group: " <> name))
        }
      })
  }
}

fn validate_sig_list(
  algs: Option(List(SignatureAlg)),
  available: List(String),
  field: String,
) -> Result(Nil, error.GluegunError) {
  case algs {
    None -> Ok(Nil)
    Some([]) ->
      Error(error.InvalidOptions("TLS " <> field <> " must not be empty"))
    Some(items) ->
      items
      |> list.try_each(fn(alg) {
        let name = sig_alg_to_ssl_name(alg)
        case list.contains(available, name) {
          True -> Ok(Nil)
          False ->
            Error(error.InvalidOptions(
              "Unsupported TLS " <> field <> ": " <> name,
            ))
        }
      })
  }
}

fn has_pqc_algorithm(options: TlsOptions) -> Bool {
  let pqc_group =
    options.supported_groups
    |> option.map(list.any(_, is_pqc_group))
    |> option.unwrap(False)
  let pqc_sig =
    options.signature_algs
    |> option.map(list.any(_, is_pqc_sig_alg))
    |> option.unwrap(False)
  let pqc_cert_sig =
    options.signature_algs_cert
    |> option.map(list.any(_, is_pqc_sig_alg))
    |> option.unwrap(False)
  pqc_group || pqc_sig || pqc_cert_sig
}

fn allows_tls12(versions: Option(List(TlsVersion))) -> Bool {
  case versions {
    None -> True
    Some(vs) -> list.contains(vs, TlsV12)
  }
}

fn is_pqc_group(group: KeyExchangeGroup) -> Bool {
  case group {
    Secp384r1Mlkem1024
    | Mlkem1024
    | X25519Mlkem768
    | Secp256r1Mlkem768
    | Mlkem768 -> True
    X25519 | Secp384r1 | Secp256r1 -> False
  }
}

fn is_pqc_sig_alg(alg: SignatureAlg) -> Bool {
  case alg {
    Mldsa87 | Mldsa65 | Mldsa44 -> True
    EcdsaSecp384r1Sha384
    | EcdsaSecp256r1Sha256
    | Ed25519
    | RsaPssRsaeSha384
    | RsaPssRsaeSha256 -> False
  }
}

fn group_to_ssl_name(group: KeyExchangeGroup) -> String {
  case group {
    Secp384r1Mlkem1024 -> "secp384r1mlkem1024"
    Mlkem1024 -> "mlkem1024"
    X25519Mlkem768 -> "x25519mlkem768"
    Secp256r1Mlkem768 -> "secp256r1mlkem768"
    Mlkem768 -> "mlkem768"
    X25519 -> "x25519"
    Secp384r1 -> "secp384r1"
    Secp256r1 -> "secp256r1"
  }
}

fn sig_alg_to_ssl_name(alg: SignatureAlg) -> String {
  case alg {
    Mldsa87 -> "mldsa87"
    Mldsa65 -> "mldsa65"
    Mldsa44 -> "mldsa44"
    EcdsaSecp384r1Sha384 -> "ecdsa_secp384r1_sha384"
    EcdsaSecp256r1Sha256 -> "ecdsa_secp256r1_sha256"
    Ed25519 -> "eddsa_ed25519"
    RsaPssRsaeSha384 -> "rsa_pss_rsae_sha384"
    RsaPssRsaeSha256 -> "rsa_pss_rsae_sha256"
  }
}

@external(erlang, "gluegun_ffi", "ssl_supported_groups")
fn ffi_ssl_supported_groups() -> List(String)

@external(erlang, "gluegun_ffi", "ssl_tls13_signature_algs")
fn ffi_ssl_tls13_signature_algs() -> List(String)

fn prepend_optional(
  settings: List(TlsSetting),
  value: Option(value),
  encode: fn(value) -> TlsSetting,
) -> List(TlsSetting) {
  case value {
    Some(value) -> [encode(value), ..settings]
    None -> settings
  }
}
