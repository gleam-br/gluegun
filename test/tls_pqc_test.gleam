//// Unit tests for typed TLS 1.3 PQC options in gluegun/tls.
//// Provenance: [ADR-0202 / REQ-0202-01..04]

import gluegun/connection
import gluegun/error
import gluegun/tls

pub fn pqc_to_ffi_preserves_setting_order_test() -> Nil {
  let opts =
    tls.options()
    |> tls.with_versions([tls.TlsV13])
    |> tls.with_groups([tls.Secp384r1Mlkem1024, tls.Mlkem1024])
    |> tls.with_signature_algs([tls.Mldsa87, tls.EcdsaSecp384r1Sha384])
    |> tls.with_signature_algs_cert([tls.Mldsa87, tls.EcdsaSecp384r1Sha384])

  let assert [
    tls.VersionsSetting([tls.TlsV13]),
    tls.SupportedGroupsSetting([tls.Secp384r1Mlkem1024, tls.Mlkem1024]),
    tls.SignatureAlgsSetting([tls.Mldsa87, tls.EcdsaSecp384r1Sha384]),
    tls.SignatureAlgsCertSetting([tls.Mldsa87, tls.EcdsaSecp384r1Sha384]),
  ] = tls.to_ffi(opts)
  Nil
}

pub fn validate_pqc_rejects_empty_groups_test() -> Nil {
  let opts =
    tls.options()
    |> tls.with_versions([tls.TlsV13])
    |> tls.with_groups([])

  let assert Error(error.InvalidOptions(_)) =
    tls.validate_pqc_with(opts, ["secp384r1mlkem1024"], ["mldsa87"])
  Nil
}

pub fn validate_pqc_rejects_empty_signature_algs_test() -> Nil {
  let opts =
    tls.options()
    |> tls.with_versions([tls.TlsV13])
    |> tls.with_signature_algs([])

  let assert Error(error.InvalidOptions(_)) =
    tls.validate_pqc_with(opts, ["secp384r1mlkem1024"], ["mldsa87"])
  Nil
}

pub fn validate_pqc_rejects_unsupported_group_fail_closed_test() -> Nil {
  let opts =
    tls.options()
    |> tls.with_versions([tls.TlsV13])
    |> tls.with_groups([tls.Secp384r1Mlkem1024, tls.X25519])

  let assert Error(error.InvalidOptions(_)) =
    tls.validate_pqc_with(opts, ["x25519"], ["ecdsa_secp384r1_sha384"])
  Nil
}

pub fn validate_pqc_rejects_pqc_with_tls12_or_default_versions_test() -> Nil {
  let pqc_default_versions =
    tls.options()
    |> tls.with_groups([tls.Secp384r1Mlkem1024])
  let assert Error(error.InvalidOptions(_)) =
    tls.validate_pqc_with(pqc_default_versions, ["secp384r1mlkem1024"], [])

  let pqc_explicit_tls12 =
    tls.options()
    |> tls.with_versions([tls.TlsV13, tls.TlsV12])
    |> tls.with_groups([tls.Secp384r1Mlkem1024])
  let assert Error(error.InvalidOptions(_)) =
    tls.validate_pqc_with(pqc_explicit_tls12, ["secp384r1mlkem1024"], [])
  Nil
}

pub fn validate_pqc_accepts_cnsa2_on_local_otp28_runtime_test() -> Nil {
  let opts =
    tls.options()
    |> tls.with_versions([tls.TlsV13])
    |> tls.with_groups([tls.Secp384r1Mlkem1024, tls.Mlkem1024])
    |> tls.with_signature_algs([tls.Mldsa87, tls.EcdsaSecp384r1Sha384])
    |> tls.with_signature_algs_cert([tls.Mldsa87, tls.EcdsaSecp384r1Sha384])

  let assert Ok(Nil) = tls.validate_pqc(opts)
  Nil
}

pub fn open_rejects_pqc_with_tls12_before_starting_gun_test() -> Nil {
  let tls_opts =
    tls.options()
    |> tls.with_versions([tls.TlsV13, tls.TlsV12])
    |> tls.with_groups([tls.Secp384r1Mlkem1024])
  let assert Error(error.InvalidOptions(_)) =
    connection.options()
    |> connection.with_transport(connection.Tls)
    |> connection.with_tls_options(tls_opts)
    |> connection.open(host: "127.0.0.1", port: 443)
  Nil
}
