# PQC readiness vectors

This suite classifies the algorithm identifiers declared for signature and key-exchange paths. It follows the ODNI, ONCD, NSA, CISA and NIST [USG Follow-Up Joint Statement on Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) of December 30, 2026.

**The checker reads metadata only.** It uses the Python standard library and does not generate keys, sign, verify signatures or perform key exchange. It cannot show that a deployed system actually uses the declared algorithm, or that its implementation is correct. A post-quantum result is not a certification.

## NIST transition status

Each result also includes `nist_transition`, taken from NIST [Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions), updated December 30, 2026. That page supersedes the transition guidelines in SP 800-131A and NIST IR 8547.

| When | NIST status |
|---|---|
| Now | Elliptic-curve cryptography on curves smaller than 384 bits, including P-256 and Ed25519, is deprecated. Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are disallowed. |
| After December 31, 2027 | Those elliptic curves are disallowed, except legacy use that only verifies signatures or recomputes keys for information already protected. |
| After December 31, 2028 | Other quantum-vulnerable public-key algorithms, such as RSA and elliptic-curve cryptography on P-384 and larger curves, are deprecated. |
| After December 31, 2032 | Quantum-vulnerable public-key algorithms are planned to be generally disallowed. |

The optional `as_of` field is a `YYYY-MM-DD` date. If it is omitted, the checker uses `2027-01-01`, so the published vectors do not change with the clock. Set `legacy_verification` to true only for the legacy exception above.

DSA and pairing-based cryptography are not named on that NIST page. Their `nist_transition.status` is `review_required`. The joint statement still flags them as `PQC_NOT_READY`.

IKE groups 22, 23 and 24 are reported as disallowed because they are finite-field Diffie-Hellman groups with subgroup parameters of the FIPS 186 type.

## Results

| Status | Meaning |
|---|---|
| `PQC_NOT_READY` | The path uses, or still accepts, an algorithm on the statement's list: DSA; deprecated Diffie-Hellman groups such as IKE groups 22, 23 and 24; elliptic-curve pairing-based cryptography; or prime-field elliptic curves other than P-384 and P-521, including ECDH P-256, ECDSA P-256, Ed25519 and X25519. The statement says DSA, the deprecated Diffie-Hellman groups and pairing-based cryptography should be mitigated immediately. |
| `PQC_READY` | ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), or a hybrid containing one of them, declared for the matching purpose. Every component of a hybrid must be required (`require_all: true`). Hybrids that retain DSA, a deprecated Diffie-Hellman group or pairing-based cryptography are not cleared by this checker. |
| `INTERIM_OK` | P-384 or P-521. These are excluded from the statement's accelerated list but are not post-quantum. |
| `NOT_LISTED` | Recognized symmetric algorithms such as HMAC-SHA256 and AES. The statement's accelerated list does not name them. This is not a general security assessment. |
| `REVIEW_REQUIRED` | Unknown, unspecified, malformed or mismatched metadata. RSA also gets this result: the December 30 statement does not name RSA, and RSA is not a post-quantum algorithm. |

The optional `accepted_algorithms` list records standalone alternatives that the same verifier still accepts. A post-quantum primary algorithm does not clear a classical fallback.

The optional `context` object takes the booleans `trust`, `internet_facing` and `long_term`. They affect only the reported priority.

String identifiers ignore ASCII case and the separators `-`, `_` and space. Integer identifiers are COSE algorithm values. Use explicit standardized parameter sets such as `ML-DSA-65`.

## Check an inventory

~~~sh
python3 -I -S vectors/pqc-readiness/pqc_check.py inventory.json
~~~

~~~json
{
  "paths": [
    {
      "id": "release-signing",
      "purpose": "signature",
      "algorithm": "Ed25519",
      "context": {
        "trust": true,
        "internet_facing": true,
        "long_term": true
      }
    },
    {
      "id": "approval-signing",
      "purpose": "signature",
      "hybrid": {
        "components": [
          "Ed25519",
          "ML-DSA-65"
        ],
        "require_all": true
      }
    },
    {
      "id": "transport",
      "purpose": "key_exchange",
      "algorithm": "ML-KEM-768"
    }
  ]
}
~~~

Provide only metadata, never private keys. Exit code 0 means every path is `PQC_READY`, `INTERIM_OK` or `NOT_LISTED`. Exit code 1 means at least one path is `PQC_NOT_READY` or `REVIEW_REQUIRED`. Exit code 2 means the input file could not be read as an inventory.

## Run the vectors

~~~sh
python3 -I -S vectors/pqc-readiness/run_vectors.py
~~~

`pqc_readiness_vectors.json` contains 87 synthetic cases covering positive classifications, listed algorithms, hybrid downgrades, fallbacks, out-of-scope algorithms, malformed metadata and priorities. The runner also rebuilds the vectors in memory, checks mutations of the hybrid cases, tests the command line and verifies the checksums. Its deliberately weak comparison model accepts any declaration that merely mentions a post-quantum name; the runner confirms that this suite distinguishes the two.

The self-check runs this suite, and CI runs the self-check. To rebuild the JSON and checksums after an intentional change:

~~~sh
python3 -I -S vectors/pqc-readiness/build_vectors.py --write-sums
~~~
