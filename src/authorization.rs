//! The `Authorization` header, presented by scheme.
//!
//! What each scheme presents is the crate doc's table. The reading — the
//! scheme, Basic's two halves, a Digest list, a bearer token's short form —
//! is the capability's (`identity::identify::authorization`), so this gate and the
//! second read one header alike.

use identity::identify::authorization::{self, bearer_short, parameter};
use identity::identify::evidence;
use identity::identify::mechanism;
use identity::identify::{IdentifyError, Presented};

/// The claim an `Authorization` value makes, by its scheme.
///
/// # Errors
///
/// Where the scheme is recognized and the credential after it cannot be read.
pub fn present(value: &str) -> Result<Option<Presented>, IdentifyError> {
    let (scheme, credential) = authorization::scheme(value);
    let is = |wanted: &str| scheme.eq_ignore_ascii_case(wanted);

    let claim = if is("basic") {
        let (user, _) = authorization::basic(credential)?;
        Presented::passed(mechanism::username(), user)
            .with_proof(evidence::BASIC_CREDENTIAL, credential)
    } else if is("bearer") {
        bearer(credential)?
    } else if is("digest") {
        digest(credential)?
    } else if is("ntlm") || is("negotiate") {
        return Ok(None);
    } else if credential.is_empty() {
        // One word may be a scheme alone or a bare key: none of it is kept.
        return Ok(Some(unknown("…")));
    } else {
        unknown(format!("{scheme} …"))
    };

    Ok(Some(claim.with_evidence("authorization.scheme", scheme)))
}

/// An `Authorization` of a scheme this gate does not read, as `redacted`
/// says it: what follows the scheme is a credential, a Shared Access
/// Signature say, and is never recorded.
fn unknown(redacted: impl Into<String>) -> Presented {
    Presented::passed(crate::mechanism(), redacted).with_evidence("header.name", "authorization")
}

/// RFC 6750: an opaque token, claimed by its short form.
fn bearer(token: &str) -> Result<Presented, IdentifyError> {
    if token.is_empty() {
        return Err(IdentifyError::new("the Bearer authorization has no token"));
    }

    Ok(Presented::passed(mechanism::bearer(), bearer_short(token))
        .with_proof(evidence::BEARER_TOKEN, token))
}

/// RFC 7616: a parameter list whose `username` is the claim and whose whole
/// text is the proof the digest authenticator recomputes.
fn digest(parameters: &str) -> Result<Presented, IdentifyError> {
    let username = parameter(parameters, "username")
        .ok_or_else(|| IdentifyError::new("the Digest authorization names no username"))?;

    Ok(Presented::passed(mechanism::username(), username)
        .with_proof(evidence::DIGEST_RESPONSE, parameters))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_response_presents_its_username_and_carries_the_whole_list() {
        let list = concat!(
            r#"username="Mufasa", realm="http-auth@example.org", nonce="7ypf", "#,
            r#"uri="/dir/index.html", response="8ca5"#
        );

        let claim = present(&format!("Digest {list}"))
            .expect("the value should be read")
            .expect("the value should make a claim");

        assert_eq!(claim.mechanism.name(), "username");
        assert_eq!(claim.value, "Mufasa");
        assert_eq!(claim.proof(evidence::DIGEST_RESPONSE), Some(list));
        assert_eq!(
            claim.evidence,
            vec![("authorization.scheme".to_string(), "Digest".to_string())]
        );
    }

    #[test]
    fn a_quoted_comma_in_a_digest_list_does_not_change_the_username() {
        let list = r#"uri="/a,username=eve", username="Mufasa", response="8ca5""#;

        let claim = present(&format!("Digest {list}"))
            .expect("the value should be read")
            .expect("the value should make a claim");

        assert_eq!(claim.value, "Mufasa");
    }

    #[test]
    fn a_digest_without_a_username_and_a_bearer_without_a_token_are_errors() {
        assert_eq!(
            present("Digest realm=\"x\"")
                .expect_err("a Digest without a username should be refused")
                .to_string(),
            "the Digest authorization names no username"
        );
        assert_eq!(
            present("Bearer")
                .expect_err("a Bearer without a token should be refused")
                .to_string(),
            "the Bearer authorization has no token"
        );
    }

    #[test]
    fn an_unknown_scheme_is_claimed_by_its_name_and_its_credential_never_recorded() {
        let sas = "SharedAccessSignature sr=xmip&sig=s3cret&skn=party-x";
        for (value, recorded) in [(sas, "SharedAccessSignature …"), ("s3cret", "…")] {
            let claim = present(value)
                .expect("the value should be read")
                .expect("the value should make a claim");

            assert_eq!(claim.mechanism.name(), "header");
            assert_eq!(claim.value, recorded);
            assert_eq!(claim.evidence("header.name"), Some("authorization"));
            assert!(!format!("{claim:?}").contains("s3cret"), "{claim:?}");
        }
    }
}
