//! End-to-end example demonstrating how a host application embeds `unbatch-auth`
//! and adds optional application-specific attributes (such as `iin`/`bin` or `region_code`)
//! without hardcoding them inside `unbatch-auth`.
//!
//! Run with:
//! `cargo run --example app_integration --all-features`

use std::collections::{BTreeMap, BTreeSet};

use unbatch_auth::crypto::now_unix_secs;
use unbatch_auth::providers::local::hash_password;
use unbatch_auth::{Amr, AuthConfig, AuthService, Principal, RequestContext, SecretString, UserRecord, UserStore};

/// Example application-level identity wrapper (lives inside the host app, NOT `unbatch-auth`).
#[derive(Debug)]
struct AppIdentity {
    principal: Principal,
    /// Optional regional fields extracted only when present in `principal.attributes`.
    iin: Option<String>,
    bin: Option<String>,
}

impl From<Principal> for AppIdentity {
    fn from(principal: Principal) -> Self {
        let iin = principal.attribute("iin").map(str::to_owned);
        let bin = principal.attribute("bin").map(str::to_owned);
        Self { principal, iin, bin }
    }
}

/// Fail-closed application access scope derived from a canonical [`Principal`].
#[derive(Debug, PartialEq, Eq)]
struct AccessScope {
    unrestricted: bool,
    allow: BTreeSet<String>,
}

fn map_principal_to_access_scope(
    principal: &Principal,
    admin_groups: &BTreeSet<String>,
    group_to_categories: &BTreeMap<String, Vec<String>>,
) -> AccessScope {
    if admin_groups.iter().any(|g| principal.has_group(g)) {
        return AccessScope { unrestricted: true, allow: BTreeSet::new() };
    }
    let mut allow = BTreeSet::new();
    for g in &principal.groups {
        if let Some(cats) = group_to_categories.get(g) {
            allow.extend(cats.iter().cloned());
        }
    }
    if let Some(region) = principal.attribute("region_code") {
        allow.insert(format!("region:{region}"));
    }
    AccessScope { unrestricted: false, allow }
}

fn require_step_up_auth(principal: &Principal, now_unix: i64) -> bool {
    const MAX_STEP_UP_AGE_SECS: i64 = 15 * 60;
    principal.has_recent_amr(Amr::Otp, now_unix, MAX_STEP_UP_AGE_SECS)
        || principal.has_recent_amr(Amr::KzEdsNcalayer, now_unix, MAX_STEP_UP_AGE_SECS)
        || principal.has_recent_amr(Amr::KzEdsEgovQr, now_unix, MAX_STEP_UP_AGE_SECS)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (svc, store, _audit) = AuthService::in_memory(AuthConfig::default());

    let mut user = UserRecord::new("u-101", "analyst_demo", now_unix_secs());
    user.password_hash = Some(hash_password(SecretString::new("DemoPass!2026")).await?);
    user.groups.insert("Finance_Analysts".into());
    user.attributes.insert("region_code".into(), "AST".into());
    // Optional deployment-defined attribute (omitted in deployments that do not need it).
    user.attributes.insert("iin".into(), "900101300123".into());
    store.create_user(user).await?;

    let issued = svc
        .login_local(
            "analyst_demo",
            SecretString::new("DemoPass!2026"),
            &RequestContext::new(Some("127.0.0.1".into()), None),
        )
        .await?;

    let identity = AppIdentity::from(issued.principal);
    let admin_groups: BTreeSet<String> = ["Platform_Admins".into()].into();
    let mut mapping = BTreeMap::new();
    mapping.insert("Finance_Analysts".into(), vec!["budget".into(), "contracts".into()]);

    let scope = map_principal_to_access_scope(&identity.principal, &admin_groups, &mapping);
    assert!(!scope.unrestricted);
    assert!(scope.allow.contains("budget"));
    assert!(scope.allow.contains("region:AST"));
    assert_eq!(identity.iin.as_deref(), Some("900101300123"));
    assert_eq!(identity.bin, None);

    // Step-up gate example: password-only session is NOT sufficient for privileged step-up.
    let now = now_unix_secs();
    assert!(!require_step_up_auth(&identity.principal, now));

    println!("Authenticated {} -> scope={scope:?}", identity.principal.username);
    Ok(())
}
