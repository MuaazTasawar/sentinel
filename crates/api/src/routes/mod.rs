use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post};

use crate::handlers::{cluster, dashboard, keys, members, ops, raft, rewrap, secrets, unseal};
use crate::middleware::authz::{
    require_admin, require_cluster_rpc, require_observe, require_read, require_view, require_write,
};
use crate::state::AppState;

/// The full client-facing router. Every route here is served only over the
/// mTLS listener built in `main.rs` (there is no plaintext path), and every
/// route group is additionally guarded by an authorization role; see
/// `middleware::authz`. A valid certificate alone gets you nowhere.
pub fn build_router(state: AppState) -> Router {
    // Dashboard and status: any admin, reader or writer.
    let status = Router::new()
        .route("/", get(dashboard::dashboard_page))
        .route("/api/status", get(dashboard::dashboard_status))
        .route("/cluster/status", get(cluster::cluster_status))
        .route_layer(from_fn_with_state(state.clone(), require_view));

    let reads = Router::new()
        .route("/secrets", get(secrets::list_secrets))
        .route("/secrets/{key}", get(secrets::get_secret))
        .route_layer(from_fn_with_state(state.clone(), require_read));

    let writes = Router::new()
        .route(
            "/secrets/{key}",
            axum::routing::put(secrets::put_secret).delete(secrets::delete_secret),
        )
        .route_layer(from_fn_with_state(state.clone(), require_write));

    // Seal / unseal controls: admins only.
    let sys = Router::new()
        .route(
            "/sys/unseal",
            post(unseal::submit_share).delete(unseal::reset_session),
        )
        .route("/sys/seal", post(unseal::seal))
        // Re-seal legacy values bound to their names; returns counts only.
        .route("/sys/rewrap", post(rewrap::rewrap))
        // Key changes: a new data-key term, or a new root key with new shares.
        .route("/sys/rotate", post(keys::rotate))
        .route(
            "/sys/rekey",
            post(keys::start_rekey)
                .get(keys::rekey_status)
                .delete(keys::cancel_rekey),
        )
        .route("/sys/rekey/share", post(keys::submit_rekey_share))
        // Cluster membership: list, add a node, remove a node.
        .route(
            "/sys/members",
            get(members::list_members).post(members::change_members),
        )
        .route("/sys/audit-anchors", get(crate::audit_anchor::list_anchors))
        .route(
            "/sys/audit-replicas",
            get(crate::audit_replica::list_replicas),
        )
        // Auto-unseal through a KMS: arm it, disarm it, or see where it stands.
        .route(
            "/sys/auto-unseal",
            get(crate::auto_unseal::status)
                .post(crate::auto_unseal::arm)
                .delete(crate::auto_unseal::disarm),
        )
        // The cluster's certificate revocation list: push one, or see both lists.
        .route(
            "/sys/crl",
            get(crate::revocation::crl_status).post(crate::revocation::push_crl),
        )
        .route_layer(from_fn_with_state(state.clone(), require_admin));

    // Health, readiness and metrics: monitors and admins. Deliberately a
    // separate role from the dashboard: monitors never see audit events.
    let observe = Router::new()
        .route("/healthz", get(ops::healthz))
        .route("/readyz", get(ops::readyz))
        .route("/metrics", get(ops::metrics))
        .route_layer(from_fn_with_state(state.clone(), require_observe));

    // Cluster-internal RPCs: peers only.
    let cluster_rpc = Router::new()
        .route("/raft/vote", post(raft::raft_vote))
        .route(
            "/raft/append-entries",
            // Must take the largest command: a leader whose appends are
            // refused cannot send heartbeats either, and loses its followers.
            post(raft::raft_append_entries)
                .layer(DefaultBodyLimit::max(crate::transport::MAX_APPEND_BODY)),
        )
        .route(
            "/raft/install-snapshot",
            // Holds the whole state, so it has the largest limit.
            post(raft::raft_install_snapshot)
                .layer(DefaultBodyLimit::max(crate::snapshot::MAX_REQUEST_BODY)),
        )
        .route("/raft/seal-request", post(raft::seal_request))
        .route(
            "/raft/forward/propose",
            post(crate::forward::forwarded_propose)
                .layer(DefaultBodyLimit::max(crate::forward::MAX_FORWARDED_COMMAND)),
        )
        .route(
            "/raft/forward/read-index",
            post(crate::forward::forwarded_read_index),
        )
        .route(
            "/raft/audit-log",
            get(crate::audit_replica::serve_audit_log),
        )
        .route_layer(from_fn_with_state(state.clone(), require_cluster_rpc));

    Router::new()
        .merge(status)
        .merge(reads)
        .merge(writes)
        .merge(sys)
        .merge(observe)
        .merge(cluster_rpc)
        // Outermost: a revoked certificate gets nothing, whatever the route.
        .layer(from_fn_with_state(
            state.clone(),
            crate::revocation::reject_revoked,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::authz::{Policy, PolicyConfig};
    use crate::middleware::mtls::ClientIdentity;
    use crate::state::test_support::{sealed_state, unsealed_state};
    use axum::http::{Method, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn real_policy() -> Policy {
        Policy::new(
            &PolicyConfig {
                peer_cns: list(&["node2"]),
                admin_cns: list(&["root"]),
                writer_cns: list(&["app-w"]),
                reader_cns: list(&["app-r"]),
                monitor_cns: list(&["watcher"]),
                ..Default::default()
            },
            true,
        )
        .unwrap()
    }

    /// Like `call`, but also returns the response body.
    async fn call_body(
        state: &AppState,
        cn: Option<&str>,
        method: Method,
        uri: &str,
        body: &str,
    ) -> (StatusCode, String) {
        let mut router = build_router(state.clone());
        if let Some(cn) = cn {
            router = router.layer(axum::Extension(ClientIdentity(cn.to_string())));
        }
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Sends one request as the given certificate identity.
    async fn call(
        state: &AppState,
        cn: Option<&str>,
        method: Method,
        uri: &str,
        body: &str,
    ) -> StatusCode {
        let mut router = build_router(state.clone());
        if let Some(cn) = cn {
            router = router.layer(axum::Extension(ClientIdentity(cn.to_string())));
        }
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        router.oneshot(req).await.unwrap().status()
    }

    const VOTE: &str = r#"{"term":1,"candidate_id":9,"last_log_index":0,"last_log_term":0}"#;

    async fn get_status(router: &Router, uri: &str) -> (StatusCode, String) {
        let req = axum::http::Request::builder()
            .uri(uri)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn the_real_router_serves_the_dashboard_and_its_status_api() {
        let (state, _dir) = sealed_state().await;
        let router = build_router(state).layer(axum::Extension(ClientIdentity("tester".into())));

        let (status, body) = get_status(&router, "/").await;
        assert_eq!(
            status, 200,
            "GET / used to be a 404 because the route was never mounted"
        );
        assert!(body.to_lowercase().contains("<html"));

        let (status, body) = get_status(&router, "/api/status").await;
        assert_eq!(status, 200);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["sealed"], true);
    }

    #[tokio::test]
    async fn sealed_vault_exposes_neither_listing_nor_deletion_through_the_real_router() {
        let (state, _dir) = sealed_state().await;
        let router = build_router(state).layer(axum::Extension(ClientIdentity("tester".into())));

        let (status, _) = get_status(&router, "/secrets").await;
        assert_eq!(status, 503);

        let del = axum::http::Request::builder()
            .method("DELETE")
            .uri("/secrets/x")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(router.clone().oneshot(del).await.unwrap().status(), 503);
    }

    #[tokio::test]
    async fn the_monitoring_routes_belong_to_monitors_and_admins_and_nobody_else() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());

        for path in ["/healthz", "/readyz", "/metrics"] {
            for cn in ["watcher", "root"] {
                assert_eq!(
                    call(&state, Some(cn), Method::GET, path, "").await,
                    StatusCode::OK,
                    "{cn} may call {path}"
                );
            }
            for cn in ["app-r", "app-w", "node2", "stranger"] {
                assert_eq!(
                    call(&state, Some(cn), Method::GET, path, "").await,
                    StatusCode::FORBIDDEN,
                    "{cn} must not call {path}"
                );
            }
            assert_eq!(
                call(&state, None, Method::GET, path, "").await,
                StatusCode::FORBIDDEN,
                "a request with no identity must not call {path}"
            );
        }
    }

    #[tokio::test]
    async fn a_monitor_is_refused_everything_that_is_not_monitoring() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());

        for (method, path) in [
            (Method::GET, "/secrets"),
            (Method::GET, "/secrets/k"),
            (Method::PUT, "/secrets/k"),
            (Method::DELETE, "/secrets/k"),
            (Method::GET, "/"),
            (Method::GET, "/api/status"),
            (Method::GET, "/cluster/status"),
            (Method::POST, "/sys/seal"),
            (Method::POST, "/sys/unseal"),
            (Method::DELETE, "/sys/unseal"),
            (Method::POST, "/sys/rewrap"),
            (Method::POST, "/sys/rotate"),
            (Method::POST, "/sys/rekey"),
            (Method::GET, "/sys/rekey"),
            (Method::DELETE, "/sys/rekey"),
            (Method::POST, "/sys/rekey/share"),
            (Method::GET, "/sys/members"),
            (Method::POST, "/sys/members"),
            (Method::GET, "/sys/audit-anchors"),
            (Method::GET, "/sys/crl"),
            (Method::POST, "/sys/crl"),
            (Method::POST, "/raft/vote"),
            (Method::POST, "/raft/append-entries"),
            (Method::POST, "/raft/install-snapshot"),
            (Method::POST, "/raft/seal-request"),
            (Method::POST, "/raft/forward/propose"),
            (Method::POST, "/raft/forward/read-index"),
            (Method::GET, "/raft/audit-log"),
            (Method::GET, "/sys/audit-replicas"),
            (Method::GET, "/sys/auto-unseal"),
            (Method::POST, "/sys/auto-unseal"),
            (Method::DELETE, "/sys/auto-unseal"),
        ] {
            assert_eq!(
                call(&state, Some("watcher"), method.clone(), path, "{}").await,
                StatusCode::FORBIDDEN,
                "a monitor must not reach {method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn metrics_count_real_events_and_never_name_identities_or_secrets() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());

        let put = call(
            &state,
            Some("app-w"),
            Method::PUT,
            "/secrets/db-password",
            "hunter2",
        )
        .await;
        assert_eq!(put, StatusCode::OK);
        let (s, body) = call_body(
            &state,
            Some("app-r"),
            Method::GET,
            "/secrets/db-password",
            "",
        )
        .await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "hunter2"));
        // A miss does not count as a read, and a refusal is counted as a denial.
        assert_eq!(
            call(&state, Some("app-r"), Method::GET, "/secrets/nope", "").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(
                &state,
                Some("watcher"),
                Method::GET,
                "/secrets/db-password",
                ""
            )
            .await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &state,
                Some("app-w"),
                Method::DELETE,
                "/secrets/db-password",
                ""
            )
            .await,
            StatusCode::NO_CONTENT
        );

        let (status, text) = call_body(&state, Some("watcher"), Method::GET, "/metrics", "").await;
        assert_eq!(status, StatusCode::OK);
        let value = |name: &str| -> f64 {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{name} ")))
                .unwrap_or_else(|| panic!("{name} missing in:\n{text}"))
                .parse()
                .unwrap()
        };
        assert_eq!(value("sentinel_secret_writes_total"), 1.0);
        assert_eq!(
            value("sentinel_secret_reads_total"),
            1.0,
            "the 404 must not count"
        );
        assert_eq!(value("sentinel_secret_deletes_total"), 1.0);
        assert_eq!(value("sentinel_authz_denials_total"), 1.0);
        assert_eq!(value("sentinel_sealed"), 0.0);

        for leaked in [
            "app-w",
            "app-r",
            "watcher",
            "root",
            "db-password",
            "hunter2",
            "nope",
        ] {
            assert!(
                !text.contains(leaked),
                "/metrics must not contain {leaked:?}:\n{text}"
            );
        }
    }

    #[tokio::test]
    async fn secrets_follow_the_reader_and_writer_roles() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());

        assert_eq!(
            call(&state, Some("app-w"), Method::PUT, "/secrets/k", "v").await,
            StatusCode::OK
        );
        assert_eq!(
            call(&state, Some("app-r"), Method::PUT, "/secrets/k", "v").await,
            StatusCode::FORBIDDEN,
            "readers cannot write"
        );
        assert_eq!(
            call(&state, Some("app-r"), Method::DELETE, "/secrets/k", "").await,
            StatusCode::FORBIDDEN,
            "readers cannot delete"
        );

        assert_eq!(
            call(&state, Some("app-r"), Method::GET, "/secrets/k", "").await,
            StatusCode::OK
        );
        assert_eq!(
            call(&state, Some("app-r"), Method::GET, "/secrets", "").await,
            StatusCode::OK
        );
        assert_eq!(
            call(&state, Some("app-w"), Method::GET, "/secrets/k", "").await,
            StatusCode::OK,
            "writers can read too"
        );

        assert_eq!(
            call(&state, Some("root"), Method::GET, "/secrets/k", "").await,
            StatusCode::FORBIDDEN,
            "admins cannot read secrets"
        );
        assert_eq!(
            call(&state, Some("node2"), Method::GET, "/secrets/k", "").await,
            StatusCode::FORBIDDEN,
            "a node certificate cannot read secrets"
        );
        assert_eq!(
            call(&state, Some("node2"), Method::PUT, "/secrets/k", "v").await,
            StatusCode::FORBIDDEN
        );

        assert_eq!(
            call(&state, Some("app-w"), Method::DELETE, "/secrets/k", "").await,
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn only_peers_may_call_the_cluster_protocol_which_was_the_original_hole() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());

        assert_eq!(
            call(&state, Some("node2"), Method::POST, "/raft/vote", VOTE).await,
            StatusCode::OK
        );
        for intruder in ["app-w", "app-r", "root", "stranger"] {
            assert_eq!(
                call(&state, Some(intruder), Method::POST, "/raft/vote", VOTE).await,
                StatusCode::FORBIDDEN,
                "{intruder}"
            );
            assert_eq!(
                call(
                    &state,
                    Some(intruder),
                    Method::POST,
                    "/raft/append-entries",
                    "{}"
                )
                .await,
                StatusCode::FORBIDDEN,
                "{intruder}"
            );
            assert_eq!(
                call(
                    &state,
                    Some(intruder),
                    Method::POST,
                    "/raft/install-snapshot",
                    "{}"
                )
                .await,
                StatusCode::FORBIDDEN,
                "{intruder}"
            );
            assert_eq!(
                call(
                    &state,
                    Some(intruder),
                    Method::POST,
                    "/raft/seal-request",
                    r#"{"reason":"x"}"#
                )
                .await,
                StatusCode::FORBIDDEN,
                "{intruder}"
            );
            // A client cannot hand the leader a command of its own making.
            for route in ["/raft/forward/propose", "/raft/forward/read-index"] {
                assert_eq!(
                    call(&state, Some(intruder), Method::POST, route, "").await,
                    StatusCode::FORBIDDEN,
                    "{intruder} {route}"
                );
            }
        }
    }

    #[tokio::test]
    async fn only_admins_may_rewrap() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        for who in ["app-w", "app-r", "node2", "watcher", "stranger"] {
            for uri in ["/sys/rewrap", "/sys/rewrap?dry_run=true"] {
                assert_eq!(
                    call(&state, Some(who), Method::POST, uri, "").await,
                    StatusCode::FORBIDDEN,
                    "{who} {uri}"
                );
            }
        }
        assert_eq!(
            call(
                &state,
                Some("root"),
                Method::POST,
                "/sys/rewrap?dry_run=true",
                ""
            )
            .await,
            StatusCode::OK
        );
    }

    /// The connection loop attaches the whole certificate identity; a URI or
    /// fingerprint entry in the policy is matched against it, and a second
    /// certificate that merely shares the Common Name gets nothing.
    #[tokio::test]
    async fn the_router_authorizes_by_uri_san_and_fingerprint_not_just_cn() {
        use crate::middleware::mtls::CertIdentity;
        let (mut state, _dir) = unsealed_state().await;
        let pinned = "ab".repeat(32);
        state.policy = Arc::new(
            Policy::new(
                &PolicyConfig {
                    admin_cns: list(&["uri:spiffe://sentinel/ops"]),
                    reader_cns: list(&[&format!("sha256:{pinned}")]),
                    allow_cn_identities: false,
                    ..Default::default()
                },
                false,
            )
            .unwrap(),
        );
        let as_cert = |cn: &str, uris: &[&str], sha256: &str| {
            let id = CertIdentity {
                cn: Some(cn.to_string()),
                uris: uris.iter().map(|u| u.to_string()).collect(),
                sha256: sha256.to_string(),
            };
            build_router(state.clone())
                .layer(axum::Extension(ClientIdentity(id.display_name())))
                .layer(axum::Extension(id))
        };
        let status_of = |router: Router, uri: &'static str| async move {
            let req = axum::http::Request::builder()
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        };

        let ops = as_cert("anything", &["spiffe://sentinel/ops"], &"01".repeat(32));
        assert_eq!(status_of(ops.clone(), "/sys/rekey").await, StatusCode::OK);
        assert_eq!(status_of(ops, "/secrets").await, StatusCode::FORBIDDEN);

        let reader = as_cert("app", &[], &pinned);
        assert_eq!(status_of(reader, "/secrets").await, StatusCode::OK);
        let twin = as_cert("app", &[], &"cd".repeat(32));
        assert_eq!(
            status_of(twin, "/secrets").await,
            StatusCode::FORBIDDEN,
            "same CN, different certificate"
        );
        let impostor = as_cert("spiffe://sentinel/ops", &[], &"ef".repeat(32));
        assert_eq!(
            status_of(impostor, "/sys/rekey").await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn only_admins_may_rotate_or_rekey() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        for who in ["app-w", "app-r", "node2", "watcher", "stranger"] {
            for (method, uri, body) in [
                (Method::POST, "/sys/rotate", ""),
                (Method::POST, "/sys/rekey", r#"{"canary":"00"}"#),
                (Method::GET, "/sys/rekey", ""),
                (Method::DELETE, "/sys/rekey", ""),
                (
                    Method::POST,
                    "/sys/rekey/share",
                    r#"{"holder_id":"x","key":"new","share":"00"}"#,
                ),
            ] {
                assert_eq!(
                    call(&state, Some(who), method.clone(), uri, body).await,
                    StatusCode::FORBIDDEN,
                    "{who} {method} {uri}"
                );
            }
        }
        assert!(
            state
                .storage
                .get(crate::keyring::KEYRING_KEY)
                .await
                .is_err(),
            "a refused rotation changes nothing"
        );
        assert_eq!(
            call(&state, Some("root"), Method::GET, "/sys/rekey", "").await,
            StatusCode::OK
        );
        assert_eq!(
            call(&state, Some("root"), Method::POST, "/sys/rotate", "").await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn only_admins_may_see_or_change_the_membership() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        let remove = r#"{"action":"remove","id":1}"#;
        for who in ["app-w", "app-r", "node2", "watcher", "stranger"] {
            for (method, body) in [(Method::GET, ""), (Method::POST, remove)] {
                assert_eq!(
                    call(&state, Some(who), method.clone(), "/sys/members", body).await,
                    StatusCode::FORBIDDEN,
                    "{who} {method}"
                );
            }
        }
        let (status, body) = call_body(&state, Some("root"), Method::GET, "/sys/members", "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["role"], "leader");
        assert_eq!(v["voters"][0]["id"], 1);
        assert_eq!(v["committed"], true);
        assert!(v["joint_old"].is_null());
    }

    #[tokio::test]
    async fn membership_changes_that_cannot_be_right_are_refused_before_anything_happens() {
        let (state, _dir) = unsealed_state().await;
        let leader = state.raft.node_id();
        for (body, want) in [
            // The only voter cannot be removed; an unknown node is not found.
            (
                format!(r#"{{"action":"remove","id":{leader}}}"#),
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"action":"remove","id":42}"#.to_string(),
                StatusCode::NOT_FOUND,
            ),
            // Already a voter; reserved id; an address that is not a base https URL.
            (
                format!(r#"{{"action":"add","id":{leader},"addr":"https://h:1"}}"#),
                StatusCode::CONFLICT,
            ),
            (
                r#"{"action":"add","id":0,"addr":"https://h:1"}"#.to_string(),
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"action":"add","id":4,"addr":"http://h:1"}"#.to_string(),
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"action":"add","id":4,"addr":"https://h:1/x"}"#.to_string(),
                StatusCode::BAD_REQUEST,
            ),
            // Not a request at all.
            (
                r#"{"action":"promote","id":4}"#.to_string(),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            assert_eq!(
                call(&state, Some("tester"), Method::POST, "/sys/members", &body).await,
                want,
                "{body}"
            );
        }
        let status = state.raft.membership().await.unwrap();
        assert_eq!(status.membership.voters.len(), 1, "nothing changed");
    }

    #[tokio::test]
    async fn only_admins_may_seal_unseal_or_reset() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        let kek = state.kek.clone();

        for who in ["app-w", "app-r", "node2", "stranger"] {
            assert_eq!(
                call(&state, Some(who), Method::POST, "/sys/seal", "").await,
                StatusCode::FORBIDDEN,
                "{who}"
            );
            assert_eq!(
                call(&state, Some(who), Method::DELETE, "/sys/unseal", "").await,
                StatusCode::FORBIDDEN,
                "{who}"
            );
            assert_eq!(
                call(
                    &state,
                    Some(who),
                    Method::POST,
                    "/sys/unseal",
                    r#"{"holder_id":"x","share":"00"}"#
                )
                .await,
                StatusCode::FORBIDDEN,
                "{who}"
            );
        }
        assert!(
            kek.lock().await.is_some(),
            "a refused seal request must leave the vault unsealed"
        );

        assert_eq!(
            call(&state, Some("root"), Method::POST, "/sys/seal", "").await,
            StatusCode::NO_CONTENT
        );
        assert!(kek.lock().await.is_none());
    }

    #[tokio::test]
    async fn the_dashboard_and_status_need_a_role_and_peers_do_not_qualify() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        for ok in ["root", "app-r", "app-w"] {
            assert_eq!(
                call(&state, Some(ok), Method::GET, "/api/status", "").await,
                StatusCode::OK,
                "{ok}"
            );
            assert_eq!(
                call(&state, Some(ok), Method::GET, "/cluster/status", "").await,
                StatusCode::OK,
                "{ok}"
            );
            assert_eq!(
                call(&state, Some(ok), Method::GET, "/", "").await,
                StatusCode::OK,
                "{ok}"
            );
        }
        for no in ["node2", "stranger"] {
            assert_eq!(
                call(&state, Some(no), Method::GET, "/api/status", "").await,
                StatusCode::FORBIDDEN,
                "{no}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_with_no_identity_at_all_is_refused_everywhere() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        for (m, uri) in [
            (Method::GET, "/secrets"),
            (Method::GET, "/api/status"),
            (Method::POST, "/raft/vote"),
            (Method::POST, "/sys/seal"),
        ] {
            assert_eq!(
                call(&state, None, m, uri, "{}").await,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
    }

    #[tokio::test]
    async fn denials_are_audited_once_not_once_per_request_and_the_chain_stays_valid() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        let audit = state.audit.clone();

        for _ in 0..50 {
            assert_eq!(
                call(&state, Some("mallory"), Method::POST, "/raft/vote", VOTE).await,
                StatusCode::FORBIDDEN
            );
        }
        let chain = audit.lock().await;
        let denials: Vec<_> = chain
            .entries()
            .iter()
            .filter(|e| e.event.starts_with("ACCESS DENIED: mallory"))
            .collect();
        assert_eq!(
            denials.len(),
            1,
            "50 identical denials must not grow the in-memory audit chain by 50"
        );
        assert!(
            denials[0].event.contains("POST /raft/vote") && denials[0].event.contains("ClusterRpc")
        );
        assert!(chain.verify().is_ok());
    }

    #[tokio::test]
    async fn a_peer_can_ask_the_leader_to_seal_the_whole_cluster() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        let kek = state.kek.clone();
        let audit = state.audit.clone();

        assert_eq!(
            call(
                &state,
                Some("node2"),
                Method::POST,
                "/raft/seal-request",
                r#"{"reason":"anomaly on node 2"}"#
            )
            .await,
            StatusCode::ACCEPTED
        );

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while kek.lock().await.is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the committed seal should have been applied");
        let chain = audit.lock().await;
        assert!(
            chain
                .entries()
                .iter()
                .any(|e| e.event.contains("requested by peer node2")
                    && e.event.contains("anomaly on node 2"))
        );
    }

    #[tokio::test]
    async fn a_seal_request_sent_to_a_node_that_is_not_the_leader_is_answered_421() {
        use crate::handlers::unseal::UnsealState;
        use crate::state::test_support::{build, default_detector};
        struct Silent;
        #[async_trait::async_trait]
        impl sentinel_consensus::Transport for Silent {
            async fn send_request_vote(
                &self,
                p: u64,
                _: sentinel_consensus::RequestVoteRequest,
            ) -> Result<sentinel_consensus::RequestVoteResponse, sentinel_consensus::TransportError>
            {
                Err(sentinel_consensus::TransportError::Unreachable(p))
            }
            async fn send_append_entries(
                &self,
                p: u64,
                _: sentinel_consensus::AppendEntriesRequest,
            ) -> Result<sentinel_consensus::AppendEntriesResponse, sentinel_consensus::TransportError>
            {
                Err(sentinel_consensus::TransportError::Unreachable(p))
            }
        }
        let kek = sentinel_crypto::SecretBytes::new(vec![0x42u8; 32]);
        let (mut state, _dir) = build(
            Some(kek),
            default_detector(),
            UnsealState::new(2),
            vec![2, 3],
            Arc::new(Silent),
            std::time::Duration::from_secs(1),
        )
        .await;
        state.policy = Arc::new(real_policy());
        assert_eq!(
            call(
                &state,
                Some("node2"),
                Method::POST,
                "/raft/seal-request",
                r#"{"reason":"x"}"#
            )
            .await,
            StatusCode::MISDIRECTED_REQUEST
        );
    }

    // ---- the snapshot route ----

    use crate::snapshot::{Image, MAX_REQUEST_BODY, encode_image, encode_request};
    use sentinel_consensus::{InstallSnapshotRequest, MAX_SNAPSHOT_BYTES};

    /// A well-formed snapshot message from "the leader" holding one secret
    /// of `value_len` bytes, at log index 5.
    fn snapshot_body(value_len: usize) -> Vec<u8> {
        let data = encode_image(
            &Image {
                last_seal_index: 0,
                secrets: vec![("secrets/big".into(), vec![7u8; value_len])],
                ..Default::default()
            },
            MAX_SNAPSHOT_BYTES,
        )
        .unwrap();
        encode_request(&InstallSnapshotRequest {
            instances: Default::default(),
            term: 99,
            leader_id: 2,
            last_included_index: 5,
            last_included_term: 1,
            membership: None,
            data,
        })
        .unwrap()
    }

    /// A snapshot's reply means "durable and handed over"; the state machine
    /// installs it a moment later. A test must not end (and delete its data
    /// directory) while that is still going on.
    async fn installed_by_the_state_machine(state: &AppState, index: u64) {
        let mut applied = state.applied.clone();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            applied.wait_for(|&v| v >= index),
        )
        .await
        .expect("the state machine installs the snapshot")
        .unwrap();
    }

    async fn call_raw(
        state: &AppState,
        cn: Option<&str>,
        uri: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        call_typed(state, cn, uri, "application/octet-stream", body).await
    }

    async fn call_typed(
        state: &AppState,
        cn: Option<&str>,
        uri: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let mut router = build_router(state.clone());
        if let Some(cn) = cn {
            router = router.layer(axum::Extension(ClientIdentity(cn.to_string())));
        }
        let req = axum::http::Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", content_type)
            .body(axum::body::Body::from(body))
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn a_peer_can_send_a_snapshot_through_the_real_router_and_it_is_installed() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        let (status, body) = call_raw(
            &state,
            Some("node2"),
            "/raft/install-snapshot",
            snapshot_body(10),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let reply: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["success"], true, "{reply}");
        assert_eq!(reply["match_index"], 5);
        assert_eq!(state.raft.snapshot_status().await.unwrap().installed, 1);
        installed_by_the_state_machine(&state, 5).await;
    }

    #[tokio::test]
    async fn the_snapshot_route_lifts_the_default_body_limit_but_has_one_of_its_own() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        // 3 MiB is past axum's 2 MiB default for every other route.
        let (status, body) = call_raw(
            &state,
            Some("node2"),
            "/raft/install-snapshot",
            snapshot_body(3 * 1024 * 1024),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        installed_by_the_state_machine(&state, 5).await;
        // The ordinary routes keep the default.
        let (status, _) = call_typed(
            &state,
            Some("node2"),
            "/raft/seal-request",
            "application/json",
            vec![b' '; 3 * 1024 * 1024],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        // And the snapshot route has a ceiling: the cap plus a little slack.
        let (status, _) = call_raw(
            &state,
            Some("node2"),
            "/raft/install-snapshot",
            vec![0u8; MAX_REQUEST_BODY + 1],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn garbage_is_a_400_and_a_non_peer_is_a_403_even_with_a_valid_snapshot() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        for garbage in [vec![], b"{}".to_vec(), vec![0xFF; 64], {
            let mut cut = snapshot_body(10);
            cut.truncate(20);
            cut
        }] {
            let (status, _) =
                call_raw(&state, Some("node2"), "/raft/install-snapshot", garbage).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        for intruder in ["app-w", "app-r", "root", "watcher", "stranger"] {
            let (status, _) = call_raw(
                &state,
                Some(intruder),
                "/raft/install-snapshot",
                snapshot_body(10),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{intruder}");
        }
        let (status, _) = call_raw(&state, None, "/raft/install-snapshot", snapshot_body(10)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "no identity at all");
        assert_eq!(
            state.raft.snapshot_status().await.unwrap().installed,
            0,
            "nothing above may have been installed"
        );
    }

    #[tokio::test]
    async fn the_metrics_report_a_snapshot_this_node_installed() {
        let (mut state, _dir) = unsealed_state().await;
        state.policy = Arc::new(real_policy());
        let (status, _) = call_raw(
            &state,
            Some("node2"),
            "/raft/install-snapshot",
            snapshot_body(10),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        installed_by_the_state_machine(&state, 5).await;

        let router = build_router(state.clone())
            .layer(axum::Extension(ClientIdentity("watcher".to_string())));
        let req = axum::http::Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let value = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{name} ")))
                .unwrap_or_else(|| panic!("{name} missing in\n{text}"))
                .to_string()
        };
        assert_eq!(value("sentinel_raft_snapshot_index"), "5");
        assert_eq!(value("sentinel_raft_snapshots_installed_total"), "1");
        assert_eq!(value("sentinel_raft_snapshots_taken_total"), "0");
        assert_eq!(value("sentinel_raft_snapshots_sent_total"), "0");
    }
}
