use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use crate::common;
use crate::harness::RestTestHarness;

/// Returns a minimal manifest body for one durable agent session.
fn agent_manifest(name: &str) -> Value {
    json!({
        "manifest": {
            "name": name,
            "execution": {
                "image": "ghcr.io/mantissa/demo-agent:latest",
                "resources": {
                    "cpu_millis": 250,
                    "memory_mb": 128
                }
            }
        }
    })
}

/// Submits one durable agent session and returns its id plus decoded body.
async fn submit_agent_session(harness: &RestTestHarness, name: &str) -> (String, Value) {
    let (status, value) = harness
        .json_request(
            Method::POST,
            "/v1/agents/sessions",
            true,
            Some(agent_manifest(name)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let session_id = value["session_id"]
        .as_str()
        .expect("agent submit returns session id")
        .to_string();
    (session_id, value)
}

local_test!(rest_agents_submit_list_and_inspect_session, {
    let harness = RestTestHarness::new().await;
    let (session_id, _value) = submit_agent_session(&harness, "rest-agent-read").await;

    let (status, value) = harness
        .json_request(Method::GET, "/v1/agents/sessions", true, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        value
            .as_array()
            .expect("agent sessions response is array")
            .iter()
            .any(|session| session["id"] == session_id && session["name"] == "rest-agent-read")
    );

    let (status, value) = harness
        .json_request(
            Method::GET,
            &format!("/v1/agents/sessions/{session_id}"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["session"]["id"], session_id);
    assert_eq!(value["session"]["name"], "rest-agent-read");
    assert_eq!(value["session"]["filesystem_lifetime"], "run");
    assert_eq!(value["session"].get("bound_node_id"), Some(&Value::Null));
    assert!(value["session"]["saved_run_id"].is_null());
});

local_test!(rest_agents_accept_input_for_waiting_session, {
    let harness = RestTestHarness::new().await;
    let (session_id, _value) = submit_agent_session(&harness, "rest-agent-input").await;

    let (status, value) = harness
        .json_request(
            Method::POST,
            &format!("/v1/agents/sessions/{session_id}/input"),
            true,
            Some(json!({"input": "continue"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["accepted"], true);
    let id = value["run_id"].as_str().expect("accepted run ID");
    assert!(uuid::Uuid::parse_str(id).is_ok(), "invalid run ID {id}");
});

local_test!(rest_agent_input_distinguishes_missing_and_stale_sessions, {
    let harness = RestTestHarness::new().await;
    let (session, _) = submit_agent_session(&harness, "rest-agent-version").await;
    let missing = uuid::Uuid::new_v4().to_string();

    for (id, expected) in [
        (missing, StatusCode::NOT_FOUND),
        (session, StatusCode::CONFLICT),
    ] {
        let request = json!({
            "input": "continue",
            "expected_version": 100,
            "run_id": uuid::Uuid::new_v4()
        });
        let (status, response) = harness
            .json_request(
                Method::POST,
                &format!("/v1/agents/sessions/{id}/input"),
                true,
                Some(request),
            )
            .await;

        assert_eq!(
            status, expected,
            "input for session {id} returned {response}"
        );
    }
});

local_test!(rest_agents_retry_submission_reuses_the_original_ids, {
    let harness = RestTestHarness::new().await;
    let session_id = uuid::Uuid::new_v4().to_string();
    let run_id = uuid::Uuid::new_v4().to_string();
    let mut request = agent_manifest("retry-submission");
    request["session_id"] = json!(session_id);
    request["run_id"] = json!(run_id);
    request["manifest"]["pending_input"] = json!("write the patch");

    for attempt in ["first submission", "retry after lost response"] {
        let (status, response) = harness
            .json_request(
                Method::POST,
                "/v1/agents/sessions",
                true,
                Some(request.clone()),
            )
            .await;

        assert_eq!(status, StatusCode::OK, "{attempt}: {response}");
        assert_eq!(response["session_id"], session_id, "{attempt}");
        assert_eq!(response["run_id"], run_id, "{attempt}");
    }

    request["manifest"]["pending_input"] = json!("replace the original prompt");
    let (status, _) = harness
        .json_request(Method::POST, "/v1/agents/sessions", true, Some(request))
        .await;
    assert!(
        status.is_client_error(),
        "accepted conflicting reuse of the session ID"
    );
});

local_test!(rest_agents_list_runs_for_session, {
    let harness = RestTestHarness::new().await;
    let (session_id, _value) = submit_agent_session(&harness, "rest-agent-runs").await;

    let (status, value) = harness
        .json_request(
            Method::GET,
            &format!("/v1/agents/sessions/{session_id}/runs"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        value
            .as_array()
            .expect("agent runs response is array")
            .len()
            <= 1
    );
});

local_test!(rest_agents_close_and_delete_closed_session, {
    let harness = RestTestHarness::new().await;
    let (session_id, _value) = submit_agent_session(&harness, "rest-agent-delete").await;

    let (status, value) = harness
        .json_request(
            Method::GET,
            &format!("/v1/agents/sessions/{session_id}"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["session"]["name"], "rest-agent-delete");
    assert_eq!(value["session"]["status"], "waiting_input");

    let (status, value) = harness
        .json_request(
            Method::POST,
            &format!("/v1/agents/sessions/{session_id}/close"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["status"], "closed");

    let (status, value) = harness
        .json_request(
            Method::DELETE,
            &format!("/v1/agents/sessions/{session_id}"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["id"], session_id);
    assert_eq!(value["status"], "closed");
});

local_test!(
    rest_agent_snapshots_require_authorization_and_an_exact_save,
    {
        let harness = RestTestHarness::new().await;
        let (session, _) = submit_agent_session(&harness, "rest-agent-snapshot").await;
        let path = format!("/v1/agents/sessions/{session}/snapshots");
        let request = json!({
            "saved_run_id": uuid::Uuid::new_v4(),
            "name": "snapshots/review:v1"
        });

        let (status, _) = harness
            .json_request(Method::POST, &path, false, Some(request.clone()))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (status, _) = harness
            .json_request(Method::POST, &path, true, Some(json!({})))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "missing saved_run_id");

        let (status, error) = harness
            .json_request(Method::POST, &path, true, Some(request))
            .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "run-scoped session was exportable"
        );
        assert!(
            error["message"]
                .as_str()
                .is_some_and(|message| message.contains("filesystem_lifetime"))
        );
    }
);

local_test!(rest_agents_reject_invalid_manifest_and_session_id, {
    let harness = RestTestHarness::new().await;

    let (status, value) = harness
        .json_request(
            Method::POST,
            "/v1/agents/sessions",
            true,
            Some(json!({"manifest": {"name": "bad-agent"}, "extra": true})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");

    let (status, value) = harness
        .json_request(
            Method::POST,
            "/v1/agents/sessions",
            true,
            Some(json!({"manifest": {"name": ""}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");

    let (status, value) = harness
        .json_request(Method::GET, "/v1/agents/sessions/not-a-uuid", true, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");

    let missing_session_id = uuid::Uuid::new_v4();
    let (status, value) = harness
        .json_request(
            Method::GET,
            &format!("/v1/agents/sessions/{missing_session_id}"),
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["code"], "not_found");
});
