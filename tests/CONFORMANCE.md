# Conformance coverage

Maps the conformance items of the plugin protocol ([plugin-protocol.md §7.2](../docs/spec/plugin-protocol.md#72-conformance-suites): store S, sandbox X, relay R, agent A) and of broker protocol v1 ([broker-protocol.md §1.12](../docs/spec/broker-protocol.md#112-conformance): broker B) to the tests that check them. The suites are `conformance_{store,sandbox,relay,agent,broker}.rs`; the other files named here are the area tests (`tests/<area>.rs`) or unit tests in the crates.

Store items marked *each store* run once per store (`<test>::{age_git,dir,one_password,himitsu,vault_kv}`): age-git, the dir helper, the 1Password helper against `scripts/op-stub.py`, the Himitsu helper against `scripts/himitsu-stub.py`, and the built-in Vault client against the KV stub in `tests/common`. *core* items check how pazz treats a helper's answers, through `mangled` (the dir helper behind a wrapper that alters its answers).

A test commented "pins current behaviour" fixes a choice the spec doesn't make (some are open questions in plugin-protocol.md), so changing it takes a deliberate edit.

## Store

| # | Tests |
|---|---|
| S1 | each store: `s1_a_helper_says_hello_in_version_1` (helpers); core: `s1_unknown_hello_fields_are_ignored_and_another_version_or_kind_refused` (`kind:"store"` accepted, `kind:"issuer"` refused) |
| S2 | each store: `s2_values_round_trip`; `backend.rs::a_backend_vault_stores_lists_and_runs_with_values_from_its_store` |
| S3 | each store: `s3_a_missing_name_is_omitted_not_an_error`; core: `s3_a_listed_name_the_store_gives_no_value_for_is_skipped` |
| S4 | each store: `s4_hundreds_of_names_in_one_run` (500 names); core: `s4_a_run_asks_for_every_value_in_one_request` |
| S5 | core: `s5_values_the_store_was_not_asked_for_are_dropped` |
| S6 | `backend.rs::a_store_cannot_hand_pazz_a_path_outside_its_names` |
| S7 | each store: `s7_a_name_in_another_case_is_taken` (age-git: filesystem-dependent, asserted on macOS only); `backend.rs::agents_cannot_overwrite_a_store_value_through_another_case` |
| S8 | each store: `s8_delete_removes_from_list_and_get` |
| S9 | each store: `s9_every_metadata_field_round_trips` (backends refuse `tag --reach`, pinned); `backend.rs::the_built_in_vault_client_keeps_every_metadata_field`; `s9_a_refused_tag_changes_no_metadata` |
| S10 | each store: `s10_absent_metadata_reads_as_none`; malformed: `backend.rs::metadata_the_store_fails_to_give_is_never_written_back_empty` |
| S11 | core: `s11_a_read_only_store_refuses_every_change` |
| S12 | core: `s12_a_store_without_metadata_cannot_be_tagged` |
| S13 | core: `s13_a_failing_list_is_an_error_not_an_empty_vault`; `backend.rs::a_failing_helper_is_an_error_not_an_empty_vault` |
| S14 | core: `s14_an_answer_that_is_not_json_is_an_error` |
| S15 | core: `s15_what_a_helper_leaves_running_is_stopped`; the 2-minute deadline: `s15_a_helper_that_never_answers_is_stopped_after_two_minutes` (ignored, slow: `cargo test --features fast-kdf --test conformance_store -- --ignored s15`); Windows job object: unit tests in `pazz-store-helper` (`windows_tests`) |
| S16 | core: `s16_a_helper_s_error_never_reaches_an_agent_through_the_broker` |
| S17 | `backend.rs::an_agent_session_cannot_reach_the_store_s_data_or_credentials` (Claude); `conformance_sandbox.rs::x5_codex_is_denied_the_store_s_data_and_credentials` (Codex) |
| S18 | each store: `s18_agents_cannot_delete_move_or_overwrite` (age-git allows it, pinned, plugin-protocol.md open question 7; the rule is `Guarded`'s); `backend.rs::agents_cannot_remove_from_a_store`, `agents_cannot_move_or_overwrite_in_a_store`, `agents_cannot_overwrite_a_store_value_through_another_case` |
| S19 | `backend.rs::a_store_cannot_send_a_tagged_secret_to_any_host` |
| S20 | path: `s20_a_helper_not_kept_by_absolute_path_is_refused`, `backend.rs::the_helper_is_kept_by_absolute_path`; hash pin: `s20_a_helper_that_changed_since_it_was_pinned_is_refused_until_re_pinned` (pinned at `vault add`, a changed helper never runs, agents can't re-pin, `vault pin` re-pins), `s20_a_helper_without_a_pin_is_refused` |

Real stores: `scripts/e2e-backend.sh` (OpenBao), `scripts/e2e-1password.sh` (`OP_REAL=1`), `scripts/e2e-himitsu.sh`.

## Sandbox

Fake agent binaries check what pazz hands each sandbox; that the real sandboxes enforce it is `scripts/e2e-agents.sh` (runs `scripts/e2e-agent.sh` inside each agent), and the Windows agent container is `scripts/e2e-container.sh` / `.ps1`. What each native sandbox renders from a fixed `Plan` is pinned byte for byte by golden files: `pazz-agent-claude` `tests::settings_match_the_golden_files`, `brokered_settings_match_the_golden_file`; `pazz-agent-codex` `tests::overrides_match_the_golden_files`, `brokered_overrides_match_the_golden_file`.

| # | Tests |
|---|---|
| X1 | `x1_every_vault_the_config_and_the_unlock_sockets_are_denied_to_both_agents`; `launch.rs::claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets`, `codex_gets_deny_read_profile_and_broker_releases_everything_allowed`, `the_config_stays_private_without_a_default_vault`; enforcement: e2e-agents.sh |
| X2 | `launch.rs::the_unlocked_key_is_refused_to_sandboxed_processes` (macOS), `the_unlocked_key_is_refused_to_processes_that_gained_no_new_privs` (Linux); e2e-agent.sh "unlock sock" |
| X3 | `launch.rs::claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets` (allowUnixSockets), `settings_also_protect_the_socket_directory_and_proc`, `codex_sandbox_reaches_the_broker_but_not_the_vault` (needs a real codex) |
| X4 | `launch.rs::neither_agent_can_change_what_git_runs` |
| X5 | `x5_codex_is_denied_the_store_s_data_and_credentials`; `backend.rs::an_agent_session_cannot_reach_the_store_s_data_or_credentials` |
| X6 | `launch.rs::flags_and_settings_that_would_open_the_sandbox_are_refused` |
| X7 | `launch.rs::a_project_cannot_widen_the_sandbox_without_asking`, `a_project_env_that_changes_how_hooks_run_needs_asking`, `a_project_codex_config_that_runs_or_widens_needs_asking` |
| X8 | `x8_claude_s_sandbox_must_fail_rather_than_run_unsandboxed`, `x8_codex_starts_only_after_its_sandbox_kept_a_test_command_out`; with a real Codex, `launch.rs::codex_sandbox_reaches_the_broker_but_not_the_vault`; `x8_a_missing_agent_is_an_error_and_leaves_nothing_behind`, `x8_a_store_that_cannot_say_what_to_hide_stops_the_session`; `launch.rs::masking_needs_a_claude_code_that_supports_it`; a real sandbox failing to start: e2e-agents.sh; WSL refusal: unit test `only_a_wsl_drive_mount_counts_as_a_windows_program` |
| X9 | `x9_a_codex_session_cleans_up_and_relocks`; `launch.rs::claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets`, `a_session_that_unlocked_the_vault_locks_it_again`, `a_session_refused_after_unlocking_leaves_the_vault_locked`, `a_session_that_unlocked_leaves_the_vault_unlocked_for_another_still_running`; `broker.rs::a_session_broker_stops_and_removes_its_socket_when_the_session_ends` |
| X10 | `launch.rs::a_session_never_gets_an_environment_the_vault_protects`, `hosted_tokens_of_protected_environments_and_parent_scopes_stay_out_of_the_session` |
| X11 | `x11_without_held_secrets_the_network_is_not_narrowed` (pinned); `launch.rs::claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets`, `reach_hosts_open_the_network_without_receiving_the_credential`, `grants_widen_the_sandbox_for_the_project_and_only_when_you_set_them`; egress: e2e-agent.sh "token injected on egress" |

## Relay

| # | Tests |
|---|---|
| R1 | `r1_tagged_values_are_nowhere_in_the_commands_environment` (HTTP and Postgres in one run); `broker.rs::host_tagged_secrets_reach_the_command_only_as_placeholders`, `a_database_placeholder_logs_in_only_at_its_tagged_host` |
| R2 | `broker.rs::through_the_proxy_a_value_goes_only_to_its_own_host_and_other_hosts_pass_untouched`, `a_database_placeholder_logs_in_only_at_its_tagged_host`; unit test `pazz-proxy` `tests::only_tokens_this_broker_issued_are_accepted_until_revoked` |
| R3 | unit tests in `pazz-proxy`: `echoes_are_masked_in_any_form_and_across_reads`, `chunked_responses_are_unframed_before_masking`, `echoes_in_other_writers_encodings_are_masked_too`, `interim_responses_and_chunk_framing_cannot_split_an_echo_past_the_mask`; through the binary: e2e-backend.sh (httpbin.org echo), since the gateway always dials port 443 with a verified certificate |
| R4 | `r4_a_database_placeholder_is_unusable_once_its_run_has_ended`; HTTP: `broker.rs::host_tagged_secrets_reach_the_command_only_as_placeholders` |
| R5 | `r5_a_secret_tagged_only_with_wildcards_is_refused_and_nothing_else_is_released`; `broker.rs::tagged_aws_keys_are_refused_where_nothing_can_re_sign_them`, `a_database_placeholder_logs_in_only_at_its_tagged_host` (host mismatch) |
| R6 | unit tests in `pazz-proxy`: `a_failed_issue_revokes_the_tokens_issued_before_it` (a relay refusing a value part-way), `at_the_cap_a_partly_issued_run_leaves_no_token_behind` (the 10,000-token cap); the R5 test pins that every check runs before any token is issued |
| R7 | `r7_a_database_relay_verifies_the_servers_certificate_when_the_url_says_so` (self-signed refused with `verify-full`, accepted with `require` as libpq does); HTTP upstream TLS: e2e-backend.sh (success path only), `crates/pazz-proxy/src/http.rs` |

Real upstreams: `scripts/e2e-postgres.sh`, `scripts/e2e-backend.sh`.

## Agent

| # | Tests |
|---|---|
| A1 | `guards.rs::hook_blocks_revealing_and_access_changing_commands`, `hook_blocks_file_tools_touching_pazz_state`, `hook_blocks_input_it_cannot_read`; `audit.rs::hook_blocks_reported_bypasses`, `hook_allows_what_agents_are_told_to_use_and_still_blocks_the_rest`; `launch.rs::the_hook_still_blocks_inside_a_brokered_session` |
| A2 | `features.rs::the_prompt_guard_stops_pasted_credentials_but_not_ordinary_text`; wiring: `launch.rs::claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets`, `codex_gets_the_prompt_guard_and_refuses_bypassing_hook_trust` |
| A3 | `a3_brokered_sessions_get_the_hook_and_the_instructions` (behind `pazz broker`/`pazz container` too, with no file written into the project); `launch.rs::claude_runs_sandboxed_with_a_private_broker_and_masked_hosted_secrets`, `codex_gets_the_prompt_guard_and_refuses_bypassing_hook_trust`; real agents: e2e-agents.sh |
| A4 | `a4_scan_reads_codex_transcripts_too`; `features.rs::scan_marks_values_found_in_agent_transcripts_as_exposed` (Claude Code); the adapters' dirs: unit test `agents::tests::the_adapters_mark_what_pazz_has_always_recognised` |
| A5 | `a5_every_marker_refuses_every_revealing_command`; `guards.rs::agent_session_cannot_show_grep_or_edit`, `agent_markers_are_all_recognised`, `no_mask_is_refused_for_agents`, `generate_in_agent_session_stores_but_never_prints`, `reveal_override_is_ignored_inside_agent_sessions`; the adapters' markers: unit test `agents::tests::the_adapters_mark_what_pazz_has_always_recognised` |

## Broker

Raw request lines on a running `pazz broker`, as a third-party client sends them; through a container's relay, `container.rs::the_relay_carries_the_protocol_version_and_error_codes`. Each decision's code, and each caller's policy (session, deployment, protected environments, approvals), against a fake host: unit tests `pazz-broker` `answer_tests::*`; the wire's own rules (codes through error context, unknown and missing codes read as `internal`, a success unchanged from v0): `pazz-core` `wire::tests`.

| # | Tests |
|---|---|
| B1 | `b1_hello_answers_the_version` (with and without `version`) |
| B2 | `b2_another_major_version_is_refused_on_every_op` (tunnel ops too); `answer_tests::another_major_version_is_refused_before_anything_is_decided` |
| B3 | `b3_a_client_from_before_v1_is_answered_as_before`; `answer_tests::hello_answers_the_version_to_every_caller_and_clients_before_v1_are_answered` |
| B4 | `b4_unknown_request_fields_are_ignored` |
| B5 | `b5_every_failure_carries_a_code_from_the_closed_set` (including a refused uid, answered before its request is read); `answer_tests::refusals_carry_their_codes`, `approvals_answer_declined_or_no_answer_and_decide_before_any_value_is_read`, `a_protected_environment_gains_only_approved_new_entries`, `a_deployment_is_read_only` |
| B6 | `b6_pazz_branches_on_the_code_not_the_text` (`import` keeps an existing name on `exists`) |
