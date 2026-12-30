use std::error::Error;

use gantry_policy::{
    GantryConfig, HoldReason, HostPressureSample, JobDescriptor, PolitenessConfig, PsiMetric,
    RepoPoolConfig, TrustDecision, TrustTier, evaluate_capacity, evaluate_job_trust,
    parse_meminfo_available_mib, parse_psi_file,
};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn policy_plan_normalizes_capacity_and_repository_rules() -> TestResult {
    let mut cfg = GantryConfig::starter(
        "  worker  ",
        TrustTier::UnprivilegedPeer,
        &["Z/b".into(), "a/b".into(), "A/b".into()],
    )?;
    cfg.host.vcpus_per_slot = u32::MAX;
    cfg.repositories[1].label = "alpha".into();
    cfg.repositories[2].label = "beta".into();
    let pool = &mut cfg.repositories[1];
    pool.allow_workflows = vec!["tests".into(), "ci".into(), "tests".into()];
    pool.deny_workflows = vec!["release".into(), "deploy".into(), "deploy".into()];
    pool.deny_events = vec!["push".into(), "push".into(), "fork".into()];
    let plan = cfg.to_plan()?;
    assert_eq!(plan.schema, "gantry.policy-plan/v1");
    assert_eq!(plan.host.name, "worker");
    assert_eq!(plan.host.total_vcpus, 2 * u64::from(u32::MAX));
    assert_eq!(plan.host.total_memory_mib, 8192);
    assert_eq!(plan.politeness, cfg.politeness);
    let first = &plan.repositories[0];
    assert_eq!(first.repo, "a/b");
    assert_eq!(first.allow_workflows, ["ci", "tests"]);
    assert_eq!(first.deny_workflows, ["deploy", "release"]);
    assert_eq!(first.deny_events, ["fork", "push"]);
    assert_eq!(plan.repositories[1].repo, "A/b");
    assert_eq!(plan.repositories[2].repo, "Z/b");
    cfg.repositories.reverse();
    assert_eq!(cfg.to_plan()?, plan);
    assert!(plan.peer_guard_active);
    assert_eq!(
        plan.peer_denied_events,
        ["release", "deployment", "deployment_status"]
    );
    assert_eq!(
        plan.peer_denied_workflow_keywords,
        ["release", "deploy", "publish", "prod"]
    );
    cfg.host.trust_tier = TrustTier::Trusted;
    let trusted = cfg.to_plan()?;
    assert!(!trusted.peer_guard_active);
    assert_eq!(trusted.peer_denied_events, Vec::<String>::new());
    assert_eq!(trusted.peer_denied_workflow_keywords, Vec::<String>::new());
    assert_eq!(trusted.repositories, plan.repositories);
    Ok(())
}

#[test]
fn policy_plan_rejects_invalid_or_overflowing_capacity() -> TestResult {
    let mut cfg = GantryConfig::starter("worker", TrustTier::Trusted, &["a/b".into()])?;
    cfg.host.max_slots = 0;
    assert!(cfg.to_plan().is_err());
    cfg.host.max_slots = 2;
    cfg.host.memory_mib_per_slot = u64::MAX;
    assert!(cfg.validate().is_err());
    assert!(cfg.to_plan().is_err());
    let mut tied =
        GantryConfig::starter("worker", TrustTier::Trusted, &["a/b".into(), "A/b".into()])?;
    let tied_plan = tied.to_plan()?;
    tied.repositories.reverse();
    assert_eq!(tied.to_plan()?, tied_plan);
    Ok(())
}

#[test]
fn starter_config_roundtrips_and_rejects_invalid_values() -> TestResult {
    let cfg = GantryConfig::starter(
        "ws",
        TrustTier::UnprivilegedPeer,
        &["mattpjohnston/rathlin".to_owned()],
    )?;
    let raw = cfg.to_toml_string()?;
    let parsed = GantryConfig::from_toml_str(&raw)?;
    assert_eq!(parsed.host.name, "ws");
    assert_eq!(parsed.host.trust_tier, TrustTier::UnprivilegedPeer);
    assert!(
        parsed.repositories[0]
            .deny_events
            .contains(&"release".to_owned())
    );

    let bad_slots = raw.replace("max_slots = 2", "max_slots = 0");
    assert!(GantryConfig::from_toml_str(&bad_slots).is_err());

    let bad_slug = raw.replace("mattpjohnston/rathlin", "not-a-valid-slug");
    assert!(GantryConfig::from_toml_str(&bad_slug).is_err());
    Ok(())
}

#[test]
fn parses_linux_psi_and_meminfo_accurately() -> TestResult {
    let psi = parse_psi_file(
        "some avg10=12.50 avg60=4.25 avg300=1.00 total=123456\n\
         full avg10=1.75 avg60=0.50 avg300=0.10 total=999\n",
    )
    .ok_or("expected valid psi sample")?;
    assert!((psi.some_avg10 - 12.50).abs() < f64::EPSILON);
    assert!((psi.some_avg60 - 4.25).abs() < f64::EPSILON);
    assert!((psi.full_avg10 - 1.75).abs() < f64::EPSILON);
    assert!((psi.full_avg60 - 0.50).abs() < f64::EPSILON);
    assert!(parse_psi_file("").is_none());

    let mem = parse_meminfo_available_mib(
        "MemTotal:       32768000 kB\nMemFree:         2048000 kB\nMemAvailable:   16384000 kB\n",
    );
    assert_eq!(mem, Some(16_000));
    Ok(())
}

#[test]
fn capacity_evaluation_yields_under_pressure_pause_and_low_memory() {
    let policy = PolitenessConfig::default();
    let healthy = HostPressureSample {
        cpu: PsiMetric {
            some_avg10: 5.0,
            ..PsiMetric::default()
        },
        io: PsiMetric {
            some_avg10: 2.0,
            ..PsiMetric::default()
        },
        memory: PsiMetric {
            some_avg10: 1.0,
            ..PsiMetric::default()
        },
        available_memory_mib: 16_384,
    };

    let d = evaluate_capacity(&policy, &healthy, false, 4, 4096, 0);
    assert_eq!(d.target_slots, 3);
    assert_eq!(d.hold_reason, None);

    // Outstanding committed guest memory reduces admissible headroom (prevents overcommit).
    let with_committed = evaluate_capacity(&policy, &healthy, false, 4, 4096, 8192);
    assert_eq!(with_committed.target_slots, 1);
    assert_eq!(with_committed.hold_reason, None);

    let paused = evaluate_capacity(&policy, &healthy, true, 4, 4096, 0);
    assert_eq!(paused.target_slots, 0);
    assert_eq!(paused.hold_reason, Some(HoldReason::Paused));

    let mem_hot = HostPressureSample {
        memory: PsiMetric {
            some_avg10: 11.0,
            ..PsiMetric::default()
        },
        ..healthy
    };
    assert_eq!(
        evaluate_capacity(&policy, &mem_hot, false, 4, 4096, 0).hold_reason,
        Some(HoldReason::MemoryPressure)
    );

    let io_hot = HostPressureSample {
        io: PsiMetric {
            some_avg10: 20.0,
            ..PsiMetric::default()
        },
        ..healthy
    };
    assert_eq!(
        evaluate_capacity(&policy, &io_hot, false, 4, 4096, 0).hold_reason,
        Some(HoldReason::IoPressure)
    );

    let low_ram = HostPressureSample {
        available_memory_mib: 5000,
        ..healthy
    };
    assert_eq!(
        evaluate_capacity(&policy, &low_ram, false, 4, 4096, 0).hold_reason,
        Some(HoldReason::LowMemoryHeadroom)
    );
}

#[test]
fn capacity_admits_whole_slots_up_to_the_configured_limit() {
    let policy = PolitenessConfig::default();
    let per_slot = 1024;
    let max_slots = 3;
    for committed in [0, 1536] {
        // Check each exact fit and one MiB short, including a slot beyond the cap.
        for slots in 1..=max_slots + 1 {
            let threshold = policy.min_free_memory_mib + committed + u64::from(slots) * per_slot;
            for (available, expected) in [(threshold - 1, slots - 1), (threshold, slots)] {
                let sample = HostPressureSample {
                    available_memory_mib: available,
                    ..HostPressureSample::default()
                };
                let decision =
                    evaluate_capacity(&policy, &sample, false, max_slots, per_slot, committed);
                assert_eq!(
                    decision.target_slots,
                    expected.min(max_slots),
                    "{available} MiB available, {committed} MiB committed"
                );
            }
        }
    }
}

#[test]
fn peer_trust_tier_blocks_release_and_deploy_workflows_before_acquisition() {
    let empty_pool = RepoPoolConfig {
        repo: "mattpjohnston/recordsin".to_owned(),
        label: "gantry-linux-x64".to_owned(),
        allow_workflows: Vec::new(),
        deny_workflows: Vec::new(),
        deny_events: Vec::new(),
    };
    let pool = RepoPoolConfig {
        allow_workflows: vec!["ci.yml".to_owned()],
        ..empty_pool.clone()
    };

    let ci_pr = JobDescriptor {
        owner: "mattpjohnston".to_owned(),
        repo: "recordsin".to_owned(),
        workflow_ref: "mattpjohnston/recordsin/.github/workflows/ci.yml@refs/pull/10/merge"
            .to_owned(),
        job_display_name: "checks".to_owned(),
        event_name: "pull_request".to_owned(),
        labels: vec!["gantry-linux-x64".to_owned()],
    };
    assert!(matches!(
        evaluate_job_trust(TrustTier::UnprivilegedPeer, &empty_pool, &ci_pr),
        TrustDecision::Deny { .. }
    ));
    assert_eq!(
        evaluate_job_trust(TrustTier::UnprivilegedPeer, &pool, &ci_pr),
        TrustDecision::Allow
    );

    let release_job = JobDescriptor {
        workflow_ref: "mattpjohnston/recordsin/.github/workflows/release.yml@refs/tags/v1.0.0"
            .to_owned(),
        event_name: "push".to_owned(),
        ..ci_pr.clone()
    };
    assert!(matches!(
        evaluate_job_trust(TrustTier::UnprivilegedPeer, &pool, &release_job),
        TrustDecision::Deny { .. }
    ));
    assert_eq!(
        evaluate_job_trust(TrustTier::Trusted, &empty_pool, &release_job),
        TrustDecision::Allow
    );

    let deploy_event = JobDescriptor {
        event_name: "deployment".to_owned(),
        ..ci_pr.clone()
    };
    assert!(matches!(
        evaluate_job_trust(TrustTier::UnprivilegedPeer, &pool, &deploy_event),
        TrustDecision::Deny { .. }
    ));

    let wrong_repo = JobDescriptor {
        repo: "other-repo".to_owned(),
        ..ci_pr
    };
    assert!(matches!(
        evaluate_job_trust(TrustTier::Trusted, &pool, &wrong_repo),
        TrustDecision::Deny { .. }
    ));
}
