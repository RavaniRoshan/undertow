//! Property tests for the persisted schema: every stored record must survive
//! JSON serialization unchanged, and every enum name must parse back to itself.

use proptest::prelude::*;
use undertow_model::{
    CaptureProfile, Confidence, Coverage, Event, EventKind, ExitKind, PathResolution, ProcId,
    RunId, RunRecord, RunState, SCHEMA_VERSION, Severity, SyscallResult,
};

const KINDS: &[EventKind] = &[
    EventKind::ProcessFork,
    EventKind::ProcessVfork,
    EventKind::ProcessClone,
    EventKind::ProcessExec,
    EventKind::ProcessExit,
    EventKind::FileOpen,
    EventKind::FileClose,
    EventKind::FileDup,
    EventKind::FileStat,
    EventKind::FileRename,
    EventKind::FileUnlink,
    EventKind::DirChange,
    EventKind::DirCreate,
    EventKind::DirRemove,
    EventKind::NetConnect,
    EventKind::NetBind,
    EventKind::Signal,
    EventKind::Gap,
    EventKind::UnsupportedAbi,
    EventKind::TraceError,
];

fn any_kind() -> impl Strategy<Value = EventKind> {
    (0..KINDS.len()).prop_map(|index| KINDS[index])
}

fn any_coverage() -> impl Strategy<Value = Coverage> {
    prop_oneof![
        Just(Coverage::Observed),
        Just(Coverage::Inferred),
        Just(Coverage::Unknown),
        Just(Coverage::Redacted),
    ]
}

fn any_path_resolution() -> impl Strategy<Value = PathResolution> {
    prop_oneof![
        Just(PathResolution::WorkspaceRelative),
        Just(PathResolution::Absolute),
        Just(PathResolution::Hashed),
        Just(PathResolution::Unknown),
    ]
}

proptest! {
    #[test]
    fn event_json_round_trips(
        seq in any::<u64>(),
        mono_ns in any::<u64>(),
        kind in any_kind(),
        ok in any::<bool>(),
        errno in proptest::option::of("[A-Z]{3,12}"),
        coverage in any_coverage(),
        duration_ns in proptest::option::of(any::<u64>()),
        path in "[a-zA-Z0-9_./-]{0,64}",
        resolution in any_path_resolution(),
    ) {
        let event = Event {
            schema_version: SCHEMA_VERSION,
            run_id: RunId::new("r-proptest"),
            seq,
            mono_ns,
            process_id: ProcId::new("p-1"),
            kind,
            result: SyscallResult { ok, errno },
            data: serde_json::json!({ "path": path, "resolution": resolution }),
            coverage,
            duration_ns,
        };
        let encoded = serde_json::to_string(&event).unwrap();
        let decoded: Event = serde_json::from_str(&encoded).unwrap();
        prop_assert_eq!(event, decoded);
    }

    #[test]
    fn event_kind_names_round_trip(kind in any_kind()) {
        let parsed: EventKind = kind.as_str().parse().unwrap();
        prop_assert_eq!(kind, parsed);
    }

    #[test]
    fn run_record_json_round_trips(
        label in proptest::option::of("[a-z ]{0,24}"),
        state in prop_oneof![
            Just(RunState::Starting), Just(RunState::Running), Just(RunState::Complete),
            Just(RunState::Incomplete), Just(RunState::Aborted),
        ],
        exit_kind in prop_oneof![
            Just(ExitKind::Exited), Just(ExitKind::Signaled),
            Just(ExitKind::ToolError), Just(ExitKind::Unknown),
        ],
        exit_code in proptest::option::of(any::<i32>()),
        profile in prop_oneof![
            Just(CaptureProfile::Workspace), Just(CaptureProfile::Hash), Just(CaptureProfile::Raw),
        ],
        dropped in any::<u64>(),
    ) {
        let run = RunRecord {
            schema_version: SCHEMA_VERSION,
            id: RunId::new("r-prop"),
            label,
            started_at: 1_700_000_000_000,
            completed_at: Some(1_700_000_000_250),
            state,
            exit_kind,
            exit_code,
            capture_profile: profile,
            coverage: undertow_model::CoverageSummary::complete(),
            dropped_count: dropped,
        };
        let encoded = serde_json::to_string(&run).unwrap();
        let decoded: RunRecord = serde_json::from_str(&encoded).unwrap();
        prop_assert_eq!(run, decoded);
    }
}

#[test]
fn enum_names_are_stable() {
    for kind in KINDS {
        assert_eq!(kind.as_str().parse::<EventKind>().unwrap(), *kind);
    }
    for state in [
        RunState::Starting,
        RunState::Running,
        RunState::Complete,
        RunState::Incomplete,
        RunState::Aborted,
    ] {
        assert_eq!(RunState::from_name(state.as_str()), Some(state));
    }
    for kind in [
        ExitKind::Exited,
        ExitKind::Signaled,
        ExitKind::ToolError,
        ExitKind::Unknown,
    ] {
        assert_eq!(ExitKind::from_name(kind.as_str()), Some(kind));
    }
    for profile in [
        CaptureProfile::Workspace,
        CaptureProfile::Hash,
        CaptureProfile::Raw,
    ] {
        assert_eq!(CaptureProfile::from_name(profile.as_str()), Some(profile));
        assert_eq!(profile.as_str().parse::<CaptureProfile>().unwrap(), profile);
    }
    for severity in [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
    ] {
        assert_eq!(Severity::from_name(severity.as_str()), Some(severity));
    }
    for confidence in [
        Confidence::Unknown,
        Confidence::Inferred,
        Confidence::Observed,
    ] {
        assert_eq!(Confidence::from_name(confidence.as_str()), Some(confidence));
    }
    assert!(Confidence::from_name("nope").is_none());
}
