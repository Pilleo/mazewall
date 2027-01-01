# Repository scripts

| Owner | Entry points |
|---|---|
| Build and CI | [Containerized tests](run_containerized_tests.sh), [confined tests](run_confined_helper_tests.sh), [polite parallel Gradle wrapper](gradlew-polite), [CI cache identity](ci_cache_key.sh), [CI required gate](ci_required_gate.py), and [dependency lock sync](sync_dependency_locks.sh) |
| Release | [Staged Maven upload](upload_staged_maven.py), [Central Portal bundle publisher](publish_central_portal.py) |
| Backlog and checkout maintenance | [ADK](adkw), [structural search](sg.sh), [Git hooks](hooks/), and [script regression tests](tests/) |

Use `./scripts/adkw` for local hot-backlog and parallel-PR guardrails (`./scripts/adkw backlog`, `./scripts/adkw new-issue`, `./scripts/adkw setup-git`, and `./scripts/adkw pr-overlaps`).
Run `./scripts/adkw check-backlog` (which delegates to `./gradlew validateBacklog`) after creating or removing issue files.
The ADK compile and test commands invoke Gradle for a selected module. For shell
and Python changes, run the owning regression from [the script tests](tests/) or `python3 scripts/test_adkw_parallel.py`.
The [supervisor ACK repeat script](repeat_supervisor_ack.init.gradle) owns its
diagnostic task registration.
