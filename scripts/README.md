# Repository scripts

| Owner | Entry points |
|---|---|
| Build and CI | [Local builds](run_local_build.sh), [containerized tests](run_containerized_tests.sh), [confined tests](run_confined_helper_tests.sh), [CI cache identity](ci_cache_key.sh), and [CI resource receipts](ci_resource_probe.py) |
| Release and security data | [Preview publication](preview-publication.init.gradle) and [snapshot validation](security_snapshot.py) |
| Backlog and checkout maintenance | [ADK](adkw), [structural search](sg.sh), [Git hooks](hooks/), and [script regression tests](tests/) |

The [retired orchestrator](run_orchestrator.sh) and [Paperclip loop](run_paperclip_loop.sh)
print migration guidance and exit. Use `./scripts/adkw` for local backlog work.
Run `./scripts/adkw check-backlog` after adjusting issue files or their index.
The ADK compile and test commands invoke Gradle for a selected module. For shell
and Python changes, run the owning regression from [the script tests](tests/).
The [supervisor ACK repeat script](repeat_supervisor_ack.init.gradle) owns its
diagnostic task registration.
