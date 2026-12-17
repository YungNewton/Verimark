# Test evidence — VeriMark academic demonstration

Automated tests: `python -m pytest -q`

Status on 15 November 2026: **15 automated API/integration tests passing**.

| Area | Check | Observed outcome |
|---|---|---|
| Authentication | Unauthenticated access to protected data | Rejected (401) |
| Authentication | Incorrect credentials | Rejected (401) |
| Authentication | Valid administrator credentials | Accepted; session created |
| CSRF | Missing token on protected changes | Rejected (403) |
| Registration | Valid student input | Student created (201) |
| Registration | Duplicate matric number | Rejected (409) |
| Registration | Invalid and incomplete details | Rejected (422) |
| Demo enrolment | Attendance attempted before demo enrolment | Rejected (409) |
| Simulated verification | Manual "match" outcome on eligible student | Marked simulated; attendance created |
| Duplicate control | Repeat check-in for same student/exam | Rejected (409), unique database constraint |
| Simulated verification | Manual "non-match" outcome | No attendance added |
| Eligibility | Student in wrong department/level | Rejected (403) |
| Exam status | Attendance on scheduled exam | Rejected (409) |
| Role-based control | Invigilator attempts admin write | Rejected (403) |
| Reporting | Attendance CSV + summary counts | Returned correctly |
| Reporting | Roster reports present/pending/absent appropriately | Correct counts; CSV export |
| Staff permissions | Disable invigilator and self-demotion attempt | Staff disabled; self-demotion rejected |
| Session management | Logout | Session invalidated |
| Password security | Change password | Old password invalidated |
| Demo safety | APP_DEMO_MODE=0 | Simulation endpoints blocked (403) |

The project has 15 automated test functions; several verify more than one of the checks above.

## Frontend check

The login page, dashboard, student directory, new-student form, simulated verification screen, reports and responsive/mobile dashboard were rendered and interacted with in an isolated Chromium browser. No JavaScript page errors were reported. An additional end-to-end browser harness routed UI requests to the **live FastAPI backend**, and successfully performed: administrator login → student registration → simulated enrolment → examination creation → simulated positive check-in → examination roster retrieval. The browser environment blocked direct localhost navigation, so HTML/CSS/JS were loaded locally and the harness bridged fetch calls to the running API. This does **not** constitute real fingerprint hardware testing, a public hosting validation, or a scanner-connected production deployment.

## Not tested or not implemented

- Real fingerprint reader enrolment, SDK matching, liveness detection or biometric false-match/false-reject rates.
- HTTPS reverse proxy, multi-instance deployment, system backups and disaster recovery.
- Institutional student data/privacy acceptance and penetration testing.

All screenshots and reports must label simulated verification accurately.
