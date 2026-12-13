# F-08 before-fix evidence index

The repository already contains the screenshot `docs/findings/evidence/E-06-search-ssti-49.png`. It records the harmless search expression `{{7*7}}` rendering as `49` on the vulnerable baseline. The screenshot is retained as the before-fix capture; it is not a new execution performed in this M6 change.

Additional code-derived paths are described in `docs/findings/F-08.md`. The after-fix result is recorded in `F-08-test-after.txt`: GitHub Actions run #49137324067 passed all 187 tests.

## Automated vulnerable-baseline reproduction

GitHub Actions run [#49137413557](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49137413557) ran `tests/test_F08_output_rendering.py` against the pre-fix main branch. Result: **5 failed, 182 passed in 56.13s**. The failing assertions covered the Search expression being rendered as `49`, raw challenge-description markup, stored announcement markup, unescaped team/member names, and unescaped competition/management data.

This is the before-fix regression run. The existing screenshot `E-06-search-ssti-49.png` separately records the harmless expression result.
