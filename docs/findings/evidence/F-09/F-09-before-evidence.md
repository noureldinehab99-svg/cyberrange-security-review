# F-09 before-fix evidence

The main-branch implementation before F-09 builds the SQL statement with an f-string using the request's `q` value. The regression test `test_search_sqli_payload_does_not_expand_result_set` sends a boolean expression and checks that unrelated challenge results are not returned. The test is expected to fail against that baseline and pass after parameterization. The actual baseline and post-fix CI output are recorded in `F-09-test-before.txt` and `F-09-test-after.txt`.

## Automated vulnerable-baseline reproduction

GitHub Actions run [#49137424529](https://github.com/noureldinehab99-svg/cyberrange-security-review/actions/runs/49137424529) ran `tests/test_F09_search_sqli.py` against the pre-fix main branch. Result: **3 failed, 183 passed in 72.20s**:
- The boolean payload `%' OR 1=1 --` returned unrelated challenge rows.
- A 101-character query was accepted with HTTP 200 instead of rejected.
- A query matching 105 inserted records returned 105 rows instead of the 100-row cap.

The ordinary `Cookie` search test passed on the vulnerable baseline.
