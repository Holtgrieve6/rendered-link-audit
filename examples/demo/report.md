# Link audit report

Mode: `local-fixture`

Counts: `{"broken": 1, "needs_review": 2, "not_checked": 2, "ok": 1, "redirect": 1}`

The inventory is bounded. Source URLs are assumed to be user-verified final, direct-return URLs; source redirects are unsupported. HTTP 200 is not proof of correct content; absent static anchors need browser review.

| Source | Link | Target | Result | HTTP | Reason |
|---|---|---|---|---|---|
| http://127.0.0.1:53385/start | 1 | http://127.0.0.1:53385/guide#install | ok | 200 | http_ok |
| http://127.0.0.1:53385/start | 2 | http://127.0.0.1:53385/old-guide#install | redirect | 200 | http_ok |
| http://127.0.0.1:53385/start | 3 | http://127.0.0.1:53385/gone | broken | 404 | http_not_found |
| http://127.0.0.1:53385/start | 4 | http://127.0.0.1:53385/guide#future-section | needs_review | 200 | fragment_not_observed |
| http://127.0.0.1:53385/start | 5 | http://127.0.0.1:53385/restricted | needs_review | 403 | http_not_accepted |
| http://127.0.0.1:53385/start | 6 | https://example.org/outside | not_checked |  | outside_origin |
| http://127.0.0.1:53385/start | 7 | [omitted invalid or disallowed URL] | not_checked |  | disallowed_url |

Use report.json for source URLs, targets and redirect chains. Demo URLs point to an expired temporary loopback server.
