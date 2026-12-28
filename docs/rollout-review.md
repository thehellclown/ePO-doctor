# ePO Doctor 0.3.1 | Release decision brief

**Advisory review only.** AI reviewers considered security and business risks. No company officer, customer or vendor has authorized deployment.

| Proposed use | Recommendation | Reason |
|---|---|---|
| Public GitHub and LinkedIn demonstration | Ready for a synthetic preview | Anyone can run the examples without an ePO tenant or customer evidence. Disclose live validation is pending. |
| Customer pilot | Hold | Validate the exact Windows, ePO and DLP builds in an authorized lab and agree who owns case data. |
| Production or compliance assessment | Hold | No field evidence, formal change approval or independent assurance. |

## Security decision

The dedicated DLP command receives only registration and service status. Policy revision, expected action and receipt are operator observations. Neither the source nor freshness of the snapshot can be established from the file. A test match applies only to that single case. The generic analyzer can retain log excerpts. Keep it separate from DLP incident data.

Before a pilot, the security owner should review the scripts, confirm permitted storage, access and deletion periods, and record supported service identities and versions. Run as an ordinary user first. Verify denial, missing service, wrong policy, unexpected action and delayed reporting with approved fictional cases. Review every output for unintended data. Stop on disclosure, false assurance or unexpected changes.

## Business decision

The proposed benefit is less time spent locating the next useful check. No time savings have been measured. A suggested first evaluation is one engineer-day in an existing authorized lab. Confirm actual costs and lab access first.

Compare manual and assisted investigation on five paired cases. Vary the order. Record time to the first correct next action, missed faults, incorrect reassurance and exposed data. Proceed to a pilot discussion only if there is no exposure or false assurance, accuracy is maintained, and the tool saves time. Five cases are exploratory.

## Customer decision record

| Required evidence | Owner | Current status |
|---|---|---|
| Tested Windows, ePO, agent and DLP builds with reference results | Endpoint engineer | Pending |
| Approved storage, access, retention, deletion and script provenance | Security and privacy owners | Pending |
| Baseline and assisted results, cost and scope | Service owner | Pending |
| Change record, stop procedure, support owner and written decision | Customer change authority | Pending |

To stop, cease collection and analysis. Remove copied tools and generated reports under the approved retention process. Preserve required incident records. No service or policy changes are requested by the DLP feature.
