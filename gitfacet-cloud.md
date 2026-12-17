# How GitFacet Cloud answers the catalogue

This page is GitFacet Cloud's answer to each entry of [hard-problems.md](hard-problems.md), valid as of December 2026.
For every entry it states what the service holds, what it refuses, and what it does not offer.
It says what, not how.

A workspace, below, is one customer organisation on GitFacet Cloud. Each connected repository belongs to one workspace.

## Status legend

| Status | Meaning |
|---|---|
| **Guaranteed** | Held by the service and covered by automated tests. |
| **Refused** | The service does not handle this case: it refuses the operation rather than risk the guarantee. The answer says what you see. |
| **Partial** | Part of the problem is held. The answer says exactly which part, and what is not covered by a guarantee today. |
| **Not yet** | Not offered today. |

## Count

| Status | Entries |
|---|---|
| Guaranteed | 21 |
| Refused | 6 |
| Partial | 20 |
| Not yet | 2 |
| **Total** | **49** |

By family:

| Family | Guaranteed | Refused | Partial | Not yet |
|---|---|---|---|---|
| A. Projection correctness | 4 | 1 | 5 | 0 |
| B. Confidentiality at the storage and protocol level | 3 | 1 | 4 | 0 |
| C. The write path | 5 | 2 | 2 | 0 |
| D. Permission changes over time | 3 | 1 | 2 | 0 |
| E. Scale | 3 | 0 | 3 | 1 |
| F. Operations | 2 | 0 | 3 | 0 |
| G. Around the repository | 1 | 1 | 1 | 1 |

## Limits first

The points below matter most before you adopt.

1. **Only the default branch is served.** Other branches and tags may exist on the host, but GitFacet never lists or serves them, and no push through GitFacet can create, update or delete them ([P-13](hard-problems.md#p-13--branch-names-tags-and-the-reference-list), [P-33](hard-problems.md#p-33--rules-that-differ-between-branches)).
2. **History must stay linear.** Merge commits are refused at push. A merge made directly on the host can make the repository unavailable to the people it affects ([P-04](hard-problems.md#p-04--merge-commits)).
3. **Commit messages are not rewritten.** A commit that changes a file you can read shows its full original message, even if the same commit also touched hidden folders. Pushes through GitFacet refuse such commits, but commits made directly on the host, and commits whose folders got different readers later, keep their message ([P-02](hard-problems.md#p-02--commit-messages-and-metadata-cross-folder-boundaries)).
4. **Revoking access does not erase what was already cloned.** It stops what is served next ([P-30](hard-problems.md#p-30--a-revoke-must-take-effect-before-the-next-read), [P-32](hard-problems.md#p-32--users-and-agents-must-survive-a-rewritten-history)).
5. **The host itself is outside GitFacet.** Anyone who writes to the repository directly on the host bypasses every check described here. Protecting the default branch on the host is your responsibility ([P-45](hard-problems.md#p-45--audit-authorship-and-the-hosts-own-access-paths)).
6. **A person who may write in a folder can learn whether a hidden name exists in that folder**, because writing to that name is refused ([P-14](hard-problems.md#p-14--refusals-and-timing-tell-what-exists), [P-21](hard-problems.md#p-21--paths-that-collide-with-hidden-paths)).
7. **No large-file storage, no review flow, no read log offered to you** ([P-47](hard-problems.md#p-47--large-files-stored-outside-git), [P-46](hard-problems.md#p-46--review-ci-and-search-for-people-who-see-only-a-facet), [P-45](hard-problems.md#p-45--audit-authorship-and-the-hosts-own-access-paths)).
8. **The service holds read and write access to every repository you connect** ([P-48](hard-problems.md#p-48--the-gateways-own-access)).
9. **The Git service runs on a single instance.** A restart or an outage of that instance interrupts access to every repository until it is ready again ([P-39](hard-problems.md#p-39--several-machines-serving-reads)).
10. **The guarantees below are stated for Git.** The web reader and the AI assistant connector are covered only where an answer names them, and they show the identifier of the repository's latest commit, which changes when any folder changes ([P-15](hard-problems.md#p-15--every-other-read-interface)).

## Three ways to read

GitFacet Cloud serves a repository through three interfaces. All three read the same permission files.

| | Git | Web reader | AI assistant connector |
|---|---|---|---|
| What you read | Your facet, with its filtered history | Current state of the default branch, filtered | Current state of the default branch, filtered |
| History | Yes, filtered | No | No |
| Writes | Push, checked | Changes to folder access and to identities, sent as pushes and checked the same way. The first setup of a repository is the exception: it writes the first rule files directly to the host | None: read-only |
| Who uses it | People, CI jobs, agents (service accounts) | People | People, through their assistant |
| A hidden path | Absent | Same page as a missing path | Same answer as a missing path |

Unless an answer below names the web reader or the connector, it describes Git.

## What you see when something is refused

When the service cannot serve or write something within the rules, it refuses. The table lists what you see and what to do.

| Situation | What you see | What to do |
|---|---|---|
| You write a path you may not write, or one that collides with a hidden path | One uniform "write not allowed on this path" refusal, whatever the reason | Write elsewhere, or ask the folder's admin |
| Your commit changes files whose readers differ | `different-readers`: split this commit by folder | One commit per folder; to move a file, rename it alone, then edit it |
| Your push contains a merge commit | `merge` refusal | Rebase, then push |
| You push to a branch other than the default, a tag, a deletion or several references | `branch` refusal | Push the default branch only |
| The default branch moved in a way that affects your push | "fetch first" | Fetch, rebase, push again |
| Your rule change is invalid | `format` refusal, with the file and the reason | Fix the file and push again |
| You pushed too often, or too many pushes are in progress | A refusal asking you to retry later | Wait, then retry |
| The service could not confirm your push | "push outcome unknown" | Fetch to see whether it landed |
| The current rules are invalid, the host is unreachable, or your facet cannot be computed | A message saying the repository is unavailable | Retry later; if the rules are invalid, a repository admin fixes them |
| The repository does not exist or is not yours | The same "not found" answer in both cases | Check the address and your workspace |

## A. Projection correctness

What a facet contains, commit by commit.

See [family A](hard-problems.md#a-projection-correctness).

| Entry | Status | Answer |
|---|---|---|
| [P-01 · Visibility is a property of the whole history, not of the current tree](hard-problems.md#p-01--visibility-is-a-property-of-the-whole-history-not-of-the-current-tree) | Guaranteed | Each commit in your facet shows a path only if you have been able to read it without interruption from that commit until now. A folder shared with you appears from the moment of the grant, or of the latest grant if access was removed in between; a folder taken away disappears from your whole history. |
| [P-02 · Commit messages and metadata cross folder boundaries](hard-problems.md#p-02--commit-messages-and-metadata-cross-folder-boundaries) | Partial | Commits that touch only hidden paths are absent, message included. A commit that also changes a path you can read appears with its original message, author and date; the service does not promise that a hidden folder name never appears in a historical message. |
| [P-03 · Renames carry history across a boundary](hard-problems.md#p-03--renames-carry-history-across-a-boundary) | Partial | When a file is moved by a plain rename into a folder you cannot read, its earlier versions disappear from your history too. A move combined with an edit, or done as delete-then-add or copy-then-delete, counts as a new file and the old path keeps its history: rename alone, then edit in a following commit. |
| [P-04 · Merge commits](hard-problems.md#p-04--merge-commits) | Refused | Pushes containing a merge commit are refused; rebase instead. If a merge reaches the default branch directly on the host, the people whose facet it affects get "unavailable" instead of a facet, never a wider one. |
| [P-05 · Identifiers must never change unless the content does](hard-problems.md#p-05--identifiers-must-never-change-unless-the-content-does) | Guaranteed | The commit identifiers of your facet stay the same across fetches and restarts, and when others change content you cannot see. They change when what you may see in past commits changes, after a revocation or a file moved out of your view, or when the history cap described in P-38 is reached. Upgrades are covered in P-44. |
| [P-06 · Objects that point back to the source](hard-problems.md#p-06--objects-that-point-back-to-the-source) | Partial | Tags are not served, and no source commit and no hidden object is reachable from a facet. Commit hashes quoted inside messages or files are not translated, and commit signatures are outside the guarantee. |
| [P-07 · Symbolic links, submodules and other special entries](hard-problems.md#p-07--symbolic-links-submodules-and-other-special-entries) | Partial | Pushes that add a symbolic link or a submodule are refused. Such entries already present in the repository before adoption, or added directly on the host, are not covered by a guarantee today. |
| [P-08 · Invalid or missing rules in history and at the head](hard-problems.md#p-08--invalid-or-missing-rules-in-history-and-at-the-head) | Partial | Through Git, if the current rules are invalid, the repository is unavailable to everyone until they are fixed, never served under older or wider rules. An invalid state in the past grants nothing beyond what the valid states around it grant. The web reader and the assistant connector are not covered by this guarantee today. |
| [P-09 · The rules are content too](hard-problems.md#p-09--the-rules-are-content-too) | Guaranteed | A folder's rule file is visible only to those who can read that folder. The directory of people and groups is visible only to those who can read the repository root. |
| [P-10 · When are two sets of rights the same facet?](hard-problems.md#p-10--when-are-two-sets-of-rights-the-same-facet) | Guaranteed | A facet is defined by your read rights over the whole history, not only today's rights. A facet computed for one person is never served to someone whose rights produce a different one, including across workspaces. |

## B. Confidentiality at the storage and protocol level

What can be learned from the service beyond the facet itself.

See [family B](hard-problems.md#b-confidentiality-at-the-storage-and-protocol-level).

| Entry | Status | Answer |
|---|---|---|
| [P-11 · Where hidden objects live, and what can reach them](hard-problems.md#p-11--where-hidden-objects-live-and-what-can-reach-them) | Guaranteed | A hidden file, folder or source commit is never sent, even when requested directly by its identifier. Only the tip of your own facet, as just advertised to you, can be requested. |
| [P-12 · Shallow clones, partial clones and protocol negotiation](hard-problems.md#p-12--shallow-clones-partial-clones-and-protocol-negotiation) | Partial | Full and shallow clones and fetches work with standard Git clients, whichever protocol version they are set to use. A partial clone request (`--filter`) is not honoured: the client receives a full clone of its facet. What is sent is covered by P-11; what the exchange before sending could reveal is not covered by a guarantee today. |
| [P-13 · Branch names, tags and the reference list](hard-problems.md#p-13--branch-names-tags-and-the-reference-list) | Refused | Only the default branch is listed and served. Other branch names and tags are never listed, and pushes that create, delete or update them are refused. |
| [P-14 · Refusals and timing tell what exists](hard-problems.md#p-14--refusals-and-timing-tell-what-exists) | Partial | An unknown repository and a repository you may not see get the same answer, and a refused write gets one uniform message. A person who may write in a folder can still learn whether a hidden name exists there, and response times are not covered by a guarantee. |
| [P-15 · Every other read interface](hard-problems.md#p-15--every-other-read-interface) | Partial | The web reader and the AI assistant connector show only the current state of the default branch that the current rules let you read, with no history; a hidden page and a missing page look the same. Both show the identifier of the repository's latest commit, which changes when any folder changes, including folders you cannot see. |
| [P-16 · Caches shared between callers](hard-problems.md#p-16--caches-shared-between-callers) | Guaranteed | Git responses are marked private and not storable by intermediate caches. What the Git service keeps between requests is served again only to callers whose rights produce the same facet. |
| [P-17 · Logs, telemetry and upstream error text](hard-problems.md#p-17--logs-telemetry-and-upstream-error-text) | Partial | Error text from the host is never relayed to Git clients. Logs of Git operations record who did what and the outcome, without file paths, contents or commit messages. Logs of the web reader and of the assistant connector can contain the paths and searches that were requested; they are not covered by this guarantee today. |
| [P-18 · Isolation between repositories and tenants](hard-problems.md#p-18--isolation-between-repositories-and-tenants) | Guaranteed | Each repository is read only with its own workspace's access. A repository of another workspace, a disabled one and a nonexistent one all get the same "not found". |

## C. The write path

What happens to a push before and after it reaches the host.

See [family C](hard-problems.md#c-the-write-path).

| Entry | Status | Answer |
|---|---|---|
| [P-19 · Which head, and which rules, decide a push](hard-problems.md#p-19--which-head-and-which-rules-decide-a-push) | Guaranteed | A push is judged against the latest state of the default branch and its rules, and written only if that state has not moved in the meantime. A commit cannot grant its own author the right to write it. |
| [P-20 · Replaying without touching hidden content](hard-problems.md#p-20--replaying-without-touching-hidden-content) | Guaranteed | Your push changes only the paths you changed. Hidden files next to them, including inside a folder you delete, are left intact. |
| [P-21 · Paths that collide with hidden paths](hard-problems.md#p-21--paths-that-collide-with-hidden-paths) | Partial | Writing a path that equals, contains or differs only by case or Unicode form from an existing path you cannot see is refused, and the hidden content stays intact. The refusal itself tells a writer of that folder that the name exists. |
| [P-22 · A commit's message reaches every reader of every path it touches](hard-problems.md#p-22--a-commits-message-reaches-every-reader-of-every-path-it-touches) | Refused | A pushed commit whose changed files do not all have the same readers is refused, with a request to split it by folder. Two narrow cases are allowed: a commit made only of plain renames toward an equal or smaller audience, and a repository admin's commit that changes only permission files and the directory of people and groups. The message of such an admin commit is shown to the readers of every folder it changes. |
| [P-23 · The source keeps moving during a push](hard-problems.md#p-23--the-source-keeps-moving-during-a-push) | Guaranteed | If the default branch moves or rolls back between the check of your push and its write, nothing is written and you are asked to fetch first. Simultaneous pushes are processed one after the other, and none overwrites another. |
| [P-24 · The pusher must see their own commit](hard-problems.md#p-24--the-pusher-must-see-their-own-commit) | Partial | After an accepted push, your next fetch serves your commit. If rights changed at the same moment so that your view of it differs, the push still succeeds and you get a warning line; that warning is not covered by an automated test today. |
| [P-25 · Knowing whether a push landed](hard-problems.md#p-25--knowing-whether-a-push-landed) | Guaranteed | You are never told a push failed when it landed, nor that it landed when it did not. When the service cannot know, it says "push outcome unknown". |
| [P-26 · Pushes that are not a plain fast-forward](hard-problems.md#p-26--pushes-that-are-not-a-plain-fast-forward) | Refused | Only fast-forward updates of the default branch are accepted. Force pushes, deletions, branch and tag creation, several references in one push and push options are refused. |
| [P-27 · Pushes that reference hidden objects by hash](hard-problems.md#p-27--pushes-that-reference-hidden-objects-by-hash) | Guaranteed | A push that cites a hidden object by its identifier without sending it is refused as incomplete; nothing hidden is used to complete it. |

## D. Permission changes over time

What happens when rights or identities change.

See [family D](hard-problems.md#d-permission-changes-over-time).

| Entry | Status | Answer |
|---|---|---|
| [P-28 · Rule changes have to be valid before they land](hard-problems.md#p-28--rule-changes-have-to-be-valid-before-they-land) | Guaranteed | A push with an invalid rule file, a missing directory, an unknown group or a group still in use is refused with the reason. Only an admin of a folder can change its rules. An invalid change made directly on the host makes the repository unavailable through Git (see P-08). |
| [P-29 · A grant must extend history, not rewrite it](hard-problems.md#p-29--a-grant-must-extend-history-not-rewrite-it) | Guaranteed | After a grant, your next fetch is a plain fast-forward: the newly shared folder appears from the grant onward, and none of your existing commits change, unless the history cap described in P-38 is reached. A grant that follows a revocation of the same folder does not bring back the earlier period; a clone made before that revocation must be realigned (see P-32). |
| [P-30 · A revoke must take effect before the next read](hard-problems.md#p-30--a-revoke-must-take-effect-before-the-next-read) | Guaranteed | Once a revocation is on the default branch, the next clone, fetch or push no longer serves or accepts that folder, history included. What was already cloned stays on the device. Removing a person from the workspace is covered in P-31. |
| [P-31 · Identity changes: removal, reassignment, pending entries, service accounts](hard-problems.md#p-31--identity-changes-removal-reassignment-pending-entries-service-accounts) | Partial | Rights are recomputed on every operation; removing someone from the repository's directory takes effect at their next operation, and an identity absent from the directory is refused. Removal from the workspace takes effect after a short delay, and an entry declared by email only is matched to whoever holds that verified address until it is bound to an account. |
| [P-32 · Users and agents must survive a rewritten history](hard-problems.md#p-32--users-and-agents-must-survive-a-rewritten-history) | Partial | After a revocation, fetch reports a forced update and a fresh clone is clean; a push from the old history is refused with "fetch first". Existing clones must be realigned by hand, and their old content stays on the device. |
| [P-33 · Rules that differ between branches](hard-problems.md#p-33--rules-that-differ-between-branches) | Refused | Only the default branch is served, so only its rules apply. |

## E. Scale

What holds as repositories, people and traffic grow.

See [family E](hard-problems.md#e-scale).

| Entry | Status | Answer |
|---|---|---|
| [P-34 · Large repositories](hard-problems.md#p-34--large-repositories) | Partial | Response-time targets apply up to a repository size the service is sized for; that size is not published. A larger repository is still served, without a time guarantee, and each push says so. When the service lacks the resources to hold a repository, or a history is too long to check, the repository or the affected facet is refused, never served partially or wider. |
| [P-35 · Many facets](hard-problems.md#p-35--many-facets) | Partial | Many people with different rights are served from one repository, within the limits the service is sized for. When a facet is too complex to compute, that person gets "unavailable", never a wider facet. |
| [P-36 · Every read has to be fresh](hard-problems.md#p-36--every-read-has-to-be-fresh) | Guaranteed | Every operation checks the current state of the default branch and its rules. If the host cannot be reached, the request is refused with a retry hint, never served from an older state. |
| [P-37 · Bursts of agent activity](hard-problems.md#p-37--bursts-of-agent-activity) | Guaranteed | Pushes are rate-limited per identity and in number at once per repository; beyond that, the push is refused with a request to retry later. A burst of pushes on one repository does not use up the push capacity of the others; the instance as a whole also has a ceiling, beyond which new requests are refused with a retry hint. |
| [P-38 · Histories and rule histories keep growing](hard-problems.md#p-38--histories-and-rule-histories-keep-growing) | Partial | Within the limits the service is sized for, the cost of an operation does not grow with history length. Beyond a fixed number of rights changes, the oldest part of a facet's history stops being served; beyond other fixed caps, the facet is refused. Neither case ever shows more. |
| [P-39 · Several machines serving reads](hard-problems.md#p-39--several-machines-serving-reads) | Not yet | The Git service runs on a single instance. During a restart, requests are refused until it is ready again. |
| [P-40 · Abuse before authorization](hard-problems.md#p-40--abuse-before-authorization) | Guaranteed | Requests are authenticated and admitted before any repository work starts. Oversized, malformed or slow requests are cut off within fixed limits, and an anonymous request gets the same answer for every repository. |

## F. Operations

What holds while the service restarts, is maintained or is upgraded.

See [family F](hard-problems.md#f-operations).

| Entry | Status | Answer |
|---|---|---|
| [P-41 · Crashes in the middle of an update](hard-problems.md#p-41--crashes-in-the-middle-of-an-update) | Partial | A push is acknowledged only once it is on the host, and after a restart the service serves the host's state with no accepted commit lost. Behaviour after an abrupt crash in the middle of an update is not covered by an automated test today. |
| [P-42 · Rebuilding from the source](hard-problems.md#p-42--rebuilding-from-the-source) | Guaranteed | Repository content and rules are taken from the host: after a restart or a loss of its working data, the service rebuilds its copies from the host, and the facets' commit identifiers are unchanged. Upgrades are covered in P-44. Accounts, workspaces and access credentials are kept in the service's own database. |
| [P-43 · Maintenance under live traffic](hard-problems.md#p-43--maintenance-under-live-traffic) | Guaranteed | Routine maintenance runs while clones and pushes continue, without making them fail and without changing any commit identifier. |
| [P-44 · Upgrades](hard-problems.md#p-44--upgrades) | Partial | The service refuses to start if its protections are not in place, and component versions are fixed and tested before release. Commit identifiers staying the same across an upgrade of the filtering engine are not covered by a guarantee today. |
| [P-45 · Audit, authorship and the host's own access paths](hard-problems.md#p-45--audit-authorship-and-the-hosts-own-access-paths) | Partial | The service records each push and each refusal with the pusher's identity and the outcome, without paths or contents. It does not verify commit authors or signatures, does not offer you a log of reads, and cannot see writes made directly on the host: protecting the default branch there is your responsibility. |

## G. Around the repository

What lies around the repository itself.

See [family G](hard-problems.md#g-around-the-repository).

| Entry | Status | Answer |
|---|---|---|
| [P-46 · Review, CI and search for people who see only a facet](hard-problems.md#p-46--review-ci-and-search-for-people-who-see-only-a-facet) | Not yet | There is no review or approval flow inside GitFacet; reviewing on the host requires full access to the repository. CI jobs and agents can clone and push their own facet as service accounts, and the assistant connector can search what the caller may read. |
| [P-47 · Large files stored outside Git](hard-problems.md#p-47--large-files-stored-outside-git) | Refused | Large-file storage requests get "not found"; pointer files are handled as ordinary files. File and push size limits are the host's. |
| [P-48 · The gateway's own access](hard-problems.md#p-48--the-gateways-own-access) | Partial | The service needs read and write access to each repository you connect, uses it only for that repository, and never hands it to users or writes it to logs. The operator of GitFacet Cloud therefore holds that access. |
| [P-49 · Adopting on an existing repository](hard-problems.md#p-49--adopting-on-an-existing-repository) | Guaranteed | Facets start at the first commit that carries valid rules: history from before adoption is not served to anyone through GitFacet. Copies cloned directly from the host before adoption, and secrets already in them, remain your responsibility. |

## What stays with you

Your repository and your code. The source repository stays on your Git host as a standard Git repository, with its full history and its permission files. You can export your code to GitHub, GitLab or any other Git server whenever you want; nothing has to be taken out of GitFacet first.

GitFacet Cloud answers for what it serves and what it writes. These points remain yours:

1. **Protecting the default branch on the host.** A branch rule on the host must stop direct writes; anyone who bypasses it bypasses GitFacet.
2. **Everyone with direct access to the host repository.** They see everything, history included.
3. **Copies made before adoption, and copies already received.** GitFacet cannot reach into a device to remove content.
4. **Secrets already committed.** Rotate them; hiding a folder does not make an exposed secret safe again.
5. **The directory of people and groups.** Who belongs to which group is what you write in it.
6. **Commit authorship and signatures.** GitFacet records the pusher; it does not check the author named in a commit.

## About this page

- It describes GitFacet Cloud, the hosted service, as of December 2026.
- It states what the service does today. It does not describe how, and it makes no promise about future versions.
- Where a fixed cap exists but its value is not published, the page says what happens beyond it, not the value.
- When a status is uncertain, the page uses the lower one.
