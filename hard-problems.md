# Hard problems

[how-it-works.md](how-it-works.md) gives the textbook version of each step. This page lists the
problems that the textbook version leaves open. Some follow from Git itself; others follow from
requirements this design takes on, such as revokes that reach into history, a source that stays
writable on its host, or fresh reads. The
[closing section](#reducing-the-scope-what-each-shortcut-gives-up) says what relaxing each of
those requirements removes and what it costs. The page describes problems, not solutions.

Each problem has a stable identifier, tags, and three parts:

- **Situation**: a concrete scenario;
- **Why it is hard**: the requirements that pull against each other;
- **If you get it wrong**: what users observe.

A few problems end with **Questions your design must answer**, where the problem is easier to
miss than to state.

Tags: `confidentiality` (something leaks), `integrity` (history or content becomes wrong),
`availability` (the service stops answering), `performance` (it answers too slowly),
`usability` (users cannot work normally).

Running example: the source repository contains `docs/` (readable by everyone), `hr/` (read and
written by the HR group: Carol, Claire and Dave), `hr/salaries/` (a closed folder,
`inherit: false`, read and administered by Carol only), `finance/` (administered by Alice) and
`users/<name>/` (one private folder per person). Bob is an engineer who reads `docs/` only.

Families:

- [A. Projection correctness](#a-projection-correctness): P-01 to P-10
- [B. Confidentiality at the storage and protocol level](#b-confidentiality-at-the-storage-and-protocol-level): P-11 to P-18
- [C. The write path](#c-the-write-path): P-19 to P-27
- [D. Permission changes over time](#d-permission-changes-over-time): P-28 to P-33
- [E. Scale](#e-scale): P-34 to P-40
- [F. Operations](#f-operations): P-41 to P-45
- [G. Around the repository](#g-around-the-repository): P-46 to P-49
- [Reducing the scope: what each shortcut gives up](#reducing-the-scope-what-each-shortcut-gives-up)
- [Checklist](#checklist)

---

## A. Projection correctness

### P-01 · Visibility is a property of the whole history, not of the current tree

Tags: `confidentiality`, `integrity`

**Situation.** `hr/salaries/grid.md` has three versions. At commit G, Dave is granted read on
`hr/salaries/`. Dave clones. He must see the folder from G onward, in its state at G, and nothing
of the two earlier versions: not their content, not the messages of commits that only touched
that folder before G. Later, at commit R, Dave's grant is removed; at commit G2 it is given back.
His facet must show the folder from G2 only, and a file written between R and G2 appears only in
its state at G2.

**Why it is hard.** Readability depends on the permissions state of every commit between a
commit and the head, not only on the commit itself. Filtering each commit with the rules at the
head is wrong (it reveals pre-grant history); filtering each commit with its own rules is wrong
too (it keeps content that a later revoke must remove). The rules themselves are spread over many
files at many commits, and group membership lives in other files that change independently.

**If you get it wrong.** Content from before a grant, or from a revoked period, is in the
reader's clone. `git log -p -- hr/salaries` shows it.

**Questions your design must answer.** How do you compute, for each commit of a long history,
which paths are visible to a set of rights, given every later rules change? What happens to the
commits between a revoke and a re-grant?

### P-02 · Commit messages and metadata cross folder boundaries

Tags: `confidentiality`

**Situation.** Carol commits, directly on the Git host, "Salary review and new onboarding doc",
touching `hr/salaries/grid.md` and `docs/onboarding.md`. Bob reads `docs/` only. The commit
survives in his facet, reduced to the `docs/` change, with its original message. In another case,
a commit was accepted when `docs/a.md` and `docs/b.md` had the same readers; later `docs/b.md` is
moved into `hr/salaries/`. The old commit now mixes a visible path and a hidden one, and its
message mentions both. Merge commits created on the Git host typically carry messages that name
the merged branch and the pull request number.

**Why it is hard.** A commit has one message for all its paths. Dropping the commit loses a
visible change; keeping it keeps the message. Rewriting messages breaks the identity of the
commit for users who already have it, and cannot be done reliably on free text. The same tension
exists at write time (P-22).

**If you get it wrong.** A hidden folder name, a person's name, or the subject of a confidential
change is readable in `git log` by people who may not read the folder.

### P-03 · Renames carry history across a boundary

Tags: `confidentiality`, `integrity`

**Situation.** `docs/plan.md` has three versions, readable by Bob. Commit C moves it with
`git mv` to `hr/salaries/plan.md`. After C, the file is hidden from Bob, but its three earlier
versions sit under its old path in commits Bob can see. Variants: a folder of several files is
moved at once; a file is moved twice (`docs/` to `hr/`, then `hr/` to `hr/salaries/`); the
destination folder is closed later; a new, unrelated file is created at the old path; a file is
moved out of a closed folder and back.

**Why it is hard.** Git does not record renames. It infers them when comparing two trees, from
identical or similar content. A move with edits in the same commit, a delete in one commit followed
by an add in the next, or a copy followed by a delete cannot be told apart from unrelated files,
and two files with identical content are not necessarily the same file. Masking the old path's
history requires walking history and attributing each version to the file that was moved, file by
file, without masking unrelated files that once used the same path. Every masked path changes the
earlier commits of the facet.

**If you get it wrong.** Either the moved file's history stays readable under its old path, or
unrelated files disappear from history, or identifiers change unpredictably.

**Questions your design must answer.** Which renames do you treat as moves, and what do you tell
users about the others? How far back do you look?

### P-04 · Merge commits

Tags: `confidentiality`, `integrity`

**Situation.** A feature branch is created before Dave is granted `hr/salaries/`. On the branch,
Carol edits `hr/salaries/grid.md`. After the grant at commit G on `main`, the branch is merged on
the Git host with a merge commit M. In Dave's facet, the folder must start at G. But M has two
parents, and the second parent's line of history contains versions of the folder from before G.

**Why it is hard.** A merge joins two lines of history whose commits were made under different
permission states. Projecting each parent independently can bring pre-grant or revoked content
back through the side branch. Whatever shape the projected merge takes must be the same on every
rebuild.

**If you get it wrong.** Hidden or pre-grant content arrives through the second parent of a
merge; or the facet history takes a different shape on each rebuild; or a merge on the host makes
a facet impossible to serve.

### P-05 · Identifiers must never change unless the content does

Tags: `integrity`, `usability`, `availability`

**Situation.** Bob's facet is built incrementally as commits arrive. One night the facets are lost
and rebuilt from the source in one pass. If a single byte differs in one rebuilt commit, its
identifier differs, and so does the identifier of every commit after it. Bob's next `git fetch`
reports a forced update; his local commits no longer apply; every clone of that facet breaks
the same way.

**Why it is hard.** A commit hash covers its exact bytes: header order, the encoding of names,
dates and timezone offsets, the message bytes, optional headers, and its parents' hashes. Any
difference between two code paths (incremental and full, old and new version, two machines)
changes the result. Determinism has to hold across every event that changes a facet: new commits,
grants, revokes, renames, merges, and rebuilds started at different points in history.

**If you get it wrong.** Clients see forced updates that no permission change explains, local
work stops applying, and pushes are refused because the client's base no longer exists.

### P-06 · Objects that point back to the source

Tags: `confidentiality`, `integrity`

**Situation.** Carol signed her commits with a cryptographic signature. The signature covers the
commit's original tree hash; the projected commit has a different tree, so the signature no
longer verifies. An annotated tag points to a source commit. A commit message produced by
`git revert` contains "This reverts commit 1f3a…", the hash of a source commit; one produced by
`git cherry-pick -x` names the source commit it was copied from.

**Why it is hard.** Git objects refer to each other by hash, and a facet changes the hashes.
Signatures cannot be rewritten without the signer's key. Tags, notes and other references point
to source objects that do not exist in the facet, or whose facet equivalent differs per facet.
Hashes quoted inside free-text messages cannot be translated reliably and can name commits that
are hidden.

**If you get it wrong.** Signature checks fail in facets; tags point to objects the reader may
not have, or are served unfiltered; a message reveals that a hidden commit exists.

### P-07 · Symbolic links, submodules and other special entries

Tags: `confidentiality`, `integrity`

**Situation.** `docs/link` is a symbolic link whose target is `../hr/salaries/grid.md`. Its
blob content is that target path, so a reader of `docs/` learns the name of a hidden file even
though the link is not followed. `docs/vendor` is a submodule: the tree records the hash of a
commit in another repository, and `.gitmodules` records that repository's URL.

**Why it is hard.** These entries are kept as they are by the projection, because they are
ordinary entries in a visible folder. Their content refers to paths, commits or repositories
outside the facet. Clients on different operating systems interpret them differently.

**If you get it wrong.** Hidden names appear inside visible files; a submodule reference reveals
another repository; a link written through a facet points into a hidden folder.

### P-08 · Invalid or missing rules in history and at the head

Tags: `confidentiality`, `availability`

**Situation.** An existing repository with years of history adopts permissions at commit M: the
commits before M have no permission files. Later, someone edits a `.permissions` file directly on
the host and commits invalid YAML at commit X, fixed at commit Y. Another day, the head itself
carries an invalid file.

**Why it is hard.** Every commit needs a permissions state to be projected. Treating "no rules"
or "invalid rules" as "no restriction" leaks; treating it as "nothing readable" can cut history
for everyone or make the whole repository unavailable. An invalid state at the head affects every
read and every write at once, and the people able to fix it must still be able to see why.
Validating changes before they land (P-28) does not cover states already in history or written
outside the gateway.

**If you get it wrong.** History from before the adoption is served to everyone; or one bad file
takes the repository offline with no way for its admins to find the cause; or the service
silently falls back to older rules.

### P-09 · The rules are content too

Tags: `confidentiality`

**Situation.** `hr/salaries/.permissions` lists who reads the salary folder. Claire, who reads
`hr/` but not `hr/salaries/`, must not see that file. `.org/identities.yaml` lists every person
and service account; `.org/groups/` lists group members. To compute Claire's facet, the system
must read all of these files, including those Claire may not see.

**Why it is hard.** The projection reads the full rules to decide what each reader sees, and the
rule files are themselves filtered by the rules they define. Group files and the directory are
shared by every folder. The names of groups and people appear in grants inside folders whose
readers differ.

**If you get it wrong.** A reader learns who has access to a folder they cannot see, that a
closed folder exists, or the full membership of the company directory.

### P-10 · When are two sets of rights the same facet?

Tags: `confidentiality`, `performance`

**Situation.** Bob and Frank, another engineer, both read exactly `docs/` today. Frank was granted
`docs/` at commit G; Bob has always read it. Their current rules look identical, but their facets
differ before G. Conversely, two rule sets that are written differently (a direct grant and a group
grant) can give exactly the same visible history. Later, Frank's sign-in account is reassigned to
another person whose rights happen to be identical (P-31).

**Why it is hard.** Sharing a facet between principals saves work and storage only if their
visible histories are identical over the whole history, not only at the head. Comparing the
current rules is not enough; comparing every rules state is expensive. Sharing must also never
mix up who a principal is.

**If you get it wrong.** Two principals with different histories of rights share a facet and one
of them sees the other's earlier period; or every principal gets a separate facet and work
multiplies with headcount (P-35).

---

## B. Confidentiality at the storage and protocol level

### P-11 · Where hidden objects live, and what can reach them

Tags: `confidentiality`, `performance`

**Situation.** Bob knows the hash of an old version of `hr/salaries/grid.md`, read from a log
line, a screenshot or a former role. He runs `git fetch origin <hash>`, or builds the request by
hand. He also tries the hash of a source commit, of a tree, of a commit that is an ancestor of
his facet head but not its tip, an abbreviated hash, and a request that asks for several objects
at once.

**Why it is hard.** Git itself says that its transfer protocols are not an access control. The
SECURITY section of [gitnamespaces(7)](https://git-scm.com/docs/gitnamespaces#_security),
repeated in the manuals of `git fetch` and `git push`, states: "The fetch and push protocols are
not designed to prevent one side from stealing data from the other repository that was not
intended to be shared." Whether a stock Git server refuses a request for an object that no
advertised branch points to depends on the protocol version, the transport and the type of
object, not only on its configuration. A stock `git` client may refuse to send such a request,
but that is a client-side check: a hand-built request skips it. Every storage option has its own
problem:

- **A full copy per facet**: hidden objects are absent from what is served, but each file
  version is stored once per facet that can see it, and the number of facets grows (P-34,
  P-35).
- **Objects shared between the source and the facets**: each object is stored once, but hidden
  objects sit where the serving process can reach them, and a request is refused only if every
  layer that can read the shared store refuses it, including after upgrades and configuration
  changes (P-44).
- **Computing the facet on demand**: nothing derived is stored, but every request reads the full
  source, so the process that answers Bob holds every hidden object while it answers.

**If you get it wrong.** A reader downloads a hidden object by its hash. Nothing in the normal
use of Git shows the leak.

**Questions your design must answer.** Which objects can the process that serves Bob read? Which
requests can reach them? What prevents a configuration change from reopening that path?

### P-12 · Shallow clones, partial clones and protocol negotiation

Tags: `confidentiality`, `availability`

**Situation.** An agent runs `git clone --depth 1`, then `git fetch --deepen`. Another runs
`git clone --filter=blob:none`; its later commands fetch missing file contents on demand, by
hash. During a fetch, the client sends the hashes of commits it already has, and the server
answers which of them it shares.

**Why it is hard.** Each feature changes which objects are sent and how they are named in the
request. A partial clone legitimately asks for objects by hash, the kind of request that P-11
must refuse for hidden objects. The negotiation answers from the objects the server process can
reach: a stock Git server acknowledges a hidden commit that the client claims to have, and does
not acknowledge an unknown one, so the answer tells the client whether a hidden object exists.
A claimed object can also become the base the server sends differences against: gitnamespaces(7)
notes that a delta against an object the client only claims to have reveals the parts of it that
resemble what is sent. Git has more than one protocol version, each with its own capabilities.
Refusing these features breaks common tools; accepting them widens what a request can express.

**If you get it wrong.** A filtered or shallow request returns hidden objects; the negotiation
confirms that a hidden object exists, or a delta reveals parts of a hidden file; or common agent
tooling fails because a feature is refused.

**Questions your design must answer.** Does any answer of your server depend on objects outside
the caller's facet?

### P-13 · Branch names, tags and the reference list

Tags: `confidentiality`

**Situation.** Carol creates a branch `hr/layoffs-2027` to prepare a document in `hr/salaries/`.
When Bob runs `git ls-remote`, the server lists the references he may see. The source also has
tags, a default branch pointer, and references created by the Git host for pull requests.

**Why it is hard.** Reference names are not inside any folder, so folder rules do not cover them.
A branch exists for everyone who can read any of its content, but its name was chosen by one
author. A branch that contains nothing visible for a reader must disappear from what the reader
is shown, yet two branches cannot share a name: a reader who tries to create a branch with the
same name meets it. Which rules apply on each branch is P-33.

**If you get it wrong.** A branch name discloses a confidential project; a tag or host-created
reference points to unfiltered history; a reader learns that a hidden branch exists.

### P-14 · Refusals and timing tell what exists

Tags: `confidentiality`, `usability`

**Situation.** Claire may write `hr/` but cannot see `hr/salaries/`. She pushes a file
`hr/salaries/x.md`, then `hr/anything/x.md`. If the first push is refused and the second
accepted, she has learned that `hr/salaries` exists and is closed to her. She can run the test
without writing anything, by adding to each push a path she knows will be refused. Error
messages, refusal reasons and response times can each carry the same signal.

**Why it is hard.** Checking writes requires telling the pusher that something is refused, and
users need actionable messages. A refusal that names a reason, a role or an existing path leaks;
a refusal that says nothing is unusable. Some of this signal is inherent to any write check in a
folder where hidden names can exist; the rest depends on making hidden and non-existent paths
produce identical answers, in content and in timing.

**If you get it wrong.** Push errors reveal hidden names, roles or existence; or users cannot
tell why a push failed.

### P-15 · Every other read interface

Tags: `confidentiality`

**Situation.** Besides Git, a deployment often adds a web file browser, search, an API and a
connector that lets an AI assistant read files. A natural way to build them is to read the
source repository directly through the Git host's API and check permissions in the interface.

**Why it is hard.** Each interface that reads the source is a second implementation of the
visibility rules. It must apply the same rules, at the same head, with the same history
semantics, for the caller and not for whoever is viewing on their behalf. A search index built
over file contents must not return results, snippets or counts from files the caller cannot read.
A check done in the browser protects nothing.

**If you get it wrong.** The web interface or the assistant shows a file that the same person's
clone does not contain; search results reveal hidden content.

### P-16 · Caches shared between callers

Tags: `confidentiality`

**Situation.** Bob and another engineer, Frank, have identical rights on `main`, but only Frank can
read a feature branch. A response prepared for Frank is reused for Bob. Separately, a corporate
proxy between the client and the gateway caches HTTP responses.

**Why it is hard.** Caching is the main lever for performance, and any cache keyed on less than
the full set of inputs to a decision (identity, rules, head, branch) can serve one caller's
answer to another. HTTP intermediaries cache by default unless told not to.

**If you get it wrong.** One caller receives another caller's branch list or objects.

### P-17 · Logs, telemetry and upstream error text

Tags: `confidentiality`

**Situation.** A push is refused by the Git host with an error message that quotes a path
under `hr/salaries/`. The gateway logs the request, including the rule expression it computed
for the caller. Logs are shipped to an observability tool that the whole engineering team reads.

**Why it is hard.** Diagnosing problems needs detail; the detail is exactly the hidden structure.
Messages from the host and from Git can contain paths, branch names or object hashes, and passing
them through to the client or the logs leaks them.

**If you get it wrong.** Hidden paths, group names or rules appear in client output or in logs
read by people outside the folder.

### P-18 · Isolation between repositories and tenants

Tags: `confidentiality`, `integrity`

**Situation.** One gateway serves several repositories, possibly for several companies (tenants).
Two companies each have a person named `alice` and a folder `hr/`. A client requests a repository
path containing `..`, an encoded slash, or a name that differs from another repository's only by
case. Another client probes repository names to learn which companies use the service.

**Why it is hard.** Every piece of per-repository state (paths on disk, locks, caches, facets,
the directory of identities) has to be keyed by repository, and a single shared key
mixes two companies' data. Names in one repository's directory say nothing about the same names in
another. An unknown repository and a forbidden one must be indistinguishable, so the answer to an
unauthenticated or unauthorized caller cannot depend on whether the repository exists.

**If you get it wrong.** A user of one repository is served a facet of another; a lock or cache
entry crosses repositories; repository names, and so customers, can be enumerated.

---

## C. The write path

### P-19 · Which head, and which rules, decide a push

Tags: `integrity`, `confidentiality`

**Situation.** Claire fetches at head H1, where she may write `hr/`. While she works, an admin
removes her write right in commit H2, made directly on the host. Claire pushes. In another case,
Claire pushes two commits: the first edits `hr/.permissions` to make herself `admin`, the second
creates `hr/private/.permissions`.

**Why it is hard.** The rules that decide a push must be the rules of the head the push will be
written on, not those the client saw, not those cached by the gateway, and never those introduced
by the pushed commits themselves. The head can move at any moment, through the gateway or
directly on the host, including between the moment rules are read and the moment the write
happens.

**If you get it wrong.** A revoked person writes after the revoke; a person grants themselves a
right and uses it in the same push.

### P-20 · Replaying without touching hidden content

Tags: `integrity`

**Situation.** `hr/archive/` contains `2025.md` and a closed subfolder `hr/archive/confidential/`
that Claire cannot see. Claire runs `git rm -r hr/archive` and pushes. Her commit's tree has no
`hr/archive/` at all.

**Why it is hard.** The client's tree is a filtered tree; taken literally, it deletes every path
the client cannot see. The server has to turn "the changes the client made to what it sees" into
"the same changes applied to the full tree", including deletions of folders that contain hidden
parts, mode changes, and renames, without ever taking a hidden path from the client.

**If you get it wrong.** A push from a facet deletes or overwrites hidden content in the source.

### P-21 · Paths that collide with hidden paths

Tags: `confidentiality`, `integrity`

**Situation.** Claire, who writes `hr/`, pushes a file named `hr/salaries` (a file with the name
of the hidden folder), then `hr/Salaries/plan.md` (differing only by case), then a name that
differs from a hidden one only by Unicode encoding of an accented letter. Bob pushes a symbolic
link `docs/link` pointing to `../hr/salaries/grid.md`, and a submodule.

**Why it is hard.** The pusher cannot see the paths their push collides with. On macOS and
Windows, file systems treat names that differ only by case as the same file by default, and some
treat different Unicode encodings of a name as the same file. A collision can overwrite a hidden
folder, make clones unusable on some systems, or reveal through the refusal that the hidden path
exists (P-14).

**If you get it wrong.** A visible write replaces a hidden folder; clones break on some operating
systems; a link or submodule written through a facet points into hidden content.

### P-22 · A commit's message reaches every reader of every path it touches

Tags: `confidentiality`, `usability`

**Situation.** Carol commits "Raise for Dave" touching `hr/salaries/grid.md` and
`docs/team.md`, then pushes. Everyone who reads `docs/` would see that message. Variants: Carol
moves `hr/notes.md` into `hr/salaries/` and edits it in the same commit; Carol moves two files
into two folders with different readers in one commit.

**Why it is hard.** A commit carries one message for all its paths, and the pusher cannot see who
reads the other paths. Any check at write time has to compare audiences the pusher may not see
without telling them (P-14), and a move changes two paths with different readers by nature. The
same message problem exists for commits already in history or made on the host (P-02).

**If you get it wrong.** Confidential context leaks through messages; or ordinary commits are
refused with no clear way to fix them.

### P-23 · The source keeps moving during a push

Tags: `integrity`, `usability`

**Situation.** Bob pushes a change to `docs/`. While the gateway checks it, three things can
happen: Carol's push to `hr/salaries/` lands first (a change Bob cannot see); Alice's push to
`docs/` lands first (a change Bob can see); someone merges a pull request or pushes directly on
the host. In the first case Bob's facet has not changed and he cannot pull anything new.

**Why it is hard.** A push is checked and replayed on a specific head; by the time it is written,
the head may have moved. Writing over a moved head loses someone else's work; refusing every push
whose head moved forces users to pull changes they cannot see, which they cannot do. Writers
outside the gateway do not coordinate with it.

**If you get it wrong.** Concurrent work is lost or overwritten; or pushes fail repeatedly for
reasons the user cannot act on.

### P-24 · The pusher must see their own commit

Tags: `usability`, `integrity`

**Situation.** Bob pushes commit `b5`. The gateway replays it on the source as `c5`, then
projects `c5` back into Bob's facet. If the projected commit is not byte-identical to `b5`, Bob's
local branch and his facet diverge right after a successful push. In another case, Bob's push
edits a `.permissions` file that changes what Bob himself can read.

**Why it is hard.** The commit the client created and the commit the server derives go through
two different paths (client to source, source to facet) that must meet exactly: same tree, same
metadata, same parent. When a push changes the pusher's own rights, they cannot meet, and the
client has to be told how to realign.

**If you get it wrong.** After every push, users get a diverged branch and must rebase or
re-clone.

### P-25 · Knowing whether a push landed

Tags: `integrity`, `usability`

**Situation.** The gateway sends Bob's replayed commit to the Git host. The connection drops
before the answer arrives. Or the host answers with an error, but the commit was applied. Or the
host refuses because of a branch protection rule, with an error text that names other branches.
Bob's client is waiting for a status.

**Why it is hard.** A write to a remote system can succeed while its acknowledgement is lost.
Reporting failure for a write that landed leads users to push again; reporting success for a
write that did not land loses work. Any later check of what happened is itself a remote call
that can fail, and the branch may already have moved past the commit. The client connection may
close while the gateway waits.

**If you get it wrong.** A push is reported refused although it is in the source, or reported
accepted although it is not; duplicate commits appear after retries.

### P-26 · Pushes that are not a plain fast-forward

Tags: `integrity`, `confidentiality`

**Situation.** Bob runs `git pull --no-rebase` on a diverged branch, which creates a merge
commit, then pushes. Another user force-pushes after amending a commit. An agent pushes a new
branch, deletes one, or pushes a tag. A client sends push options (`git push -o …`) that the Git
host interprets.

**Why it is hard.** A merge pushed from a facet joins histories whose hidden parts the client
never saw, and can splice content from before a grant (P-04). A force push from a facet rewrites
commits that also carry hidden changes. Branch creation needs a base that the creator can see.
Every operation the gateway forwards with its own credentials inherits the gateway's power over
the source (P-48).

**If you get it wrong.** A force push erases hidden commits; a merge brings back revoked
content; an option forwarded to the host bypasses the checks.

### P-27 · Pushes that reference hidden objects by hash

Tags: `confidentiality`

**Situation.** Claire read `hr/salaries/grid.md` during a former role and knows the hash of one
of its versions. She pushes a commit whose tree contains a new file `hr/copy.md` with that hash,
without sending the content. In another push, she sends a thin pack, the compact form Git uses to
send only differences: a new file `hr/notes.md` is sent as a delta, a list of changes against a
base object the receiver is assumed to have, and the base she names is the hidden version.

**Why it is hard.** A Git server receiving a push resolves missing objects and delta bases
against everything it stores, and its usual completeness check passes if the object is there.
The content never travelled from the client, so a check of what the client sent sees nothing
wrong. The gitnamespaces(7) security note cited in P-11 describes this attack. Even a refusal
can confirm that the hash exists (P-14).

**If you get it wrong.** Hidden content is copied under a visible path by someone who only knew
its hash, and every reader of that path receives it.

---

## D. Permission changes over time

### P-28 · Rule changes have to be valid before they land

Tags: `availability`, `confidentiality`

**Situation.** Alice, admin of `finance/`, pushes a `.permissions` with a typo in a group name.
An admin deletes a group file still referenced by a folder, removes the last repository admin,
or closes a folder without granting `admin` to anyone inside it. Someone else edits the rules
directly on the host.

**Why it is hard.** A rule change affects every reader and writer of the folder at the next
operation. An invalid state at the head must fail closed (P-08), so a single bad commit can make
a repository unavailable. Validation has to cover the whole resulting state (directory, groups
and every `.permissions`), across all the commits of a push in order, and changes that bypass the
gateway are not validated at all.

**If you get it wrong.** One malformed file takes the repository offline; a closed folder ends
up with nobody able to change it; a rule that cannot be read is silently ignored.

### P-29 · A grant must extend history, not rewrite it

Tags: `usability`, `confidentiality`, `performance`

**Situation.** Dave cloned before being granted `hr/salaries/` at commit G. He runs
`git pull --ff-only`. The command must succeed: his existing commits keep their identifiers and
the folder appears in a new commit. A fresh clone must have exactly the same head.

**Why it is hard.** The new rules differ from the old ones, so a naive projection treats the
facet as a new one and recomputes it. The pre-grant history must stay identical, byte for byte,
while the post-grant history includes the folder. Several successive grants must each remain a
fast-forward.

**If you get it wrong.** Every grant forces a rewrite for everyone it touches; or a grant reveals
pre-grant history.

### P-30 · A revoke must take effect before the next read

Tags: `confidentiality`, `availability`, `performance`

**Situation.** Dave was granted read on `hr/salaries/` (P-01). At 10:00, Carol, who administers
the folder, removes Dave's grant by a commit pushed directly on the Git host. At 10:00 and a few
seconds, Dave runs `git fetch`. His facet on the gateway still contains the folder. Separately, a
folder readable by everyone is closed: every facet that read it has to be rewritten.

**Why it is hard.** A revoke rewrites the history of every affected facet. Until the new facet
exists, the old one must not be served, and the new one may take time to compute. The change may
arrive from the host without notice, so the gateway has to know the current head before each read
(P-36). A facet that becomes empty must be served as empty, never replaced by its previous state.

**If you get it wrong.** A revoked person keeps fetching new content of the folder; or every
revoke makes the repository unavailable for everyone it touches while facets are recomputed.

### P-31 · Identity changes: removal, reassignment, pending entries, service accounts

Tags: `confidentiality`, `usability`

**Situation.** Erin leaves the company and is removed from `.org/identities.yaml`. Her email
address is later reassigned to a new hire. A directory entry for a newcomer names only an email
address, so the first person who signs in with that verified address is bound to the entry and
its rights. An AI agent runs under a service account whose token was issued before a revoke and
has not expired. A person who owns several agents changes team.

**Why it is hard.** The gateway receives a sign-in token and must map it to a directory entry at
the current head, on every operation. Email addresses get reused; stable identifiers from the
sign-in provider differ per provider. An entry waiting for its first sign-in trusts whoever
controls the address at that moment. Tokens already issued remain valid until they expire unless
something checks the directory again. Group changes alter the rights of many principals in one
commit. A facet shared between principals must never let one identity inherit another's (P-10).

**If you get it wrong.** A new account inherits a former employee's access; a pending entry is
claimed by the wrong person; a removed principal keeps reading until its token expires; a
reassigned identity reuses another person's facet.

### P-32 · Users and agents must survive a rewritten history

Tags: `usability`, `confidentiality`

**Situation.** Carol's facet is rewritten after a revoke. Her clone has two unpushed commits:
one edits `docs/notes.md`, still visible; the other edits a file that just became hidden. Her
next `git fetch` shows `(forced update)`. `git pull` without options fails. Her disk still holds
every object of the old history.

**Why it is hard.** Rewriting is the only way to remove content from a facet's history, and Git
clients treat a rewrite as a conflict. Local work has to be moved onto the new history, and work
on now-hidden files cannot be pushed. A rewrite replaces every commit from the start of the
revoked period; depending on how far back that is, the next fetch can approach the size of a
fresh clone. Content already received cannot be erased from a client by the server; it stays
until the user expires their reflog and runs garbage collection.

**If you get it wrong.** Users lose local work, agents get stuck on fetch errors, or people
believe that revoked content was removed from their machines when it was not.

### P-33 · Rules that differ between branches

Tags: `confidentiality`, `integrity`

**Situation.** The rules are files in the repository, so every branch carries its own. Carol
creates a branch `reorg` from `main`. On `main`, Dave's grant on `hr/salaries/` is then removed,
and Erin is removed from the directory; on `reorg`, neither change exists. Later, `reorg` is
merged into `main`, bringing its own version of the rules with it.

**Why it is hard.** If each branch is decided by the rules at its own head, a revoke on `main`
does not revoke anything on a branch that still grants the access, and removing someone from the
directory on `main` does not remove them from older branches. If one branch's rules decide for
all, a branch cannot carry the rule change it proposes. The same source commit, shared by two
branches, can be projected differently on each, so a reader's facet branches can stop sharing
history, and merging or rebasing between them fails. Merging a branch changes the rules of the
target branch, which is a write to permission files (P-19, P-28).

**If you get it wrong.** A revoke on `main` leaves the access open on another branch; a reader's
two branches have no common history; a merge applies rule changes nobody reviewed as such.

---

## E. Scale

How the textbook version grows:

| Operation | Its cost grows with |
| --- | --- |
| First build of a facet | The length of the source history |
| A commit to a folder many people read | The number of facets that can see it |
| A revoke on a folder present for a long time | The history since the folder first appeared in each affected facet, then a large fetch for each clone of those facets |
| A fetch with nothing new | One check of the source head per fetch: the number of agents times how often they fetch |
| A clone | The size of the facet's history, for every clone; agents often clone for each task |
| The number of facets | Distinct histories of rights, which drift towards the number of people and agents |
| Storage | The storage option chosen (P-11) |

### P-34 · Large repositories

Tags: `performance`, `availability`

**Situation.** The source has a long history, many files and some large binaries. A new facet is
requested for the first time; a reader clones it; a revoke on a folder present since the first
commit forces a facet to be recomputed from the start.

**Why it is hard.** A first projection walks the whole history and builds new trees and commits
for every commit with a visible change. A clone then has to pack and send the facet's objects,
which is work of its own on top of the filtering. Each storage
option of P-11 has a cost here: a full copy per facet stores each file version once per facet
that can see it; shared objects keep one copy but bring back P-11; computing on demand repeats the
filtering on every request. Git servers rely on per-repository data structures and object layouts
to answer clones quickly, and each facet is served as a separate repository.

**If you get it wrong.** The first clone of a facet, or the first fetch after a revoke, takes
long enough that clients time out; storage grows with the number of facets.

### P-35 · Many facets

Tags: `performance`, `availability`

**Situation.** The company has many teams, many personal folders and many agents with narrow
grants. Each person and each agent was granted their folders at different commits. Someone commits
to `docs/`, which everyone reads: every facet changes. Someone adds a person to a group: every
facet of that group's members changes. Someone closes a folder that everyone could read: every
facet is rewritten.

**Why it is hard.** Two people share a facet only if their rights were identical over the whole
visible history, grant timing included (P-10). Every individually timed grant therefore tends to
create a new facet, and the number of facets drifts towards one per person or agent. The work for
each source commit grows with the number of facets that can see it, and someone waits for it:
the pusher, if facets are updated when the commit lands, or the next reader of each facet, if they
are updated later.

**If you get it wrong.** Pushes to shared folders get slower with every new facet; or the first
reader after each commit waits; or a common change saturates the service.

### P-36 · Every read has to be fresh

Tags: `performance`, `availability`, `confidentiality`

**Situation.** An agent runs `git fetch` in a loop. Each fetch must reflect the current source
head, because a revoke may have landed one second earlier (P-30). The source lives on a Git host
that publishes recommended request rates, may slow down repositories that exceed them, and sends
change notifications that can be late or lost.

**Why it is hard.** Confirming the current head and rules costs a round trip to the host on every
operation. Skipping it serves stale and possibly revoked content; doing it naively makes every
no-op fetch slow and multiplies load on the host. When the host is unreachable, the gateway has
to choose between serving possibly stale data and refusing.

**If you get it wrong.** Revoked content is served after a revoke; or no-op fetches are slow; or
the host throttles the repository; or an outage of the host becomes an outage of every facet.

### P-37 · Bursts of agent activity

Tags: `performance`, `availability`, `usability`

**Situation.** At 9:00, many coding agents start their tasks, clone their facets, and push their
results at roughly the same time, mostly to `main`. Each push that fails is retried.

**Why it is hard.** Two pushes to the same branch cannot both be replayed on the same head. A slow
push holds others in line; a queue that refuses work generates retries that cost as much as the
work. Refusing must be cheaper than accepting, or refusals alone saturate the service. Long
operations hit idle timeouts in proxies and load balancers if nothing is sent. Reads must keep
working while writes wait.

**If you get it wrong.** Pushes take minutes; a burst makes the whole service unavailable,
health checks included; connections are cut mid-push and the outcome is unknown (P-25).

### P-38 · Histories and rule histories keep growing

Tags: `performance`, `availability`, `confidentiality`

**Situation.** The repository gains commits every day. Each grant adds a point in history where
someone's visibility changes, and each move into a closed folder can hide an old path further
back. Finding moves
requires looking back through history. After a year, one principal has received rights on many
folders at many different commits.

**Why it is hard.** Work that depends on history length (finding moves, rules history, a revoke's
rewrite) grows without bound. Every bound you put on that work is a point where the system must
stop, and stopping must fail closed, never by serving a wider view or ignoring an old rule.

**If you get it wrong.** Operations get slower month after month; or a limit is reached and the
system either stops serving a repository or silently drops a restriction.

### P-39 · Several machines serving reads

Tags: `confidentiality`, `availability`

**Situation.** To serve more readers, facets are copied to several machines that answer fetches.
Dave's grant on `hr/salaries/` is removed (P-30). The machine that computes facets rebuilds Dave's
facet; a read copy that has not yet received the update answers Dave's next fetch.

**Why it is hard.** Copies lag behind the machine that computes facets, by an amount that varies
with load and network. Before serving, each copy has to know whether its state is current for the
source head and the rules, without asking for everything again, and fail closed when it cannot
tell. Caches (P-16) exist on each machine. Pushes to one branch still have to be ordered
(P-37).

**If you get it wrong.** A lagging copy serves a revoked view; or readers alternate between two
states of their facet and see forced updates back and forth.

### P-40 · Abuse before authorization

Tags: `availability`, `performance`

**Situation.** A caller with no write right anywhere sends a push of several gigabytes. Another
sends a small compressed body that expands to a huge one, or a pack whose objects are chains of
deltas against each other. Another opens many pushes and never finishes sending them.

**Why it is hard.** Path-level write rights are known only after the pack is read and decoded,
so the gateway accepts bytes before it can decide anything. Legitimate pushes can be large, and
each refusal must not cost as much as the work (P-37).

**If you get it wrong.** Callers who may not write exhaust disk, memory or processing time, and
the service stops answering everyone.

---

## F. Operations

### P-41 · Crashes in the middle of an update

Tags: `integrity`, `confidentiality`, `availability`

**Situation.** The gateway is updating Bob's facet after a push and has written part of the new
state. The process is killed.

**Why it is hard.** A facet update changes several pieces of state. After a crash, the system
must tell a complete facet from a partial one before serving it, without trusting the state it is
checking.

**If you get it wrong.** A facet is served in a state that matches neither the old rules nor the
new; a crash after a revoke leaves the old facet in service.

### P-42 · Rebuilding from the source

Tags: `availability`, `integrity`

**Situation.** The disk that holds the facets fails, or a bug is found in the projection and
every facet must be recomputed. A backup of the facets exists, from last night.

**Why it is hard.** Facets are derived state, so they can be rebuilt, but a rebuild must give the
same identifiers (P-05), takes long enough at scale to matter (P-34, P-35), and must not serve
anything until each facet is verified. A restored backup reflects old rules; it cannot be trusted
until checked against the current source and rules.

**If you get it wrong.** Every client gets a forced update after a recovery; the service is down
for the length of a full rebuild; a restored backup serves revoked content.

### P-43 · Maintenance under live traffic

Tags: `availability`, `performance`

**Situation.** Every push and every facet update adds pack files. Git slows down as pack files
accumulate and needs periodic repacking and garbage collection. Meanwhile, clients are cloning:
a clone in progress is reading pack files that a repack wants to replace.

**Why it is hard.** Maintenance is required to keep Git fast, costs CPU, memory and disk, and
competes with live requests. Removing objects too early breaks reads in progress or deletes
objects still needed by a facet; never removing them grows storage. With many facets, maintenance
work multiplies.

**If you get it wrong.** Clones fail during maintenance; pushes stall behind a repack; disk fills
up.

### P-44 · Upgrades

Tags: `integrity`, `usability`, `availability`

**Situation.** A new version of the projection fixes a corner case in the handling of moves.
Deploying it changes the projection of some commits. The Git version on the server is upgraded
too, with new defaults.

**Why it is hard.** Any change to the projection that alters even one facet commit changes the
identifiers of every later commit in that facet (P-05). Correctness fixes and stable identifiers
pull in opposite directions. A new Git version can change defaults that matter for P-11 and P-12.

**If you get it wrong.** An upgrade forces a rewrite on many clients at once; a server upgrade
silently reopens a path to hidden objects.

### P-45 · Audit, authorship and the host's own access paths

Tags: `confidentiality`, `integrity`

**Situation.** Bob pushes a commit whose declared author is Carol; Git takes author names from
the client's configuration. An auditor asks who read `finance/` last quarter. A repository admin
on the Git host lifts branch protection and pushes directly; a CI job and a third-party app on
the host read the whole source.

**Why it is hard.** Commit authorship in Git is a claim, not a proof. The gateway knows who
pushed, but the commit records whoever the client says. Reads leave no trace in Git itself. The
source stays on a host where admins, automation and integrations have access to everything, and
the facets protect only what goes through the gateway. This is true of any design that keeps the
source on a host.

**If you get it wrong.** The history attributes changes to the wrong person; nobody can answer an
access review; a direct write on the host bypasses every check described in this catalogue.

---

## G. Around the repository

### P-46 · Review, CI and search for people who see only a facet

Tags: `usability`, `confidentiality`

**Situation.** Bob, who reads `docs/` only, wants his change reviewed before it lands, and wants
the documentation build to run on it. Pull requests, review comments, CI runs and their logs, and
code search all live on the Git host, which shows the whole repository to anyone it lets in.

**Why it is hard.** Host features are granted per repository: giving Bob a host account on the
source to open a pull request gives him every folder. A review flow on the facet side needs
branches (P-13, P-33), a place for comments that only the right people see, and a merge, which is
a push that is not a fast-forward (P-26). A reviewer with wider rights can quote hidden content in
a comment the author reads. CI that builds a facet change runs with some identity's rights and
prints logs; whoever reads the logs reads what that identity could read.

**If you get it wrong.** People who see only a facet cannot get review or CI and push straight to
the shared branch; or review happens on the host and every participant needs full access, which
defeats the facets; or CI logs and review comments leak hidden content.

### P-47 · Large files stored outside Git

Tags: `confidentiality`, `availability`

**Situation.** The repository uses Git LFS (Large File Storage): large files are replaced in the
repository by small pointer files holding the hash of the real content, which lives in a separate
store reached through a separate API. `hr/salaries/scans.pdf` is such a file. Bob's facet has no
pointer to it, but Bob may know its hash.

**Why it is hard.** The projection filters pointers like any file, but the store holds the content
and has its own authorization, usually per repository. A request to the store names only a hash;
whether this caller may have it depends on their facet, at the current head, with the same
history rules. A pointer pushed into a visible folder with a hidden file's
hash is the same attack as P-27. Refusing large file storage altogether breaks repositories that
already use it.

**If you get it wrong.** Large files are unavailable to facet users; or the store serves hidden
content to anyone who knows its hash.

### P-48 · The gateway's own access

Tags: `confidentiality`, `integrity`

**Situation.** To project every facet and replay every push, the gateway reads and writes the
whole source repository with its own credential. If the host is configured so that only the
gateway may write, that credential is also the one that passes those host rules.

**Why it is hard.** A bug or a compromise in the gateway reaches every folder of every repository
it serves, for reading and for writing. The credential has to be stored, rotated and scoped as
narrowly as the host allows, which is per repository (see the README's alternatives). Whoever
operates the gateway, an internal team or a hosted provider, holds that access, and the people
reading facets have to trust them with all of it. This is the access the Git host itself already
has; a hosted gateway adds a second party holding it.

**If you get it wrong.** One leaked credential or one gateway flaw exposes everything the facets
were meant to separate, or lets someone write anywhere in the source.

### P-49 · Adopting on an existing repository

Tags: `confidentiality`, `usability`

**Situation.** A repository has been used for years with host permissions: everyone with access
has cloned all of it. It adopts folder permissions today, and `hr/salaries/` becomes closed.
Earlier history contains an API key committed by mistake.

**Why it is hard.** Everything cloned before adoption stays where it is: on laptops, in forks, in
CI caches, in backups. Closing a folder only controls what is served from now on. History from
before the first rules has no permissions state (P-08). A secret in history is exposed to everyone
who cloned it, whatever the facets later show, and only rotating it removes the risk. This holds
for every way of restricting access after the fact, separate repositories included.

**If you get it wrong.** People believe a folder became private although everyone cloned it last
month; secrets in old history are treated as protected.

---

## Reducing the scope: what each shortcut gives up

Many problems above follow from requirements this design takes on, not from Git. A smaller design
can relax some of them. For each requirement, this section says which problems relaxing it removes
or shrinks, and what it costs.

### Grants and revokes over history

The two requirements about history come first, because the hardest problem, P-01, comes from
them. There are three ways to combine them.

**Grants and revokes both follow current rights.** A facet shows exactly what its readers may read
today, past included. The algorithm of
[section 3.1 of how-it-works.md](how-it-works.md#31-with-rules-that-never-change) then applies
with the readable set at the head: P-01 disappears, and facets are shared by current rights
(P-10 and P-35 shrink). The cost: every grant rewrites the grantee's history, so the fast-forward
of P-29 is lost and P-32 applies to every grant, and a grant exposes everything the folder ever
contained.

**Grants and revokes both apply forward only.** Each commit is filtered by the rules of its own
time. No history is ever rewritten: P-01 and P-32 disappear, P-30 and P-35 shrink to adding a
commit, a grant is a fast-forward by construction (P-29), the work no longer depends on later
rule changes (P-38 shrinks), and a moved file simply keeps its readable past (P-03 is accepted as
it is). The cost: the server keeps serving every earlier version of a revoked folder, on every
fresh clone, to the people and agents who lost access, and an agent that clones for each task
receives it each time; closing a folder that was open by mistake hides nothing already
committed; and a facet never converges with the facet of people who never had access, so facets
multiply (P-10, P-35).

**This design takes grants forward and revokes backward**, and P-01 is what that costs.

### Other requirements

**A source that stays writable on its host, or the gateway as the only writer.** If only the
gateway may write, out-of-band changes disappear: P-19 and P-23 lose their outside writers, P-28
its unchecked edits, P-30 its unannounced revokes, P-36 its need to watch the host, P-02 its
host-made mixed commits and P-04 its host-made merges. The cost: merge buttons, bots, CI jobs that
commit, and admin fixes on the host stop working or must go through the gateway; the host must
enforce the rule, its admins can still lift it, and the gateway's credential becomes the only one
that passes it (P-45, P-48).

**Ordinary histories, or linear history only.** If merge commits are refused, P-04 disappears for
new commits, but merges already in the history still have to be projected; P-26 and P-33 shrink.
The cost: clients configured to merge on `git pull` and host merge buttons that create merge
commits produce pushes or source commits that must be refused or rewritten; users rebase, and
branch structure is lost.

**Where facet objects are stored.** Each storage option in P-11 removes part of the problem and
pays elsewhere: a full copy per facet keeps hidden objects out of what each facet serves, out of
what the protocol negotiation can acknowledge or use as a delta base (P-12), and out of what a push
can resolve (P-27), at the cost of storage that grows with the visible content times the number of
facets (P-35) and of maintenance that multiplies (P-43). No option removes P-11.

**Fresh reads, or periodic synchronisation.** If facets are refreshed on a schedule, the round
trip of P-36 disappears and P-37 and P-39 shrink. The cost: a revoked reader keeps access until
the next synchronisation and rebuild, so guarantee 9 of
[how-it-works.md](how-it-works.md#10-guarantees-a-correct-implementation-must-hold) no longer
holds, and pushes either keep reading the current head, which keeps a round trip to the host on
every push, or are decided on stale rules (P-19).

**A synchronous push, or a queue or a bot.** If `git push` only drops the change in a queue that a
separate process applies later, P-25 leaves the client connection and P-37 stops holding
connections open. The cost: an agent cannot tell from `git push` whether its change landed or was
refused, and has to look elsewhere; its local branch differs from its facet until the change is
processed (P-24).

**Several branches, or one.** If only one branch is served, P-33 disappears and P-13 and P-16
shrink. The cost: no feature branches through the gateway, so branch-based review and agents
working on their own branches are unavailable (P-46).

**Rules in the repository, or rules held by the gateway.** If the rules leave the repository, they
stop being content served to readers: P-09 shrinks to keeping them hidden in the gateway's own
interface, P-08 loses its invalid states in history, P-28 its edits made outside the gateway, and
P-33 its per-branch rules. The cost: a rule change is no longer a commit, so it has no diff to
review, no history tied to the content's history, and cannot land together with the content it
protects; the gateway needs its own administration interface, audit trail and backup for them; and
visibility over history (P-01) still needs to know which rules applied at each commit.

**Full visible history, or current state only.** If a facet carries only the state of its paths
on the day it was created, with no earlier history, P-03 and P-04 mostly disappear, and P-01 and
P-34 shrink. The cost: `git log` and `git blame` no longer say who changed what before that day,
which is much of why a shared knowledge base is kept in Git; and a revoke still has to rewrite
the facet's history since that day, or restart it from a new snapshot (P-32).

**Any commit, or one audience per commit.** If a commit may only touch paths that have the same
readers, the write-time half of the message problem disappears (P-22). The cost: ordinary commits
across two folders are refused and have to be split, the refusal must not tell its author who
reads what (P-14), and commits made on the host, or accepted before a later change of rules, are
not covered (P-02).

### What remains under every shortcut

The shortcuts combine, except the three ways to treat history, which exclude each other. The
problems below are left whole by every entry above, alone or combined. A problem that an entry only
shrinks also remains, in part.

In every deployment:

- P-05 · Identifiers must never change unless the content does
- P-06 · Objects that point back to the source
- P-14 · Refusals and timing tell what exists
- P-17 · Logs, telemetry and upstream error text
- P-20 · Replaying without touching hidden content
- P-21 · Paths that collide with hidden paths
- P-24 · The pusher must see their own commit
- P-31 · Identity changes: removal, reassignment, pending entries, service accounts
- P-40 · Abuse before authorization
- P-41 · Crashes in the middle of an update
- P-42 · Rebuilding from the source
- P-43 · Maintenance under live traffic
- P-44 · Upgrades
- P-45 · Audit, authorship and the host's own access paths
- P-48 · The gateway's own access

Only when the deployment has the feature in question:

- P-07 · Symbolic links, submodules and other special entries: when the repository contains them
- P-15 · Every other read interface: when there is one besides Git
- P-18 · Isolation between repositories and tenants: when one deployment serves several
  repositories or customers
- P-46 · Review, CI and search for people who see only a facet: when they need them
- P-47 · Large files stored outside Git: when the repository uses such storage
- P-49 · Adopting on an existing repository: when the repository already has a history

---

## Checklist

| ID | Title | Failure class |
| --- | --- | --- |
| P-01 | Visibility is a property of the whole history | Leak of pre-grant or revoked content |
| P-02 | Commit messages and metadata cross folder boundaries | Leak through messages |
| P-03 | Renames carry history across a boundary | Leak of moved files' history; wrong history |
| P-04 | Merge commits | Leak through side branches; unstable history |
| P-05 | Identifiers must never change unless the content does | Every clone broken |
| P-06 | Objects that point back to the source | Broken signatures; leak through references |
| P-07 | Symbolic links, submodules and other special entries | Leak of hidden names |
| P-08 | Invalid or missing rules in history and at the head | Leak or repository outage |
| P-09 | The rules are content too | Leak of who has access |
| P-10 | When are two sets of rights the same facet? | Leak between principals; cost multiplied |
| P-11 | Where hidden objects live, and what can reach them | Hidden object fetched by hash |
| P-12 | Shallow clones, partial clones and protocol negotiation | Leak through protocol features |
| P-13 | Branch names, tags and the reference list | Leak through names |
| P-14 | Refusals and timing tell what exists | Leak of existence; unusable errors |
| P-15 | Every other read interface | Leak through web, search or assistants |
| P-16 | Caches shared between callers | One caller served another's answer |
| P-17 | Logs, telemetry and upstream error text | Leak through logs and errors |
| P-18 | Isolation between repositories and tenants | One repository served to another's users |
| P-19 | Which head, and which rules, decide a push | Write authorized by stale or self-granted rules |
| P-20 | Replaying without touching hidden content | Hidden content deleted |
| P-21 | Paths that collide with hidden paths | Hidden content overwritten; broken clones |
| P-22 | A commit's message reaches every reader of every path it touches | Leak through messages; blocked users |
| P-23 | The source keeps moving during a push | Lost work; pushes failing |
| P-24 | The pusher must see their own commit | Diverged branch after every push |
| P-25 | Knowing whether a push landed | Wrong push outcome |
| P-26 | Pushes that are not a plain fast-forward | Hidden commits erased; checks bypassed |
| P-27 | Pushes that reference hidden objects by hash | Hidden content copied into a visible path |
| P-28 | Rule changes have to be valid before they land | Repository outage |
| P-29 | A grant must extend history, not rewrite it | Needless rewrites; leak of pre-grant history |
| P-30 | A revoke must take effect before the next read | Revoked content served; outage on revoke |
| P-31 | Identity changes: removal, reassignment, pending entries, service accounts | Access inherited, claimed or kept |
| P-32 | Users and agents must survive a rewritten history | Lost work; false sense of erasure |
| P-33 | Rules that differ between branches | Revoke bypassed on another branch |
| P-34 | Large repositories | Slow first clone; storage growth |
| P-35 | Many facets | Writes slow with growth; saturation |
| P-36 | Every read has to be fresh | Stale reads or host throttling |
| P-37 | Bursts of agent activity | Pushes take minutes; outage |
| P-38 | Histories and rule histories keep growing | Slowdown; dropped restriction |
| P-39 | Several machines serving reads | Revoked view served by a lagging copy |
| P-40 | Abuse before authorization | Outage caused by callers who may not write |
| P-41 | Crashes in the middle of an update | Inconsistent facet served |
| P-42 | Rebuilding from the source | Forced updates; long outage; stale backup served |
| P-43 | Maintenance under live traffic | Failed clones; stalled pushes |
| P-44 | Upgrades | Mass rewrite; reopened leak |
| P-45 | Audit, authorship and the host's own access paths | Wrong attribution; checks bypassed |
| P-46 | Review, CI and search for people who see only a facet | No review; or full access handed out |
| P-47 | Large files stored outside Git | Hidden large files served by hash |
| P-48 | The gateway's own access | Everything exposed by one credential |
| P-49 | Adopting on an existing repository | False sense of privacy; exposed secrets |
