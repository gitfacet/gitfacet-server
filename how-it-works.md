# How it works

This page describes the mechanism: the vocabulary, the permission model, how a facet is computed,
how reads and writes flow, and what a correct implementation must guarantee. The projection is
given in full for rules that do not change; for rules that change over history, this page says what
a grant and a revoke must mean; the problems of computing it are listed in the catalogue. Each
step is annotated with the identifiers of the problems it hides, for example `→ P-05`; they are
described in [hard-problems.md](hard-problems.md).

## 1. Vocabulary

| Term | Meaning |
| --- | --- |
| Source repository | The one authoritative repository, on a Git server behind the gateway. Every path, every commit. |
| Object | An item stored by Git: a blob (file content), a tree (the listing of one folder), a commit, or an annotated tag (a named, dated pointer to another object, with its own message). Each object is named by the hash of its content. |
| Tree | The listing of a folder: names, modes and hashes of the files and subfolders it contains. A commit points to one root tree. |
| Principal | Who a right is given to: a person, a service account (for example an AI agent), or a group. |
| Role | `read`, `write` or `admin`, each including the ones before it. |
| Permissions state | The content of all permission files at a given commit. Each commit of the source has one. |
| Readable set | The paths a principal may read in a given permissions state. |
| Projection | The operation that turns the source history into a history restricted to what one set of rights may see. |
| Facet | The result of projecting the source for one set of rights: a derived repository with its own commits and identifiers. |
| Gateway | The server clients talk to. It authenticates them, resolves their rights, serves their facet and receives their pushes. |
| Head | The latest commit of a branch. |

## 2. The permission model

Rules live in the source repository as plain YAML files (a simple key-value text format).

```text
.org/identities.yaml     directory of people and service accounts, mapping each name
                         to its sign-in identity
.org/groups/<name>.yaml  one file per group: a list of member names
<folder>/.permissions    who may read, write or administer this folder and below
```

The directory:

```yaml
version: 3                # format version of this file
identities:
  alice:
    sub: user_1xyz        # the account's identifier at the company's sign-in provider
  bob:
    email: bob@acme.io    # not signed in yet: linked at first sign-in with this verified email
  agent-docs:
    type: service         # a service account, for example an AI agent; its name starts with agent-
    sub: mch_3def
```

A group, `.org/groups/engineering.yaml`:

```yaml
version: 1                # format version of this file
members: [alice, agent-docs]
```

A `.permissions` file:

```yaml
version: 2                # format version of this file
inherit: true             # false: ignore the rights inherited from parent folders
grants:
  "@engineering": write
  alice: admin
  "@all": read            # built-in group: every signed-in principal in the directory
```

Resolution of the role of principal U on path P, given one permissions state:

```text
role = none
for each folder F from the root down to P itself if P is a folder, else to the folder containing P:
    if F has a .permissions file:
        if F.inherit == false: role = none
        role = max(role, strongest grant in F that names U, a group of U, or @all)
return role
```

Consequences of this rule:

- No access by default. A principal no grant names gets nothing.
- The strongest role wins. A deeper folder can never lower a role, except by `inherit: false`,
  which closes a folder: only its own grants and those below it apply.
- The permission files are content like any other. `D/.permissions` is readable by whoever may read
  `D`, and changing it requires `admin` on `D`. `.org/` is readable by whoever may read the root
  folder. Repository admins are the people granted `admin` in the root `.permissions`; only they
  may change anything under `.org/`. A closed folder does not grant them access by itself. But they
  administer the directory and the groups, so they can change who a grant designates: join a group
  the folder grants, or bind another person's directory entry to their own sign-in account. Such a
  change is a commit under `.org/`, visible to everyone who reads the root folder: it is traceable,
  not prevented.

`read` lets a principal clone and fetch a folder with its history. `write` lets them push changes
to files in it. `admin` adds the right to change the folder's `.permissions`.
`→ P-08, P-09, P-28`

## 3. Projecting a commit and a history

### 3.1 With rules that never change

Start with the simple case: the permission files never change over the history. A principal then
has one readable set R, the same at every commit, and the projection is fully determined.

Filtering one tree:

```text
filter_tree(tree, prefix, R):
    entries = []
    for entry in tree, in Git's canonical order:
        path = prefix + entry.name
        if entry is a folder:
            if R covers path or something below it:
                sub = filter_tree(entry.tree, path + "/", R)
                if sub is not empty: entries.append(entry with tree = sub)
        else if R contains path:
            entries.append(entry)            # same blob hash, same mode
    if entries == tree.entries: return tree  # unchanged subtree keeps its hash
    return write_tree(entries)
```

File contents are never rewritten: a visible file keeps its blob hash, so the same file has the
same hash in the source and in every facet that can read it. Empty folders vanish, as in Git
itself. `→ P-07`

Rewriting the history: walk the source commits from oldest to newest and keep a map from source
commit to facet commit.

```text
project(source_commits_oldest_first, R):
    facet_of = {}                                    # source commit -> facet commit or none
    for c in source_commits_oldest_first:
        tree    = filter_tree(c.tree, "", R)
        parents = dedupe([facet_of[p] for p in c.parents if facet_of[p] exists])  # → P-04
        if tree is empty and parents is empty:
            facet_of[c] = none                       # nothing visible yet
        else if len(parents) == 1 and tree == parents[0].tree:
            facet_of[c] = parents[0]                 # no visible change: drop the commit
        else:
            facet_of[c] = write_commit(
                tree      = tree,
                parents   = parents,
                author    = c.author,                # name, email, date, timezone kept
                committer = c.committer,
                message   = c.message)               # kept as written
    return facet_of
```

Each surviving commit keeps its author, committer, dates and message. A commit that changed
only hidden paths disappears, message included. A commit that changed both visible and hidden
paths survives, reduced to its visible changes. `→ P-02, P-04, P-05, P-06`

The facet's branch head is `facet_of[source head]`. Running `project` twice on the same inputs
must produce the same objects with the same hashes, and so must updating a facet commit by
commit as the source grows. `→ P-05, P-41, P-42`

### 3.2 What a change of rules must mean

Rules do change, and each change is a commit. A path's visibility then depends on the commit, and
the meaning of each change has to be fixed before anything is computed:

- A path is visible in a commit of a facet if it is readable in that commit's permissions state
  **and in every later state** up to the head of the branch the facet is built for (P-33).
- A grant therefore makes a path visible from the granting commit onward, with its full content as
  it stands at that commit. Earlier versions, and the messages of commits that touched only that
  path before the grant, stay hidden.
- A revoke removes the path from the whole facet history, past included.
- A grant after a revoke makes the path visible again from the new grant onward: the content of the
  earlier access does not come back.
- An invalid rules state in history never widens visibility. `→ P-08`
- Git records no renames, only trees. Whether a file moved from a visible path to a hidden one
  takes its earlier history with it depends on what the design counts as the same file, and that is
  a decision the design has to make. `→ P-03`

### 3.3 Computing it over a history of rules

With these meanings, the readable set is no longer one set R but a function of the commit: in
`project`, `filter_tree(c.tree, "", R)` becomes a filter by what is visible at `c`. Computing that,
for every commit of a long history, given every later change of rules, group membership and
directory, is problem `P-01`, and the rest of the projection inherits its difficulty.
`→ P-01, P-03, P-10, P-38`

## 4. One derived repository per facet

Each distinct set of rights gets its own facet: a derived repository that clients see as an
ordinary repository. `git clone`, `git fetch`, `git log`, `git blame`, `git push` behave as usual.
Commit identifiers differ from the source and from other facets, because trees differ. Two things
differ from an ordinary repository: a revoke reaches the client as a forced update (P-32), and a
push can be refused because of paths its author cannot see (P-14, P-21).
How facets are stored is not part of the concept, and each option brings its own problems.
`→ P-11, P-34`

Principals share one facet only if their projections are identical over the whole history, which
requires identical rights at every commit, grant dates included: two people who read the same
folders today, but were granted one of them at different commits, get different facets. In the
example of the [README](README.md), Bob and Erin have always read only `docs/`, so they clone the
same facet and see the same identifiers. `→ P-10, P-35`

## 5. Architecture

```text
   people, agents, CI                 gateway
  +--------------+  HTTPS   +--------------------------+      +-----------------------+
  | git clone    | -------> | 1. authenticate          |      | facets                |
  | git fetch    |          | 2. resolve identity in   | ---> |  {docs/}              |
  | git push     | <------- |    the directory         |      |  {docs/, hr/}         |
  +--------------+          | 3. resolve rights        |      |  {docs/, finance/} ...|
                            | 4. route to the facet    |      +----------+------------+
                            | 5. serve / check & replay|                 | derived from
                            +------------+-------------+                 |
                                         | reads and writes              |
                                         v                               |
                            +--------------------------+                 |
                            | source repository        | <---------------+
                            | on a Git server          |
                            +--------------------------+
```

- **Client**: stock `git` with a credential helper that obtains a token from the company's
  sign-in provider. `→ P-31`
- **Gateway**: speaks the Git smart HTTP protocol. It authenticates, maps the sign-in identity
  to a directory entry, resolves rights from the rules at the source head, and serves or
  receives on behalf of the caller. It holds read and write access to the whole source.
  `→ P-11, P-12, P-14, P-36, P-48`
- **Facets**: derived state. They can be deleted and rebuilt from the source.
  `→ P-34, P-42, P-43`
- **Source repository**: lives on a Git server behind the gateway. Whoever has direct access to
  that server (its admins, apps and CI) sees the whole repository. Changes made there directly are
  picked up like any other commit. They are not checked by the gateway (P-45).
  `→ P-23, P-45, P-46`

## 6. The read path

```text
on fetch(caller, branch):
    principal = directory_lookup(authenticate(caller))   → P-31
    H         = source.head(branch)                      → P-36
    rules     = rules_at(H)                              → P-08, P-33
    facet     = facet_for(rights(principal, rules))      → P-10
    bring facet up to date with H and rules              → P-30, P-35, P-36
    serve facet with standard git upload-pack            → P-11, P-12, P-13
```

The gateway never rewrites a response from the source. What the client sees is an ordinary
repository holding only the caller's facet. Every other interface that shows repository content (a
web file browser, search, an API, an AI assistant connector) has to follow the same path. `→ P-15,
P-16`

## 7. The write path

```text
on push(caller, branch, old, new, pack):
    principal = directory_lookup(authenticate(caller))
    H         = source.head(branch)                      → P-19
    rules     = rules_at(H)                              # never the pushed commits' rules
    require new descends from the caller's facet head    → P-23, P-26
    require pack resolves without objects outside it and the caller's facet   → P-27
    for c in commits(old..new), oldest first:
        for path in changed_paths(c):
            require role(principal, path, rules) >= write   → P-21
            if path is under .org/:
                require role(principal, root folder, rules) == admin
            if path is a .permissions file:
                require role(principal, folder(path), rules) == admin
            if path is under .org/ or is a .permissions file:
                require the resulting rules are valid    → P-28
    if any check failed: refuse everything, write nothing  → P-14

    base = H
    for c in commits(old..new), oldest first:
        tree = full_tree(base) with c's visible changes applied   → P-20
        base = write_commit(tree, parent = base,
                            author = c.author, committer = c.committer,
                            message = c.message)         → P-02, P-22
    write base to the source branch                      → P-23, P-25
    update the caller's facet and every impacted facet   → P-24, P-35
    report the outcome to the client                     → P-25
```

Files under `.org/` (the directory and the groups) are permission files: changing any of them
requires `admin` on the root folder, because they affect every folder.

The replay is what makes writes safe for hidden content. The client's tree lacks every path it
cannot read; applying only its changes onto the full source tree keeps those paths intact.

If the replayed commit, projected back for the caller, gives exactly the commit the client
pushed, the client's history and the facet agree and the next fetch is a no-op.
`→ P-24`

## 8. Permission changes

A change of rules is an ordinary commit that edits `.org/` or a `.permissions` file. Its effect
on facets depends on its direction.

| Change | Effect on the facet | Effect on existing clones |
| --- | --- | --- |
| Grant: a principal gains read on a path | The path appears in the granting commit with its content as of that commit, then with its later history. Earlier commits are unchanged, and earlier versions stay hidden. | Fast-forward: `git pull` adds commits, nothing is rewritten. |
| Revoke: a principal loses read on a path | The path disappears from the whole history. Every facet commit from the first one that contained the path is rewritten; earlier commits keep their identifiers. | Forced update: the client's branch is replaced. Content already received stays on the client's disk. |
| Move into a folder the reader cannot see | Whether the old path's history disappears depends on what the design counts as the same file (P-03). If it does, as for a revoke. | As for a revoke, when history changes. |
| Group membership change | Same as a grant or a revoke for each member concerned, all at once. | As above, per member. |
| Principal removed from the directory | No facet is served to them any more (P-31). | Nothing new is received. |

`→ P-29, P-30, P-31, P-32, P-35`

## 9. What the design protects, and what it does not

It protects what a signed-in person or agent can read or write through Git, hand-built requests
included:

- file contents, file and folder names, and history outside their facet;
- the messages of commits that touched only hidden paths;
- writes to paths outside their write rights.

It does not protect:

- against anyone with direct access to the source repository, such as the admins, apps and CI of
  the Git server that holds it (P-45);
- against whoever operates the gateway (P-48);
- against repository admins, who can give themselves access to any folder through the directory
  and the groups (section 2, P-31);
- the message of a commit that touched both visible and hidden paths: it is shown as written to
  the readers of the visible paths, and can describe the hidden change (P-02, P-22);
- content already cloned before a revoke, or before the rules were adopted (P-32, P-49);
- against a reader who copies elsewhere what they may read.

It leaves two signals: the existence of a hidden name, to someone who may write in its parent
folder (P-14); and the existence of a hidden branch, to someone who tries to create a branch with
the same name (P-13).

## 10. Guarantees a correct implementation must hold

Each guarantee is a requirement for a given source head and a given history of rules. When the
rules change, what a facet contains changes with them, as section 8 describes. Section 9 lists what
they leave out. None of them follows from the mechanism alone: the problems cited after each one
say what holding it involves.

1. **No object outside the facet.** A reader never receives a blob, tree or commit, a file or
   folder name, or a commit message that is not part of their facet, whatever they ask for and
   however they ask. A write check can still reveal that a hidden name exists to someone who may
   write in its folder (P-14), and a branch creation that a hidden branch exists (P-13); no content
   or name is sent. The message of a commit that touched both visible and hidden paths is part of
   the facet, as written, whatever it says about the hidden change (P-02). `→ P-01 to P-18, P-27`
2. **Rules are read at the current head.** Every read and every write is decided on the rules of
   the source head it serves or writes on, never on cached or older rules, and never on rules
   introduced by the commits being pushed. `→ P-19, P-30, P-36, P-39`
3. **Writes never touch hidden content.** A push changes only paths the pusher may write, and
   leaves every other path exactly as it is in the source. `→ P-20, P-21, P-27`
4. **All or nothing.** A push is accepted whole or refused whole. `→ P-25, P-26`
5. **Truthful outcome.** A push reported accepted is in the source; a push reported refused is not.
   When the outcome cannot be known, the client is told so. `→ P-25`
6. **The source is the single source of truth.** Facets are derived. Any facet can be deleted and
   rebuilt from the source without changing what anyone may read. `→ P-41, P-42`
7. **Determinism.** For a given source history and a given history of rules, a facet has the same
   commit identifiers whether built in one pass or commit by commit, today or after a rebuild. A
   change to the projection itself breaks this, and P-44 is about that case. `→ P-05, P-42, P-44`
8. **Grant is a fast-forward.** Gaining access never rewrites history a client already has.
   `→ P-29`
9. **Revoke takes effect at the next operation.** After a commit that revokes access lands, no
   later read serves the revoked content. `→ P-30, P-31, P-39`
10. **Fail closed.** When the rules cannot be read, a facet cannot be computed, or its state cannot
    be verified, the gateway serves nothing rather than serving more. `→ P-08, P-38, P-41`

Together, guarantees 9 and 10 mean that when the source repository cannot be reached, the gateway
refuses rather than risk a stale view: an outage of the source becomes an outage of the facets
(P-36).

[hard-problems.md](hard-problems.md) describes what it takes to hold each of these while the
source moves, rules change, and many clients read and write at once.
