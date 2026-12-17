# GitFacet Blueprint: Git with folder permissions

This blueprint explains how to give one Git repository folder-level read and write permissions
(also called path-based or directory-level access control), so that each person or AI agent
clones only the folders they may read, with plain `git`. It is written by GitFacet, which runs a
hosted service built on this approach, [GitFacet Cloud](https://gitfacet.com). It explains the
mechanism and catalogues the problems a correct implementation has to solve; GitFacet's own
solutions to those problems are not described here.

Four documents:

- this page: the whole idea, the alternatives and the ways forward, on one page;
- [how-it-works.md](how-it-works.md): the mechanism, complete for rules that do not change, and
  what each change of rules must mean;
- [hard-problems.md](hard-problems.md): the catalogue of problems behind each step, and what
  giving up each requirement costs;
- [gitfacet-cloud.md](gitfacet-cloud.md): how GitFacet Cloud answers each entry of the catalogue:
  what it guarantees, what it refuses and what it does not offer yet.

## Why Git has no read permissions

Git hosts control access per repository: you can read all of it or none of it. Two properties of
Git make finer control impossible inside a single repository.

1. **A clone carries everything.** `git clone` copies every commit, every version of every file
   and every commit message reachable from the branches it fetches. There is no server-side
   notion of "this user may fetch the repository but not this folder".
2. **A commit identifier covers the entire tree.** A commit's identifier (its hash) is computed
   from its content: the root tree (the listing of every folder and file at that commit), its
   parent commits, its author and committer with their dates, and its message. The tree hash, in
   turn, covers every file below it. Remove one folder from a commit and you get a different
   tree, so a different commit, so different identifiers for every commit that descends from it.

Client-side features do not change this. A sparse checkout only decides which files are written
to the working directory; the objects are still fetched or fetchable. A partial clone lets the
client ask for less; the server still holds and serves everything the client asks for.

The consequence: **a folder cannot be hidden from someone without giving them a different
history.** Each audience needs its own history, made of its own commits, containing only what it
may read. The rest of this design follows from that one fact.

## The concept

One source repository, projected into one facet per set of rights (folders and people from the
example below):

```mermaid
flowchart TB
    subgraph git_host["Your Git server"]
        source_repository["Source repository<br/>docs/, hr/, finance/<br/>and their permission rules"]
    end

    subgraph facets["Facets: one per set of rights"]
        facet_docs_hr["Facet {docs/, hr/}<br/>for Alice"]
        facet_docs["Facet {docs/}<br/>for Bob and Erin"]
    end

    gateway["Gateway: the only way in"]

    subgraph people_and_agents["People and agents, with plain git"]
        alice["Alice"]
        bob["Bob"]
        erin["Erin"]
    end

    source_repository -- "read: projected" --> facet_docs_hr
    source_repository -- "read: projected" --> facet_docs
    facet_docs_hr --> gateway
    facet_docs --> gateway
    gateway <-- "clone, fetch, push" --> alice
    gateway <-- "clone, fetch, push" --> bob
    gateway <-- "clone, fetch, push" --> erin
    gateway -. "write: push replayed" .-> source_repository
```

- **One source repository.** The company keeps a single repository on its existing Git server
  (the Git host). It remains the single source of truth.
- **Permission rules live in the repository.** Plain text files next to the content say who may
  read, write or administer each folder. Changing access is a commit, reviewable as a diff.
- **A facet is the projection of the source for one set of rights.** It is a derived repository,
  a sub-repository, that contains exactly the paths that set of rights may read, with their
  visible history, and nothing else: no hidden file, no hidden folder name, no message of a
  commit that only touched hidden paths.
- **Identical rights over the whole history share a facet.** Two people share a facet only if
  their rights were identical at every commit of the history, including when each grant
  happened. Two people with the same rights today, granted at different commits, get different
  facets.
- **Clients use plain `git`.** A facet is served as an ordinary Git repository over HTTPS. The
  client needs no plugin and does not know it is talking to a facet.
- **People and agents reach the repository through the gateway only.** An account on the source
  repository at the Git host shows all of it. Host access is kept for the few who may see
  everything, and for the gateway.
- **A push to a facet is replayed onto the source.** The server checks each changed path against
  the pusher's write rights, rebuilds the commits on top of the full source tree (so hidden
  content is preserved), writes them to the source, and updates every facet that can see the
  change.

## A worked example

The source has three folders: `docs/`, `hr/` and `finance/`. Alice may read `docs/` and `hr/`.
Bob and Erin may read only `docs/`. Four commits land on the source (permission files omitted;
rules unchanged throughout):

```text
source (all paths)

  c1 -- c2 -- c3 -- c4
  |     |     |     +- "Update intro"         edits docs/intro.md
  |     |     +------- "New leave policy"     edits hr/handbook.md
  |     +------------- "Q3 budget"            edits finance/budget.xlsx
  +------------------- "Initial import"       adds docs/intro.md, hr/handbook.md,
                                              finance/budget.xlsx
```

Projecting the source for Alice keeps `docs/` and `hr/`. Commit `c2` touched only
`finance/`, so it has no visible change for her and disappears, message included:

```text
facet {docs/, hr/}  (Alice)

  a1 -------- a3 -- a4
  |           |     +- "Update intro"         docs/intro.md
  |           +------- "New leave policy"     hr/handbook.md
  +------------------- "Initial import"       docs/intro.md, hr/handbook.md
```

Projecting for Bob keeps only `docs/`. Commits `c2` and `c3` disappear. Erin has always had the
same rights as Bob, so she clones the same facet and sees the same identifiers `b1` and `b4`:

```text
facet {docs/}  (Bob, Erin)

  b1 -------------- b4
  |                 +- "Update intro"         docs/intro.md
  +------------------- "Initial import"       docs/intro.md
```

`a1`, `b1` and `c1` are three different commits with three different identifiers, because their
trees differ. File contents are not rewritten: `docs/intro.md` has the same content hash in all
three histories. Author, dates and message of each surviving commit are kept.

If Bob edits `docs/intro.md` and pushes commit `b5` on top of `b4`, the server checks that Bob
may write `docs/intro.md`, rebuilds the change on top of `c4` with `hr/` and `finance/`
untouched, writes the result `c5` to the source, and extends each facet: Bob's facet gets a
commit whose identifier equals his `b5`, Alice's facet gets `a5`.

## How it works

The details, with pseudocode, are in [how-it-works.md](how-it-works.md).

1. Read the permission files (`.org/` and one `.permissions` file per folder) and resolve, for each
   person, the set of paths they may read and write, at every commit.
2. Group people whose rights are identical over the whole history, grant dates included; each group
   gets one facet.
3. Project the source history for each facet: filter each commit's tree to the visible paths, reuse
   file contents as they are, rewrite the commits with their original metadata, drop commits with
   no visible change.
4. Serve each facet to clients as an ordinary repository of its own. How facets are stored is one
   of the open problems (P-11, P-34).
5. Put a gateway in front: it authenticates the client, resolves its rights, and serves the right
   facet with standard Git.
6. On push: check every changed path against write rights, replay the commits onto the full source
   tree, write to the source, update the impacted facets.
7. When rules change, recompute the affected facets: a grant extends a facet with the folder's
   current content, without its earlier versions; a revoke rewrites its history.

## What makes it hard

[hard-problems.md](hard-problems.md) catalogues the problems behind these steps: for each one, a
scenario, the requirements that pull against each other, and what users observe when it goes
wrong. Some come from Git itself, others from requirements this design takes on; its closing
section says what relaxing each requirement costs.

| Family | Problems | What failure looks like |
| --- | --- | --- |
| [Projection correctness](hard-problems.md#a-projection-correctness) | 10 | A file, folder name or commit message reaches someone who may not read it; facet identifiers change on rebuild and every clone breaks |
| [Confidentiality at the storage and protocol level](hard-problems.md#b-confidentiality-at-the-storage-and-protocol-level) | 8 | A hidden object is fetched by its hash; a branch name, an error message or another interface reveals what should be hidden; one repository's data reaches another |
| [The write path](hard-problems.md#c-the-write-path) | 9 | Hidden content is deleted, overwritten or copied into a visible path; a write is authorized under rules that no longer hold; a push is reported refused although it landed |
| [Permission changes over time](hard-problems.md#d-permission-changes-over-time) | 6 | A revoked person keeps fetching new content; a new account inherits an old one's access; users lose local work after a rewrite |
| [Scale](hard-problems.md#e-scale) | 7 | Pushes take minutes; one commit to a shared folder triggers work for every facet; a lagging copy serves a revoked view; a burst stalls the service |
| [Operations](hard-problems.md#f-operations) | 5 | A crash leaves a facet inconsistent; a rebuild changes every identifier; logs leak hidden paths |
| [Around the repository](hard-problems.md#g-around-the-repository) | 4 | Facet users cannot get review or CI; large files bypass the rules; the gateway's credential exposes everything; content cloned before adoption stays out there |

Four examples:

- Git's own manual says its fetch and push protocols "are not designed to prevent one side from
  stealing data from the other repository that was not intended to be shared": a server process
  that can reach a hidden object may hand it to a client that asks for it by hash
  ([P-11](hard-problems.md#p-11--where-hidden-objects-live-and-what-can-reach-them)).
- A commit pushed from a facet has a tree without the folders its author cannot see; written to
  the source as it is, it deletes them
  ([P-20](hard-problems.md#p-20--replaying-without-touching-hidden-content)).
- A commit identifier covers every byte of the commit: if a rebuilt facet differs by one byte in
  one commit, that commit and every later one get new identifiers, and every clone of the facet
  diverges ([P-05](hard-problems.md#p-05--identifiers-must-never-change-unless-the-content-does)).
- A commit to a folder everyone reads is work for every facet, and the number of facets drifts
  towards the number of people and agents ([P-35](hard-problems.md#p-35--many-facets)).

## When you need this, and when you do not

This design solves one specific need: **one history, many audiences, with plain Git on both
read and write.** It fits content whose folders are usable on their own, such as a knowledge
base, documents, agent memory or configuration. A codebase whose build needs the whole tree
gains less from hiding parts of it. Simpler options cover narrower needs.

- **Separate repositories.** Count the distinct sets of readers your folders need: each one is a
  repository. If that number is small and stable, separate repositories with host permissions are
  simpler and well understood, and everyone keeps the host's pull requests, CI and search. With a
  host team synchronised with the company directory, adding or removing a person is a membership
  change. What costs is the shape of the audiences: a closed folder inside an open one becomes a
  repository of its own, outside its parent's history; each personal folder, each agent's folder
  and each folder shared by a different combination of teams needs its own repository; and moving a
  folder or a file to another audience means moving it to another repository, and its history does
  not follow by itself. Nobody then has one working tree, one history, or a commit that spans two
  audiences.
- **Submodules.** A submodule is a separate repository referenced from a parent repository, so each
  can have its own host permissions. The parent records the submodule's path and the commit
  identifier it points to, so readers of the parent learn that the submodule exists and which
  commit it is at. Each submodule is still all-or-nothing.
- **Sparse checkout and partial clone.** These reduce what a client writes to disk or downloads by
  default. They are chosen by the client, so they are not an access control.
- **CODEOWNERS, branch protection and push rules.** These control who must review or may merge
  changes to which paths, and on some hosts push rules can block pushes that change given file
  paths. They control writes, not reads: everyone who can read the repository can read every
  path.
- **Scoped host tokens for agents.** Access tokens, deploy keys and app tokens issued by a Git
  host are scoped to repositories and to kinds of permission, not to folders: a token that can
  read a repository's contents can read all of them.
- **One-way filtered mirrors.** A history-filtering tool such as `git filter-repo`, or a
  repository-transformation tool such as Copybara, can produce a copy of the repository restricted
  to some folders, published as a separate repository. This works for a fixed, small number of
  audiences. Bringing changes back is a separate import step, not a `git push`, and each change of
  rights means rerunning the filter and republishing a rewritten history.
- **Filtering proxies.** A proxy can project a repository on the fly and map pushes back to it.
  [Josh](https://josh-project.dev/docs/) is the open-source example: it offers "repo filtering as a
  service", its filtered repositories support both fetch and push, and it applies pushed commits
  back to the right place upstream. A projection tool is one component of this design; who may see
  which view, how rules change over time and what the server may reveal are decided around it.
- **Encrypting files in the repository.** File contents become unreadable without a key, but file
  names, folder structure, sizes, commit messages and history remain visible to everyone, and
  removing someone's key does not re-encrypt what they already have.

You need facets when the audiences overlap, change over time, and must all be able to commit:
for example a company knowledge base where every team and every agent reads and writes the
folders it is allowed to, in one repository.

## Building it, or using a service

A full implementation is not a Git integration. It is a security-critical service that has to
hold the guarantees of [how-it-works.md](how-it-works.md) against hostile clients, through every
upgrade, for as long as the repository lives.

| Path | Fits when | What it takes |
| --- | --- | --- |
| Separate repositories | The distinct sets of readers are few and stable | One repository per set of readers; content split along those lines; content moved when access changes |
| A reduced design, built in-house | You can give up some requirements | The costs listed in [the scope-reduction section](hard-problems.md#reducing-the-scope-what-each-shortcut-gives-up); the [problems no shortcut removes](hard-problems.md#what-remains-under-every-shortcut); running a gateway that holds the whole repository |
| The full design, built in-house | Audiences overlap, change over time, and all must commit with plain Git | Solving every problem in the catalogue; tests that attack the server as a hostile client would; a team to operate a service that every clone, fetch and push depends on |
| A hosted service | The same need, without building or operating it | Trusting its operator with read and write access to the repository; accepting the limits it states; checking how it answers the catalogue entries that matter to you |

[GitFacet Cloud](https://gitfacet.com) is a hosted service of this kind, run by the authors of this
blueprint and built on this approach. Adopting it means connecting a repository from your Git host,
listing people and agents in the repository's directory, adding `.permissions` files to the
folders to restrict, and having them sign in once, after which they clone, fetch and push with
plain `git`. The repository and its code stay yours: it remains a standard Git repository on your
Git host, and you can export your code to GitHub, GitLab or any other Git server whenever you
want.

With a hosted service, solving the catalogue is the operator's work. What stays with you: deciding
who keeps direct access to the source on the Git host
([P-45](hard-problems.md#p-45--audit-authorship-and-the-hosts-own-access-paths)), dealing with what
was cloned before adoption ([P-49](hard-problems.md#p-49--adopting-on-an-existing-repository)),
trusting the operator, and verifying it. Trust, because whoever runs the gateway, your own team or
a hosted provider, holds read and write access to the whole source repository, as the Git host
already does ([P-48](hard-problems.md#p-48--the-gateways-own-access)). Verification, because the
catalogue works as an evaluation checklist for any implementation of this design, GitFacet Cloud
included: its answer to each entry, including what it refuses and what it does not offer yet, is in
[gitfacet-cloud.md](gitfacet-cloud.md).

## License

This blueprint is published under the Creative Commons Attribution 4.0 International license
(CC BY 4.0). You may copy, adapt and redistribute it, including commercially, provided you credit
GitFacet and link to the license. See [LICENSE](LICENSE).
